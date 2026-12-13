/**
 * One synchronisation run: check the previous list operation, read the ban, permanent and allow lists and
 * the latest trap events, apply at most one list operation and verify it, then record the health status.
 * Safe to run every minute; a failed, deferred or skipped run is simply repeated by the next one.
 *
 * Failure handling:
 *  - previous operation still pending → no new write this run (counts as a deferred run)
 *  - trap events, allowlist or permanent list unavailable → no new bans; expired / allowlisted bans are
 *    still removed
 *  - ban list unavailable → nothing can be done; the run fails
 *  - another bulk operation running → the write is deferred; N deferred runs in a row count as a failure
 *
 * DRY_RUN (anything but exactly "false") is read-only towards Cloudflare: no list writes, no status writes,
 * no alerts. Only the heartbeat ping is sent, so an external monitor can be tested.
 */
import { createClient, isBusyError } from './cloudflare.mjs';
import { nextStatus, parseStatus, sendNotification, withStatus } from './health.mjs';
import { parseAllowlist, parseCidr } from './ip.mjs';
import { computePlan } from './plan.mjs';

export const EVENTS_LIMIT = 1000;

/**
 * "HU:24, SK:48" → Map { 'HU' => 24, 'SK' => 48 } (hours). Throws on invalid entries.
 */
export function parseCountryTtl(text) {
  const map = new Map();
  for (const entry of String(text || '').split(/[\s,]+/).filter(Boolean)) {
    const m = /^([A-Za-z0-9]{2}):(\d+)$/.exec(entry);
    const hours = m ? Number(m[2]) : NaN;
    if (!m || hours < 1 || hours > 24 * 90) {
      throw new Error(`Invalid TTL_HOURS_BY_COUNTRY entry: ${entry} (e.g. HU:24, hours 1–2160)`);
    }
    map.set(m[1].toUpperCase(), hours);
  }
  return map;
}

export function readConfig(env) {
  const required = (key) => {
    const value = String(env[key] ?? '').trim();
    if (!value) {
      throw new Error(`Missing configuration: ${key}`);
    }
    return value;
  };
  const integer = (key, fallback, min, max) => {
    const raw = env[key];
    if (raw === undefined || raw === null || String(raw).trim() === '') {
      return fallback;
    }
    const n = Number(raw);
    if (!Number.isInteger(n) || n < min || n > max) {
      throw new Error(`Invalid ${key}: ${raw} (whole number, ${min}–${max})`);
    }
    return n;
  };
  const url = (key) => {
    const value = String(env[key] ?? '').trim();
    if (value && !/^https:\/\/\S+$/.test(value)) {
      throw new Error(`Invalid ${key} (https:// URL expected)`);
    }
    return value;
  };

  return {
    token: required('CF_API_TOKEN'),
    accountId: required('ACCOUNT_ID'),
    zoneId: required('ZONE_ID'),
    listId: required('LIST_ID'),
    allowListId: required('ALLOW_LIST_ID'),
    permanentListId: required('PERMANENT_LIST_ID'),
    trapRuleId: required('TRAP_RULE_ID'),
    ttlHours: integer('TTL_HOURS', 72, 1, 24 * 90),
    countryTtl: parseCountryTtl(env.TTL_HOURS_BY_COUNTRY),
    lookbackMinutes: integer('LOOKBACK_MINUTES', 10, 2, 1440),
    maxItems: integer('MAX_ITEMS', 1000, 10, 10000),
    v6Prefix: integer('IPV6_PREFIX', 64, 32, 128),
    eventPages: integer('EVENT_PAGES', 1, 1, 20),
    alertAfter: integer('ALERT_AFTER_FAILURES', 5, 1, 1440),
    allow: parseAllowlist(env.ALLOWLIST),
    notifyUrl: url('NOTIFY_URL'),
    heartbeatUrl: url('HEARTBEAT_URL'),
    // Fail-safe: only the explicit value "false" enables writes; missing or mistyped means dry run.
    dryRun: String(env.DRY_RUN ?? '').trim().toLowerCase() !== 'false',
  };
}

const message = (error) => String(error?.message || error);

const ALERTS = {
  failing: 'Honeypot sync failing',
  recovered: 'Honeypot sync recovered',
  truncated: 'Honeypot events truncated',
  saturated: 'Honeypot ban list full',
};

export async function runSync(env, { fetch, now = Date.now(), sleep } = {}) {
  const cfg = readConfig(env);
  const doFetch = fetch || globalThis.fetch;
  const cf = createClient({ token: cfg.token, fetch: doFetch, sleep });
  const notify = async (kind, detail) => {
    if (!cfg.notifyUrl || cfg.dryRun) {
      return false;
    }
    try {
      await sendNotification(cfg.notifyUrl, { title: ALERTS[kind], message: detail }, doFetch);
      return true;
    } catch {
      return false; // Not delivered: the alert flag stays unset, so the next run tries again.
    }
  };

  let list;
  try {
    list = await cf.getList(cfg.accountId, cfg.listId);
  } catch (error) {
    // Without the list there is no failure counter: alert at most once an hour (top of the hour).
    if (Math.floor(now / 60e3) % 60 === 0) {
      await notify('failing', `Cannot read the ban list: ${message(error)}`);
    }
    throw error;
  }

  const prev = parseStatus(list.description);
  const errors = [];
  let op = prev.op; // Kept until its outcome is known (a failed status check must not lose it).
  let deferred = false;
  let truncated = false;
  let saturated = false;
  let report = { op: 'none', dryRun: cfg.dryRun, listSize: list.num_items ?? null };

  try {
    // 1. The previous run's operation must be finished before anything new is written.
    if (prev.op && !cfg.dryRun) {
      const outcome = await cf.getOperation(cfg.accountId, prev.op);
      if (outcome.status === 'pending') {
        deferred = true;
      } else {
        op = null;
        if (outcome.status === 'failed') {
          errors.push(`previous list operation failed: ${outcome.error || 'unknown error'}`);
        }
      }
    }

    // 2. Read everything in parallel.
    const [itemsResult, allowResult, permanentResult, eventsResult] = await Promise.allSettled([
      cf.listItems(cfg.accountId, cfg.listId),
      cf.listItems(cfg.accountId, cfg.allowListId),
      cf.listItems(cfg.accountId, cfg.permanentListId),
      cf.firewallEvents(cfg.zoneId, {
        since: new Date(now - cfg.lookbackMinutes * 60e3).toISOString(),
        until: new Date(now).toISOString(),
        ruleIds: [cfg.trapRuleId],
        limit: EVENTS_LIMIT,
        maxPages: cfg.eventPages,
      }),
    ]);
    if (itemsResult.status === 'rejected') {
      throw itemsResult.reason;
    }
    const items = itemsResult.value;
    let events = [];
    if (allowResult.status === 'rejected') {
      errors.push(`allowlist unavailable, no new bans: ${message(allowResult.reason)}`);
    } else if (permanentResult.status === 'rejected') {
      errors.push(`permanent list unavailable, no new bans: ${message(permanentResult.reason)}`);
    } else if (eventsResult.status === 'rejected') {
      errors.push(`trap events unavailable, no new bans: ${message(eventsResult.reason)}`);
    } else {
      ({ events, truncated } = eventsResult.value);
    }
    const cidrs = (result) => (result.status === 'fulfilled' ? result.value.map((i) => parseCidr(i.ip)).filter(Boolean) : []);
    const allow = [...cfg.allow, ...cidrs(allowResult)];

    // 3. Plan.
    const plan = computePlan({
      items,
      events,
      allow,
      permanent: cidrs(permanentResult),
      now,
      ttlHours: cfg.ttlHours,
      countryTtl: cfg.countryTtl,
      lookbackMinutes: cfg.lookbackMinutes,
      maxItems: cfg.maxItems,
      v6Prefix: cfg.v6Prefix,
    });
    saturated = plan.stats.saturated;
    report = {
      op: plan.op,
      dryRun: cfg.dryRun,
      listSize: items.length,
      utilization: Math.round((items.length / cfg.maxItems) * 100) / 100,
      banned: plan.add.map((i) => i.ip),
      removed: plan.removeIds.length,
      pendingAdditions: plan.pendingAdditions,
      pendingRemovals: plan.pendingRemovals,
      eventsTruncated: truncated,
      ...plan.stats,
    };

    // 4. Write (at most once) and verify.
    if (plan.op !== 'none' && !cfg.dryRun && deferred) {
      report.waitingFor = op;
    } else if (plan.op !== 'none' && !cfg.dryRun) {
      try {
        const operationId = plan.op === 'append' ? await cf.appendItems(cfg.accountId, cfg.listId, plan.add) : await cf.deleteItems(cfg.accountId, cfg.listId, plan.removeIds);
        if (!operationId) {
          throw new Error('Cloudflare accepted the list write but returned no operation ID');
        }
        const outcome = await cf.waitForOperation(cfg.accountId, operationId);
        report.operation = { id: operationId, ...outcome };
        if (outcome.status === 'failed') {
          errors.push(`list operation failed: ${outcome.error || 'unknown error'}`);
        } else if (outcome.status === 'pending') {
          op = operationId; // Checked at the start of the next run.
        }
      } catch (error) {
        if (isBusyError(error)) {
          deferred = true;
          report.deferred = true;
        } else {
          errors.push(message(error));
        }
      }
    }
  } catch (error) {
    errors.push(message(error));
  }

  if (deferred && !cfg.dryRun && prev.defer + 1 >= cfg.alertAfter) {
    errors.push(`list writes blocked for ${prev.defer + 1} consecutive runs (a list operation does not finish)`);
  }

  // 5. Health: notifications first (their delivery decides the alert flags), then the status write.
  const health = nextStatus(prev, { ok: errors.length === 0, now, alertAfter: cfg.alertAfter, op, deferred: deferred && !cfg.dryRun, truncated, saturated });
  const details = {
    failing: () => `${health.status.failures} consecutive failed runs. Last error: ${errors[0]}`,
    recovered: () => 'The honeypot sync works again.',
    truncated: () => `Trap events were truncated in ${health.status.trunc} consecutive runs (raise EVENT_PAGES, or a large attack is running). Some sources may not be banned.`,
    saturated: () => `The ban list is full (${report.listSize}/${cfg.maxItems}). New offenders are queued; at most 10% of the list is evicted per run.`,
  };
  const sent = new Set();
  for (const kind of health.notify) {
    if (await notify(kind, details[kind]())) {
      sent.add(kind);
    }
  }
  const { status, write } = health.commit(sent);
  if (write && !cfg.dryRun) {
    try {
      await cf.updateListDescription(cfg.accountId, cfg.listId, withStatus(list.description, status));
    } catch (error) {
      errors.push(`status not saved: ${message(error)}`);
    }
  }

  const ok = errors.length === 0;
  if (ok && cfg.heartbeatUrl) {
    try {
      const res = await doFetch(cfg.heartbeatUrl, { method: 'GET' });
      if (!res.ok) {
        report.heartbeatError = `HTTP ${res.status}`;
      }
    } catch (error) {
      report.heartbeatError = message(error);
    }
  }

  return { ok, errors, failures: status.failures, alertsSent: [...sent], pendingOperation: status.op, deferredRuns: status.defer, truncatedRuns: status.trunc, ...report };
}
