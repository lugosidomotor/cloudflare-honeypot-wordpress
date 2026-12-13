/**
 * One synchronisation run: read the ban list, the allowlist and the latest trap events, then apply at most
 * one list operation and verify it. Safe to run every minute; a failed, deferred or skipped run is simply
 * repeated by the next one.
 *
 * Failure handling:
 *  - trap events unavailable (GraphQL error) → no new bans, but expired / allowlisted entries are still removed
 *  - allowlist unavailable → no new bans (we cannot prove a source is not allowlisted), removals continue
 *  - ban list unavailable → nothing can be done; the run fails
 *  - another bulk operation still running → the write is deferred to the next run
 */
import { createClient, isBusyError } from './cloudflare.mjs';
import { nextStatus, parseStatus, sendNotification, withStatus } from './health.mjs';
import { parseAllowlist, parseCidr } from './ip.mjs';
import { computePlan } from './plan.mjs';

export const EVENTS_LIMIT = 1000;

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
  const notifyUrl = String(env.NOTIFY_URL ?? '').trim();
  if (notifyUrl && !/^https:\/\/\S+$/.test(notifyUrl)) {
    throw new Error('Invalid NOTIFY_URL (https:// URL expected)');
  }

  return {
    token: required('CF_API_TOKEN'),
    accountId: required('ACCOUNT_ID'),
    zoneId: required('ZONE_ID'),
    listId: required('LIST_ID'),
    allowListId: String(env.ALLOW_LIST_ID ?? '').trim(),
    trapRuleId: required('TRAP_RULE_ID'),
    ttlHours: integer('TTL_HOURS', 72, 1, 24 * 90),
    lookbackMinutes: integer('LOOKBACK_MINUTES', 10, 2, 1440),
    maxItems: integer('MAX_ITEMS', 2000, 10, 10000),
    v6Prefix: integer('IPV6_PREFIX', 64, 32, 128),
    eventPages: integer('EVENT_PAGES', 5, 1, 20),
    alertAfter: integer('ALERT_AFTER_FAILURES', 5, 1, 1440),
    allow: parseAllowlist(env.ALLOWLIST),
    notifyUrl,
    // Fail-safe: only the explicit value "false" enables writes; missing or mistyped means dry run.
    dryRun: String(env.DRY_RUN ?? '').trim().toLowerCase() !== 'false',
  };
}

const message = (error) => String(error?.message || error);

export async function runSync(env, { fetch, now = Date.now(), sleep } = {}) {
  const cfg = readConfig(env);
  const doFetch = fetch || globalThis.fetch;
  const cf = createClient({ token: cfg.token, fetch: doFetch, sleep });
  const notify = async (kind, detail) => {
    if (!cfg.notifyUrl) {
      return;
    }
    const title = kind === 'recovered' ? 'Honeypot sync recovered' : 'Honeypot sync failing';
    try {
      await sendNotification(cfg.notifyUrl, { title, message: detail }, doFetch);
    } catch {
      // Alerting must never break the run itself.
    }
  };

  let list;
  try {
    list = await cf.getList(cfg.accountId, cfg.listId);
  } catch (error) {
    // Without the list we cannot keep a failure counter: alert at most once an hour (top of the hour).
    if (Math.floor(now / 60e3) % 60 === 0) {
      await notify('failing', `Cannot read the ban list: ${message(error)}`);
    }
    throw error;
  }

  const errors = [];
  let report = { op: 'none', dryRun: cfg.dryRun, listSize: list.num_items ?? null };
  try {
    const [itemsResult, allowResult, eventsResult] = await Promise.allSettled([
      cf.listItems(cfg.accountId, cfg.listId),
      cfg.allowListId ? cf.listItems(cfg.accountId, cfg.allowListId) : Promise.resolve([]),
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
    let truncated = false;
    if (allowResult.status === 'rejected') {
      errors.push(`allowlist unavailable, no new bans: ${message(allowResult.reason)}`);
    } else if (eventsResult.status === 'rejected') {
      errors.push(`trap events unavailable, no new bans: ${message(eventsResult.reason)}`);
    } else {
      ({ events, truncated } = eventsResult.value);
    }
    const allow = [...cfg.allow, ...(allowResult.status === 'fulfilled' ? allowResult.value.map((i) => parseCidr(i.ip)).filter(Boolean) : [])];

    const plan = computePlan({ items, events, allow, now, ttlHours: cfg.ttlHours, lookbackMinutes: cfg.lookbackMinutes, maxItems: cfg.maxItems, v6Prefix: cfg.v6Prefix });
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

    if (plan.op !== 'none' && !cfg.dryRun) {
      try {
        const operationId = plan.op === 'append' ? await cf.appendItems(cfg.accountId, cfg.listId, plan.add) : await cf.deleteItems(cfg.accountId, cfg.listId, plan.removeIds);
        const outcome = await cf.waitForOperation(cfg.accountId, operationId);
        report.operation = { id: operationId, ...outcome };
        if (outcome.status === 'failed') {
          errors.push(`list operation failed: ${outcome.error || 'unknown error'}`);
        }
      } catch (error) {
        if (isBusyError(error)) {
          report.deferred = true;
        } else {
          errors.push(message(error));
        }
      }
    }
  } catch (error) {
    errors.push(message(error));
  }

  const ok = errors.length === 0;
  const health = nextStatus(parseStatus(list.description), { ok, now, alertAfter: cfg.alertAfter });
  if (health.write) {
    try {
      await cf.updateListDescription(cfg.accountId, cfg.listId, withStatus(list.description, health.status));
    } catch (error) {
      errors.push(`status not saved: ${message(error)}`);
    }
  }
  if (health.notify) {
    await notify(health.notify, health.notify === 'recovered' ? 'The honeypot sync works again.' : `${health.status.failures} consecutive failed runs. Last error: ${errors[0]}`);
  }

  return { ok, errors, failures: health.status.failures, ...report };
}
