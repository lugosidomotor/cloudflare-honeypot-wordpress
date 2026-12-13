/**
 * One synchronisation run: read the ban list and the latest trap events, then apply at most one list
 * operation. Safe to run every minute; a failed or skipped run is simply repeated by the next one.
 */
import { createClient } from './cloudflare.mjs';
import { parseAllowlist } from './ip.mjs';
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
  const number = (key, fallback, min, max) => {
    const raw = env[key];
    if (raw === undefined || raw === null || String(raw).trim() === '') {
      return fallback;
    }
    const n = Number(raw);
    if (!Number.isFinite(n) || n < min || n > max) {
      throw new Error(`Invalid ${key}: ${raw} (allowed: ${min}–${max})`);
    }
    return n;
  };

  return {
    token: required('CF_API_TOKEN'),
    accountId: required('ACCOUNT_ID'),
    zoneId: required('ZONE_ID'),
    listId: required('LIST_ID'),
    trapRuleId: required('TRAP_RULE_ID'),
    ttlHours: number('TTL_HOURS', 168, 1, 24 * 90),
    lookbackMinutes: number('LOOKBACK_MINUTES', 10, 2, 1440),
    maxItems: number('MAX_ITEMS', 5000, 10, 10000),
    v6Prefix: number('IPV6_PREFIX', 64, 32, 128),
    allow: parseAllowlist(env.ALLOWLIST),
    dryRun: /^(1|true|yes|on)$/i.test(String(env.DRY_RUN ?? '').trim()),
  };
}

export async function runSync(env, { fetch, now = Date.now() } = {}) {
  const cfg = readConfig(env);
  const cf = createClient({ token: cfg.token, fetch });

  const [items, events] = await Promise.all([
    cf.listItems(cfg.accountId, cfg.listId),
    cf.firewallEvents(cfg.zoneId, {
      since: new Date(now - cfg.lookbackMinutes * 60e3).toISOString(),
      until: new Date(now).toISOString(),
      ruleIds: [cfg.trapRuleId],
      limit: EVENTS_LIMIT,
    }),
  ]);

  const plan = computePlan({ items, events, now, ttlHours: cfg.ttlHours, allow: cfg.allow, maxItems: cfg.maxItems, v6Prefix: cfg.v6Prefix });
  const report = {
    op: plan.op,
    dryRun: cfg.dryRun,
    listSize: items.length,
    banned: plan.add.map((i) => i.ip),
    removed: plan.removeIds.length,
    eventsTruncated: events.length >= EVENTS_LIMIT,
    ...plan.stats,
  };

  if (plan.op === 'none' || cfg.dryRun) {
    return { ...report, applied: false };
  }

  let operationId;
  if (plan.op === 'append') {
    operationId = await cf.appendItems(cfg.accountId, cfg.listId, plan.add);
  } else if (plan.op === 'delete') {
    operationId = await cf.deleteItems(cfg.accountId, cfg.listId, plan.removeIds);
  } else {
    operationId = await cf.replaceItems(cfg.accountId, cfg.listId, plan.replaceWith);
  }
  return { ...report, applied: true, operationId };
}
