/**
 * Pure planning logic: given the current ban list, the allowlist and the latest trap events, decide the
 * single list operation for this run.
 *
 * - Cloudflare allows one pending bulk operation per account, so a run writes at most once.
 * - The list is never replaced as a whole: additions and removals are separate operations, so entries
 *   added by hand in the meantime can never be lost. Additions (security) go first; when both are
 *   pending, every 10th minute is a removal turn so expiries cannot starve.
 * - Only entries carrying this tool's comment are ever removed.
 */
import { banTarget, buildIndex, covers, formatCidr, overlaps, parseCidr, parseIp } from './ip.mjs';

const PREFIX = 'honeypot v1 ';

function clean(value, max) {
  return String(value ?? '')
    .replace(/[\u0000-\u001f\u007f\s]+/g, '_')
    .slice(0, max);
}

/**
 * Comment stored on every list item this tool manages. Items without it (added by hand) are never touched.
 */
export function formatComment({ until, first, hits, path, country, asn }) {
  return (
    PREFIX +
    [
      `until=${new Date(until).toISOString()}`,
      `first=${new Date(first).toISOString()}`,
      `hits=${Math.max(1, Number(hits) || 1)}`,
      `cc=${clean(country || '-', 4)}`,
      `asn=${clean(asn || '-', 12)}`,
      `path=${clean(path || '-', 120)}`,
    ].join(' ')
  );
}

/**
 * { until: ms, first: ms } for a managed comment, null otherwise.
 */
export function parseComment(comment) {
  if (typeof comment !== 'string' || !comment.startsWith(PREFIX)) {
    return null;
  }
  const until = Date.parse((/\buntil=(\S+)/.exec(comment) || [])[1] || '');
  const first = Date.parse((/\bfirst=(\S+)/.exec(comment) || [])[1] || '');
  return Number.isFinite(until) ? { until, first: Number.isFinite(first) ? first : until } : null;
}

/**
 * True on the minutes when pending removals take precedence over pending additions.
 */
export function isRemovalTurn(now) {
  return Math.floor(now / 60e3) % 10 === 0;
}

/**
 * @param {object} input
 * @param {Array<{id:string, ip:string, comment?:string}>} input.items  current ban list items
 * @param {Array<object>} input.events   trap events (clientIP, datetime, clientRequestPath, clientCountryName, clientAsn)
 * @param {Array<object>} input.allow    parsed allowlist CIDRs: never banned, overlapping bans are lifted
 * @param {number} input.now             ms
 * @param {number} input.ttlHours
 * @param {number} input.lookbackMinutes the event window; an entry is removed only once its expiry is
 *                                       older than the window, so its own old events cannot re-ban it
 * @param {number} input.maxItems
 * @param {number} input.v6Prefix        IPv6 ban granularity (narrowed to /128 when it would touch the allowlist)
 */
export function computePlan({ items, events, allow = [], now, ttlHours, lookbackMinutes = 10, maxItems = 2000, v6Prefix = 64 }) {
  const stats = { events: events.length, fresh: 0, narrowed: 0, skippedAllowlist: 0, skippedListed: 0, skippedInvalid: 0, expired: 0, allowlisted: 0, evicted: 0 };
  const listed = items.map((item) => ({ item, cidr: parseCidr(item.ip), meta: parseComment(item.comment) }));

  // Removals (managed entries only).
  const removals = new Map();
  for (const l of listed) {
    if (!l.meta) {
      continue;
    }
    if (l.cidr && allow.some((a) => overlaps(a, l.cidr))) {
      removals.set(l.item.id, 'allowlisted');
    } else if (l.meta.until + lookbackMinutes * 60e3 <= now) {
      removals.set(l.item.id, 'expired');
    }
  }

  // Entries still in force (expired ones stay "listed" until they are actually deleted).
  const index = buildIndex(listed.filter((l) => removals.get(l.item.id) !== 'allowlisted').map((l) => l.cidr));

  // New offenders, one entry per ban target.
  const fresh = new Map();
  for (const e of events) {
    const parsed = parseIp(e.clientIP);
    let target = banTarget(e.clientIP, v6Prefix);
    if (!parsed || !target) {
      stats.skippedInvalid++;
      continue;
    }
    if (allow.some((a) => covers(a, e.clientIP))) {
      stats.skippedAllowlist++;
      continue;
    }
    if (allow.some((a) => overlaps(a, target.cidr))) {
      // The /64 would also cover an allowlisted address: ban this single address only.
      const single = { v: parsed.v, bits: parsed.v === 4 ? 32 : 128, net: parsed.n };
      target = { key: formatCidr(single), cidr: single };
      stats.narrowed++;
    }
    if (index.covers(target.cidr)) {
      stats.skippedListed++;
      continue;
    }
    const at = Date.parse(e.datetime);
    const when = Number.isFinite(at) ? at : now;
    const seen = fresh.get(target.key);
    if (!seen) {
      fresh.set(target.key, { ip: target.key, first: when, hits: 1, path: e.clientRequestPath, country: e.clientCountryName, asn: e.clientAsn });
    } else {
      seen.hits++;
      if (when < seen.first) {
        Object.assign(seen, { first: when, path: e.clientRequestPath });
      }
    }
  }
  const until = now + ttlHours * 3600e3;
  let add = [...fresh.values()].map((f) => ({ ip: f.ip, comment: formatComment({ ...f, until }) }));
  stats.fresh = add.length;

  // Capacity: make room by evicting the managed entries that expire first (never manual ones).
  const afterRemovals = items.length - removals.size;
  const overflow = afterRemovals + add.length - maxItems;
  if (overflow > 0) {
    const candidates = listed.filter((l) => l.meta && !removals.has(l.item.id)).sort((a, b) => a.meta.until - b.meta.until);
    for (const l of candidates.slice(0, overflow)) {
      removals.set(l.item.id, 'evicted');
    }
  }
  for (const reason of removals.values()) {
    stats[reason]++;
  }

  // Decide the one operation of this run.
  const room = Math.max(0, maxItems - items.length);
  const fitting = add.slice(0, room);
  const result = (op, addItems, removeIds) => ({
    op,
    add: addItems,
    removeIds,
    pendingAdditions: add.length - addItems.length,
    pendingRemovals: removals.size - removeIds.length,
    stats,
  });

  const removeIds = [...removals.keys()];
  if (fitting.length && (!removeIds.length || !isRemovalTurn(now))) {
    return result('append', fitting, []);
  }
  if (removeIds.length) {
    return result('delete', [], removeIds);
  }
  return result('none', [], []);
}
