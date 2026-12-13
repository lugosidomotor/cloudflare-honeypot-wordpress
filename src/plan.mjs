/**
 * Pure planning logic: given the current ban list and the latest trap events, decide the single list
 * operation for this run. Cloudflare allows one pending bulk operation per account, so every run
 * performs at most one write: append, delete, or (when both are needed) a full replace.
 */
import { banTarget, covers, parseCidr } from './ip.mjs';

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
 * @param {object} input
 * @param {Array<{id:string, ip:string, comment?:string}>} input.items  current list items
 * @param {Array<{clientIP:string, datetime:string, clientRequestPath?:string, clientCountryName?:string, clientAsn?:string}>} input.events
 * @param {number} input.now           ms
 * @param {number} input.ttlHours
 * @param {Array} input.allow          parsed allowlist CIDRs (never banned)
 * @param {number} input.maxItems      upper bound for the list size
 * @param {number} input.v6Prefix      IPv6 ban granularity
 */
export function computePlan({ items, events, now, ttlHours, allow = [], maxItems = 5000, v6Prefix = 64 }) {
  const stats = { events: events.length, fresh: 0, expired: 0, evicted: 0, skippedAllowlist: 0, skippedListed: 0, skippedInvalid: 0 };
  const listed = items.map((item) => ({ item, cidr: parseCidr(item.ip), meta: parseComment(item.comment) }));

  const expired = listed.filter((l) => l.meta && l.meta.until <= now);
  const expiredIds = new Set(expired.map((l) => l.item.id));
  const active = listed.filter((l) => !expiredIds.has(l.item.id));
  stats.expired = expired.length;

  // New offenders, one entry per ban target (IPv4 address / IPv6 network).
  const fresh = new Map();
  for (const e of events) {
    const target = banTarget(e.clientIP, v6Prefix);
    if (!target) {
      stats.skippedInvalid++;
      continue;
    }
    if (allow.some((c) => covers(c, e.clientIP))) {
      stats.skippedAllowlist++;
      continue;
    }
    if (active.some((l) => l.cidr && covers(l.cidr, target.cidr))) {
      stats.skippedListed++;
      continue;
    }
    const seen = fresh.get(target.key);
    const at = Date.parse(e.datetime);
    const when = Number.isFinite(at) ? at : now;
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

  // Capacity: evict the managed entries that expire first, never manual ones.
  let keep = active;
  let evicted = [];
  const overflow = keep.length + add.length - maxItems;
  if (overflow > 0) {
    const managed = keep.filter((l) => l.meta).sort((a, b) => a.meta.until - b.meta.until);
    evicted = managed.slice(0, overflow);
    const evictedIds = new Set(evicted.map((l) => l.item.id));
    keep = keep.filter((l) => !evictedIds.has(l.item.id));
    add = add.slice(0, Math.max(0, maxItems - keep.length));
  }
  stats.evicted = evicted.length;

  const removeIds = [...expired, ...evicted].map((l) => l.item.id);
  if (!add.length && !removeIds.length) {
    return { op: 'none', add: [], removeIds: [], stats };
  }
  if (!removeIds.length) {
    return { op: 'append', add, removeIds: [], stats };
  }
  if (!add.length) {
    return { op: 'delete', add: [], removeIds, stats };
  }
  const replaceWith = [
    ...keep.map((l) => (l.item.comment ? { ip: l.item.ip, comment: l.item.comment } : { ip: l.item.ip })),
    ...add,
  ];
  return { op: 'replace', add, removeIds, replaceWith, stats };
}
