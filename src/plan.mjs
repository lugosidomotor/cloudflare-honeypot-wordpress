/**
 * Pure planning logic: given the current ban list, the permanent list, the allowlist and the latest trap
 * events, decide the single list operation for this run.
 *
 * - Cloudflare allows one pending bulk operation per account, so a run writes at most once.
 * - The list is never replaced as a whole: additions and removals are separate operations. Additions
 *   (security) go first; when both are pending, every 10th minute is a removal turn.
 * - Only entries carrying this tool's comment are ever removed. Permanent bans live in their own list,
 *   which the Worker only reads.
 * - A full list is never drained: at most 10% of it is evicted per run to make room, and the newest
 *   offenders get the room first.
 */
import { banTarget, buildIndex, covers, formatCidr, overlaps, parseCidr, parseIp } from './ip.mjs';

const PREFIX = 'honeypot v1 ';
export const EVICTION_SHARE = 0.1;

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
 * Collapses events per raw client IP before any parsing (a scanner sends many probes from few IPs).
 */
function bySource(events, now) {
  const sources = new Map();
  for (const e of events) {
    const ip = typeof e.clientIP === 'string' ? e.clientIP : '';
    const at = Date.parse(e.datetime);
    const when = Number.isFinite(at) ? at : now;
    const s = sources.get(ip);
    if (!s) {
      sources.set(ip, { ip, hits: 1, first: when, last: when, path: e.clientRequestPath, country: e.clientCountryName, asn: e.clientAsn });
    } else {
      s.hits++;
      s.last = Math.max(s.last, when);
      if (when < s.first) {
        Object.assign(s, { first: when, path: e.clientRequestPath });
      }
    }
  }
  return [...sources.values()];
}

/**
 * @param {object} input
 * @param {Array<{id:string, ip:string, comment?:string}>} input.items  current ban list items
 * @param {Array<object>} input.events     trap events (clientIP, datetime, clientRequestPath, clientCountryName, clientAsn)
 * @param {Array<object>} input.allow      parsed allowlist CIDRs: never banned, overlapping bans are lifted
 * @param {Array<object>} input.permanent  parsed CIDRs of the permanent list: already banned, never added again
 * @param {number} input.now               ms
 * @param {number} input.ttlHours          default ban length
 * @param {Map<string, number>} input.countryTtl  ban length per client country (ISO code)
 * @param {number} input.lookbackMinutes   the event window; an entry is removed only once its expiry is older
 *                                         than the window, so its own old events cannot re-ban it
 * @param {number} input.maxItems
 * @param {number} input.v6Prefix          IPv6 ban granularity (narrowed to /128 when it would touch the allowlist)
 */
export function computePlan({ items, events, allow = [], permanent = [], now, ttlHours, countryTtl = new Map(), lookbackMinutes = 10, maxItems = 1000, v6Prefix = 64 }) {
  const stats = { events: events.length, sources: 0, fresh: 0, narrowed: 0, skippedAllowlist: 0, skippedListed: 0, skippedInvalid: 0, expired: 0, allowlisted: 0, evicted: 0, saturated: false };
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

  // Everything already in force: the permanent list, and ban entries not being lifted for the allowlist
  // (expired ones stay "listed" until they are actually deleted).
  const index = buildIndex([...permanent, ...listed.filter((l) => removals.get(l.item.id) !== 'allowlisted').map((l) => l.cidr)]);

  // New offenders, one entry per ban target.
  const sources = bySource(events, now);
  stats.sources = sources.length;
  const fresh = new Map();
  for (const s of sources) {
    const parsed = parseIp(s.ip);
    let target = banTarget(s.ip, v6Prefix);
    if (!parsed || !target) {
      stats.skippedInvalid++;
      continue;
    }
    if (allow.some((a) => covers(a, s.ip))) {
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
    const seen = fresh.get(target.key);
    if (!seen) {
      fresh.set(target.key, { ...s, ip: target.key });
    } else {
      seen.hits += s.hits;
      seen.last = Math.max(seen.last, s.last);
      if (s.first < seen.first) {
        Object.assign(seen, { first: s.first, path: s.path });
      }
    }
  }
  // The most recently active offenders first: they get the room when the list is (nearly) full.
  const offenders = [...fresh.values()].sort((a, b) => b.last - a.last);
  let add = offenders.map((f) => {
    const hours = countryTtl.get(String(f.country || '').toUpperCase()) ?? ttlHours;
    return { ip: f.ip, comment: formatComment({ ...f, until: now + hours * 3600e3 }) };
  });
  stats.fresh = add.length;

  // Capacity: evict a bounded share of the managed entries that expire first (never manual ones).
  const overflow = items.length - removals.size + add.length - maxItems;
  if (overflow > 0) {
    stats.saturated = true;
    const cap = Math.max(1, Math.floor(maxItems * EVICTION_SHARE));
    const candidates = listed.filter((l) => l.meta && !removals.has(l.item.id)).sort((a, b) => a.meta.until - b.meta.until);
    for (const l of candidates.slice(0, Math.min(overflow, cap))) {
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
