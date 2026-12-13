import assert from 'node:assert/strict';
import { test } from 'node:test';
import { parseAllowlist } from '../src/ip.mjs';
import { computePlan, formatComment, isRemovalTurn, parseComment } from '../src/plan.mjs';

const MIN = 60e3;
const HOUR = 3600e3;
const NOW = Date.parse('2026-12-13T12:01:00Z'); // not a removal turn
const TURN = Date.parse('2026-12-13T12:10:00Z'); // removal turn (minute divisible by 10)
const base = { now: NOW, ttlHours: 72, lookbackMinutes: 10, allow: [], maxItems: 2000, v6Prefix: 64 };
const ev = (ip, path = '/.env', minutesAgo = 1, now = NOW) => ({ clientIP: ip, datetime: new Date(now - minutesAgo * MIN).toISOString(), clientRequestPath: path, clientCountryName: 'NL', clientAsn: '197170' });
const managed = (id, ip, untilOffsetMs, now = NOW) => ({ id, ip, comment: formatComment({ until: now + untilOffsetMs, first: now - HOUR, hits: 1, path: '/.git/config' }) });

test('comment round trip and sanitising', () => {
  const c = formatComment({ until: NOW + HOUR, first: NOW, hits: 3, path: '/a b\n<x>', country: 'NL', asn: '197170' });
  assert.match(c, /^honeypot v1 until=2026-12-13T13:01:00\.000Z first=2026-12-13T12:01:00\.000Z hits=3 cc=NL asn=197170 path=\/a_b_<x>$/);
  assert.deepEqual(parseComment(c), { until: NOW + HOUR, first: NOW });
  assert.equal(parseComment('added by hand'), null);
  assert.equal(parseComment(undefined), null);
  assert.equal(parseComment('honeypot v1 until=garbage'), null);
});

test('removal turns: every 10th minute', () => {
  assert.equal(isRemovalTurn(TURN), true);
  assert.equal(isRemovalTurn(NOW), false);
});

test('nothing to do', () => {
  assert.equal(computePlan({ ...base, items: [], events: [] }).op, 'none');
});

test('new offenders are appended once per source, with TTL and context', () => {
  const plan = computePlan({ ...base, items: [], events: [ev('176.65.132.131', '/.env.local', 2), ev('176.65.132.131', '/.env', 5), ev('45.138.12.215')] });
  assert.equal(plan.op, 'append');
  assert.deepEqual(plan.add.map((i) => i.ip), ['176.65.132.131', '45.138.12.215']);
  const first = parseComment(plan.add[0].comment);
  assert.equal(first.until, NOW + 72 * HOUR);
  assert.equal(first.first, NOW - 5 * MIN);
  assert.match(plan.add[0].comment, /hits=2 cc=NL asn=197170 path=\/\.env$/);
});

test('IPv6 sources collapse into one /64 entry', () => {
  const plan = computePlan({ ...base, items: [], events: [ev('2a03:2880:16ff:55::1'), ev('2a03:2880:16ff:55:abcd::9')] });
  assert.deepEqual(plan.add.map((i) => i.ip), ['2a03:2880:16ff:55::/64']);
});

test('IPv6: the /64 is narrowed to the single address when it would cover an allowlisted address', () => {
  const plan = computePlan({ ...base, allow: parseAllowlist('2001:db8:1::1'), items: [], events: [ev('2001:db8:1::2'), ev('2001:db8:1::1')] });
  assert.deepEqual(plan.add.map((i) => i.ip), ['2001:db8:1::2']);
  assert.equal(plan.stats.narrowed, 1);
  assert.equal(plan.stats.skippedAllowlist, 1);
});

test('allowlisted, already listed (also via CIDR) and invalid sources are skipped', () => {
  const items = [managed('a', '45.138.12.215', 10 * HOUR), { id: 'm', ip: '198.51.100.0/24' }];
  const plan = computePlan({ ...base, items, allow: parseAllowlist('203.0.113.10'), events: [ev('203.0.113.10'), ev('45.138.12.215'), ev('198.51.100.9'), ev('not-an-ip')] });
  assert.equal(plan.op, 'none');
  assert.deepEqual({ a: plan.stats.skippedAllowlist, l: plan.stats.skippedListed, i: plan.stats.skippedInvalid }, { a: 1, l: 2, i: 1 });
});

test('a ban that overlaps the allowlist is lifted (allowlisted later); manual entries stay', () => {
  const items = [managed('x', '203.0.113.10', 10 * HOUR), managed('v6', '2001:db8:1::/64', 10 * HOUR), { id: 'm', ip: '203.0.113.0/24', comment: 'office block' }];
  const plan = computePlan({ ...base, items, allow: parseAllowlist('203.0.113.10, 2001:db8:1::1'), events: [] });
  assert.equal(plan.op, 'delete');
  assert.deepEqual(plan.removeIds.sort(), ['v6', 'x']);
  assert.equal(plan.stats.allowlisted, 2);
});

test('expiry waits until the event window has passed, so a source\'s own old events cannot re-ban it', () => {
  const stillWindow = computePlan({ ...base, items: [managed('old', '192.0.2.1', -5 * MIN)], events: [ev('192.0.2.1', '/.env', 8)] });
  assert.equal(stillWindow.op, 'none', 'expired 5 min ago, window is 10 min: keep it');
  const later = computePlan({ ...base, items: [managed('old', '192.0.2.1', -11 * MIN)], events: [] });
  assert.equal(later.op, 'delete');
  assert.equal(later.stats.expired, 1);
});

test('an expired entry still counts as listed until it is deleted', () => {
  const plan = computePlan({ ...base, items: [managed('old', '176.65.132.131', -11 * MIN)], events: [ev('176.65.132.131')] });
  assert.equal(plan.op, 'delete');
  assert.equal(plan.stats.skippedListed, 1);
  assert.equal(plan.pendingAdditions, 0);
});

test('never a full replace: additions first, removals on removal turns', () => {
  const items = [managed('old', '192.0.2.1', -11 * MIN), { id: 'manual', ip: '192.0.2.3', comment: 'office' }];
  const normal = computePlan({ ...base, items, events: [ev('176.65.132.131')] });
  assert.equal(normal.op, 'append');
  assert.equal(normal.pendingRemovals, 1);
  const turnItems = [managed('old', '192.0.2.1', -11 * MIN, TURN), { id: 'manual', ip: '192.0.2.3' }];
  const turn = computePlan({ ...base, now: TURN, items: turnItems, events: [ev('176.65.132.131', '/.env', 1, TURN)] });
  assert.equal(turn.op, 'delete');
  assert.deepEqual(turn.removeIds, ['old']);
  assert.equal(turn.pendingAdditions, 1);
});

test('capacity: the managed entries expiring first are evicted before new ones are added', () => {
  const items = [managed('soon', '192.0.2.1', HOUR), managed('later', '192.0.2.2', 50 * HOUR), { id: 'manual', ip: '192.0.2.3' }];
  const plan = computePlan({ ...base, maxItems: 3, items, events: [ev('176.65.132.131')] });
  assert.equal(plan.op, 'delete');
  assert.deepEqual(plan.removeIds, ['soon']);
  assert.equal(plan.stats.evicted, 1);
  assert.equal(plan.pendingAdditions, 1);
});

test('capacity: never exceeds the limit even when only manual entries remain', () => {
  const plan = computePlan({ ...base, maxItems: 2, items: [{ id: 'm1', ip: '192.0.2.1' }, { id: 'm2', ip: '192.0.2.2' }], events: [ev('176.65.132.131')] });
  assert.equal(plan.op, 'none');
  assert.equal(plan.pendingAdditions, 1);
});

test('performance: planning time grows linearly (10× more bans and events → far less than 100× the time)', () => {
  const build = (bans, hits) => ({
    ...base,
    maxItems: 10000,
    items: Array.from({ length: bans }, (_, i) => managed(`i${i}`, `10.${(i >> 16) & 255}.${(i >> 8) & 255}.${i & 255}`, 10 * HOUR)),
    events: Array.from({ length: hits }, (_, i) => ev(i % 2 ? `198.18.${(i >> 8) & 255}.${i & 255}` : `2001:db8:${i.toString(16)}::1`)),
  });
  const median = (input) => {
    const times = [];
    for (let i = 0; i < 7; i++) {
      const started = performance.now();
      computePlan(input);
      times.push(performance.now() - started);
    }
    return times.sort((a, b) => a - b)[3];
  };
  const small = build(500, 100);
  const large = build(5000, 1000);
  computePlan(small);
  computePlan(large);
  const ratio = median(large) / Math.max(median(small), 0.05);
  assert.equal(computePlan(large).add.length, 1000);
  assert.ok(ratio < 40, `10× input took ${ratio.toFixed(1)}× the time (linear ≈ 10×, the old quadratic planner ≈ 100×)`);
});
