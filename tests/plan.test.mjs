import assert from 'node:assert/strict';
import { test } from 'node:test';
import { parseAllowlist } from '../src/ip.mjs';
import { computePlan, formatComment, parseComment } from '../src/plan.mjs';

const NOW = Date.parse('2026-12-13T12:00:00Z');
const HOUR = 3600e3;
const base = { now: NOW, ttlHours: 168, allow: [], maxItems: 5000, v6Prefix: 64 };
const ev = (ip, path = '/.env', minutesAgo = 1) => ({ clientIP: ip, datetime: new Date(NOW - minutesAgo * 60e3).toISOString(), clientRequestPath: path, clientCountryName: 'NL', clientAsn: '197170' });
const managed = (id, ip, untilOffsetHours) => ({ id, ip, comment: formatComment({ until: NOW + untilOffsetHours * HOUR, first: NOW - HOUR, hits: 1, path: '/.git/config' }) });

test('comment round trip and sanitising', () => {
  const c = formatComment({ until: NOW + HOUR, first: NOW, hits: 3, path: '/a b\n<x>', country: 'NL', asn: '197170' });
  assert.match(c, /^honeypot v1 until=2026-12-13T13:00:00\.000Z first=2026-12-13T12:00:00\.000Z hits=3 cc=NL asn=197170 path=\/a_b_<x>$/);
  assert.deepEqual(parseComment(c), { until: NOW + HOUR, first: NOW });
  assert.equal(parseComment('added by hand'), null);
  assert.equal(parseComment(undefined), null);
  assert.equal(parseComment('honeypot v1 until=garbage'), null);
});

test('nothing to do', () => {
  assert.equal(computePlan({ ...base, items: [], events: [] }).op, 'none');
});

test('new offenders are appended once per address, with TTL and context', () => {
  const plan = computePlan({ ...base, items: [], events: [ev('176.65.132.131', '/.env.local', 2), ev('176.65.132.131', '/.env', 5), ev('45.138.12.215')] });
  assert.equal(plan.op, 'append');
  assert.deepEqual(plan.add.map((i) => i.ip), ['176.65.132.131', '45.138.12.215']);
  const first = parseComment(plan.add[0].comment);
  assert.equal(first.until, NOW + 168 * HOUR);
  assert.equal(first.first, NOW - 5 * 60e3);
  assert.match(plan.add[0].comment, /hits=2 cc=NL asn=197170 path=\/\.env$/);
});

test('IPv6 sources collapse into one /64 entry', () => {
  const plan = computePlan({ ...base, items: [], events: [ev('2a03:2880:16ff:55::1'), ev('2a03:2880:16ff:55:abcd::9')] });
  assert.deepEqual(plan.add.map((i) => i.ip), ['2a03:2880:16ff:55::/64']);
});

test('allowlisted, already listed (also via CIDR) and invalid sources are skipped', () => {
  const items = [managed('a', '45.138.12.215', 10), { id: 'm', ip: '198.51.100.0/24' }];
  const plan = computePlan({ ...base, items, allow: parseAllowlist('203.0.113.10'), events: [ev('203.0.113.10'), ev('45.138.12.215'), ev('198.51.100.9'), ev('not-an-ip')] });
  assert.equal(plan.op, 'none');
  assert.deepEqual({ a: plan.stats.skippedAllowlist, l: plan.stats.skippedListed, i: plan.stats.skippedInvalid }, { a: 1, l: 2, i: 1 });
});

test('expired managed entries are deleted; manual entries are never touched', () => {
  const items = [managed('old', '192.0.2.1', -1), managed('live', '192.0.2.2', 5), { id: 'manual', ip: '192.0.2.3', comment: 'office' }];
  const plan = computePlan({ ...base, items, events: [] });
  assert.equal(plan.op, 'delete');
  assert.deepEqual(plan.removeIds, ['old']);
});

test('additions and expiries together become one replace (one bulk operation per run)', () => {
  const items = [managed('old', '192.0.2.1', -1), managed('live', '192.0.2.2', 5), { id: 'manual', ip: '192.0.2.3', comment: 'office' }, { id: 'bare', ip: '192.0.2.4' }];
  const plan = computePlan({ ...base, items, events: [ev('176.65.132.131')] });
  assert.equal(plan.op, 'replace');
  assert.deepEqual(plan.replaceWith.map((i) => i.ip), ['192.0.2.2', '192.0.2.3', '192.0.2.4', '176.65.132.131']);
  assert.equal(plan.replaceWith[1].comment, 'office');
  assert.equal('comment' in plan.replaceWith[2], false);
});

test('an expired source that probes again is banned again', () => {
  const plan = computePlan({ ...base, items: [managed('old', '176.65.132.131', -1)], events: [ev('176.65.132.131')] });
  assert.equal(plan.op, 'replace');
  assert.deepEqual(plan.replaceWith.map((i) => i.ip), ['176.65.132.131']);
  assert.equal(parseComment(plan.replaceWith[0].comment).until, NOW + 168 * HOUR);
});

test('capacity: the managed entries expiring first are evicted, manual ones stay', () => {
  const items = [managed('soon', '192.0.2.1', 1), managed('later', '192.0.2.2', 50), { id: 'manual', ip: '192.0.2.3' }];
  const plan = computePlan({ ...base, maxItems: 3, items, events: [ev('176.65.132.131')] });
  assert.equal(plan.op, 'replace');
  assert.equal(plan.stats.evicted, 1);
  assert.deepEqual(plan.removeIds, ['soon']);
  assert.deepEqual(plan.replaceWith.map((i) => i.ip), ['192.0.2.2', '192.0.2.3', '176.65.132.131']);
});

test('capacity: never exceeds the limit even when only manual entries remain', () => {
  const items = [{ id: 'm1', ip: '192.0.2.1' }, { id: 'm2', ip: '192.0.2.2' }];
  const plan = computePlan({ ...base, maxItems: 2, items, events: [ev('176.65.132.131')] });
  assert.equal(plan.op, 'none');
});
