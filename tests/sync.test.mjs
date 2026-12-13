import assert from 'node:assert/strict';
import { test } from 'node:test';
import worker from '../worker/index.mjs';
import { createClient } from '../src/cloudflare.mjs';
import { parseStatus } from '../src/health.mjs';
import { formatComment, parseComment } from '../src/plan.mjs';
import { readConfig, runSync } from '../src/sync.mjs';
import { mockCloudflare } from './mock-cloudflare.mjs';

const MIN = 60e3;
const NOW = Date.parse('2026-12-13T12:01:00Z'); // not a removal turn, not the top of the hour
const env = { CF_API_TOKEN: 'tok', ACCOUNT_ID: 'acc', ZONE_ID: 'zone', LIST_ID: 'list1', ALLOW_LIST_ID: 'allow1', TRAP_RULE_ID: 'trap1', DRY_RUN: 'false' };
const ev = (ip, path = '/.env', at = NOW - MIN) => ({ clientIP: ip, datetime: new Date(at).toISOString(), clientRequestPath: path, clientCountryName: 'NL', clientAsn: '197170', ruleId: 'trap1', action: 'block' });
const managed = (id, ip, until) => ({ id, ip, comment: formatComment({ until, first: until - 3600e3, hits: 1, path: '/.git/config' }) });
const fast = { sleep: async () => {} };

test('configuration: defaults, whole numbers, fail-safe dry run', () => {
  const cfg = readConfig(env);
  assert.deepEqual(
    { ttl: cfg.ttlHours, look: cfg.lookbackMinutes, max: cfg.maxItems, v6: cfg.v6Prefix, pages: cfg.eventPages, alert: cfg.alertAfter, dry: cfg.dryRun },
    { ttl: 72, look: 10, max: 2000, v6: 64, pages: 5, alert: 5, dry: false },
  );
  for (const value of [undefined, '', 'true', 'flase', 'no', '0']) {
    assert.equal(readConfig({ ...env, DRY_RUN: value }).dryRun, true, `DRY_RUN=${value}`);
  }
  assert.equal(readConfig({ ...env, DRY_RUN: ' FALSE ' }).dryRun, false);
  assert.throws(() => readConfig({ ...env, IPV6_PREFIX: '64.5' }), /Invalid IPV6_PREFIX: 64.5 \(whole number/);
  assert.throws(() => readConfig({ ...env, MAX_ITEMS: '20000' }), /Invalid MAX_ITEMS/);
  assert.throws(() => readConfig({ ...env, TTL_HOURS: '0' }), /Invalid TTL_HOURS/);
  assert.throws(() => readConfig({ ...env, LIST_ID: '' }), /Missing configuration: LIST_ID/);
  assert.throws(() => readConfig({ ...env, ALLOWLIST: 'x' }), /Invalid ALLOWLIST/);
  assert.throws(() => readConfig({ ...env, NOTIFY_URL: 'http://insecure.example' }), /Invalid NOTIFY_URL/);
});

test('new trap hit → appended, the asynchronous operation is confirmed, status saved', async () => {
  const cf = mockCloudflare({
    items: [managed('a', '192.0.2.1', NOW + 3600e3), { id: 'b', ip: '192.0.2.2', comment: 'manual' }, { id: 'c', ip: '192.0.2.3' }],
    events: [ev('176.65.132.131'), ev('192.0.2.1')],
    opPolls: 3,
  });
  const report = await runSync(env, { fetch: cf.fetch, now: NOW, ...fast });

  assert.equal(report.ok, true, report.errors.join());
  assert.equal(report.op, 'append');
  assert.deepEqual(report.banned, ['176.65.132.131']);
  assert.equal(report.operation.status, 'completed');
  assert.equal(cf.state.items.list1.length, 4);
  assert.equal(parseComment(cf.state.items.list1[3].comment).until, NOW + 72 * 3600e3);
  assert.equal(cf.state.calls.filter((c) => c.path.includes('/bulk_operations/')).length, 3, 'polled until completed');
  assert.equal(parseStatus(cf.state.lists[0].description).lastOk, NOW);

  const gql = cf.state.calls.find((c) => c.path === '/graphql');
  assert.deepEqual(gql.body.variables.rules, ['trap1']);
  assert.equal(gql.body.variables.since, new Date(NOW - 10 * MIN).toISOString());
  assert.ok(cf.state.calls.every((c) => c.auth === 'Bearer tok'));
});

test('the allowlist from the honeypot_allow list protects sources and lifts existing bans', async () => {
  const cf = mockCloudflare({
    items: [managed('x', '203.0.113.10', NOW + 3600e3)],
    allowItems: [{ id: 'p', ip: '203.0.113.10', comment: 'payment gateway' }],
    events: [ev('203.0.113.10')],
  });
  const report = await runSync(env, { fetch: cf.fetch, now: NOW, ...fast });
  assert.equal(report.op, 'delete');
  assert.equal(report.allowlisted, 1);
  assert.equal(report.skippedAllowlist, 1);
  assert.equal(cf.state.items.list1.length, 0);
});

test('dry run computes but never writes the list', async () => {
  const cf = mockCloudflare({ events: [ev('176.65.132.131')] });
  const report = await runSync({ ...env, DRY_RUN: undefined }, { fetch: cf.fetch, now: NOW, ...fast });
  assert.equal(report.op, 'append');
  assert.equal(report.dryRun, true);
  assert.equal(cf.state.items.list1.length, 0);
  assert.ok(!cf.state.calls.some((c) => c.path.endsWith('/items') && c.method !== 'GET'));
});

test('GraphQL down: no new bans, but expired entries are still removed; the run reports the error', async () => {
  const cf = mockCloudflare({ items: [managed('old', '192.0.2.9', NOW - 11 * MIN)], events: [ev('176.65.132.131')], graphqlErrors: [{ message: 'rate limited' }] });
  const report = await runSync(env, { fetch: cf.fetch, now: NOW, ...fast });
  assert.equal(report.ok, false);
  assert.match(report.errors[0], /trap events unavailable, no new bans: GraphQL: rate limited/);
  assert.equal(report.op, 'delete');
  assert.equal(cf.state.items.list1.length, 0);
  assert.equal(report.failures, 1);
});

test('allowlist unreadable: no new bans (cannot prove a source is not allowlisted)', async () => {
  const cf = mockCloudflare({ events: [ev('176.65.132.131')], lists: [{ id: 'list1', name: 'honeypot_ban', kind: 'ip', description: '' }] });
  const report = await runSync(env, { fetch: cf.fetch, now: NOW, ...fast });
  assert.equal(report.ok, false);
  assert.match(report.errors[0], /allowlist unavailable/);
  assert.equal(report.op, 'none');
});

test('another bulk operation running: the write is deferred, not an error', async () => {
  const cf = mockCloudflare({ events: [ev('176.65.132.131')], failWrites: 'There is an outstanding bulk operation on this account' });
  const report = await runSync(env, { fetch: cf.fetch, now: NOW, ...fast });
  assert.equal(report.ok, true);
  assert.equal(report.deferred, true);
});

test('a failed asynchronous operation is reported as an error', async () => {
  const cf = mockCloudflare({ events: [ev('176.65.132.131')], opOutcome: 'failed' });
  const report = await runSync(env, { fetch: cf.fetch, now: NOW, ...fast });
  assert.equal(report.ok, false);
  assert.match(report.errors[0], /list operation failed: item limit exceeded/);
  assert.equal(cf.state.items.list1.length, 0);
});

test('an entry added by hand while the Worker runs is never lost', async () => {
  const cf = mockCloudflare({
    items: [managed('old', '192.0.2.9', NOW - 11 * MIN)],
    onItemsRead: (state) => {
      if (!state.items.list1.some((i) => i.ip === '198.51.100.77')) {
        state.items.list1.push({ id: 'hand', ip: '198.51.100.77', comment: 'added by hand' });
      }
    },
  });
  const report = await runSync(env, { fetch: cf.fetch, now: NOW, ...fast });
  assert.equal(report.op, 'delete');
  assert.deepEqual(cf.state.items.list1.map((i) => i.ip), ['198.51.100.77']);
});

test('events are paginated by time (inclusive boundary, capped pages, truncation flag)', async () => {
  const events = Array.from({ length: 5 }, (_, i) => ev(`198.18.0.${i}`, '/.env', NOW - (9 - i) * MIN));
  const cf = mockCloudflare({ events });
  const api = createClient({ token: 'tok', fetch: cf.fetch });
  const window = { since: new Date(NOW - 10 * MIN).toISOString(), until: new Date(NOW).toISOString(), ruleIds: ['trap1'] };

  const all = await api.firewallEvents('zone', { ...window, limit: 2, maxPages: 10 });
  assert.equal(all.truncated, false);
  assert.deepEqual([...new Set(all.events.map((e) => e.clientIP))], events.map((e) => e.clientIP));
  assert.equal(cf.state.calls.filter((c) => c.path === '/graphql').length, 5, 'inclusive boundary: each page advances by limit - 1');

  const capped = await api.firewallEvents('zone', { ...window, limit: 2, maxPages: 2 });
  assert.equal(capped.truncated, true);

  const sameSecond = mockCloudflare({ events: [ev('198.18.1.1'), ev('198.18.1.2'), ev('198.18.1.3')] });
  const stuck = await createClient({ token: 'tok', fetch: sameSecond.fetch }).firewallEvents('zone', { ...window, limit: 2, maxPages: 10 });
  assert.equal(stuck.truncated, true, 'a full page within one second cannot be advanced');
});

test('alerting: one notification after N consecutive failures, one on recovery', async () => {
  const cf = mockCloudflare({ events: [ev('176.65.132.131')], graphqlErrors: [{ message: 'token expired' }] });
  const alertEnv = { ...env, NOTIFY_URL: 'https://ntfy.example/topic', ALERT_AFTER_FAILURES: '3' };
  for (let i = 0; i < 5; i++) {
    await runSync(alertEnv, { fetch: cf.fetch, now: NOW + i * MIN, ...fast });
  }
  assert.equal(cf.state.notifications.length, 1);
  assert.equal(cf.state.notifications[0].title, 'Honeypot sync failing');
  assert.match(cf.state.notifications[0].body, /3 consecutive failed runs\. Last error: trap events unavailable/);
  assert.equal(parseStatus(cf.state.lists[0].description).failures, 5);

  cf.state.calls.length = 0;
  const healthy = mockCloudflare({ lists: cf.state.lists });
  await runSync(alertEnv, { fetch: healthy.fetch, now: NOW + 10 * MIN, ...fast });
  assert.equal(healthy.state.notifications.length, 1);
  assert.equal(healthy.state.notifications[0].title, 'Honeypot sync recovered');
  assert.equal(parseStatus(healthy.state.lists[0].description).failures, 0);
});

test('ban list unreadable: the run fails; alerts at most hourly', async () => {
  const cf = mockCloudflare({ lists: [] });
  const alertEnv = { ...env, NOTIFY_URL: 'https://ntfy.example/topic' };
  await assert.rejects(runSync(alertEnv, { fetch: cf.fetch, now: NOW, ...fast }), /list not found/);
  assert.equal(cf.state.notifications.length, 0);
  await assert.rejects(runSync(alertEnv, { fetch: cf.fetch, now: Date.parse('2026-12-13T13:00:00Z'), ...fast }), /list not found/);
  assert.equal(cf.state.notifications.length, 1);
});

test('worker: scheduled run logs a report; failed runs throw; HTTP requests get 404', async () => {
  const runWorker = async (cf, workerEnv) => {
    const original = globalThis.fetch;
    const lines = [];
    const [log, error] = [console.log, console.error];
    globalThis.fetch = cf.fetch;
    console.log = (line) => lines.push(['log', line]);
    console.error = (line) => lines.push(['error', line]);
    try {
      const pending = [];
      await worker.scheduled({ scheduledTime: NOW }, workerEnv, { waitUntil: (p) => pending.push(p) });
      return { lines, result: await Promise.allSettled(pending) };
    } finally {
      globalThis.fetch = original;
      [console.log, console.error] = [log, error];
    }
  };

  const ok = await runWorker(mockCloudflare({ events: [ev('2a03:2880:16ff:55::7')] }), env);
  assert.equal(ok.result[0].status, 'fulfilled');
  assert.deepEqual(JSON.parse(ok.lines[0][1]).banned, ['2a03:2880:16ff:55::/64']);

  const bad = await runWorker(mockCloudflare({ graphqlErrors: [{ message: 'boom' }] }), env);
  assert.equal(bad.result[0].status, 'rejected');
  assert.equal(bad.lines[0][0], 'error');

  const res = await worker.fetch(new Request('https://example.com/'));
  assert.equal(res.status, 404);
});
