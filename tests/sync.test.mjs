import assert from 'node:assert/strict';
import { test } from 'node:test';
import worker from '../worker/index.mjs';
import { createClient } from '../src/cloudflare.mjs';
import { parseStatus, withStatus } from '../src/health.mjs';
import { formatComment, parseComment } from '../src/plan.mjs';
import { parseCountryTtl, readConfig, runSync } from '../src/sync.mjs';
import { mockCloudflare } from './mock-cloudflare.mjs';

const MIN = 60e3;
const NOW = Date.parse('2026-12-13T12:01:00Z'); // not a removal turn, not the top of the hour
const env = { CF_API_TOKEN: 'tok', ACCOUNT_ID: 'acc', ZONE_ID: 'zone', LIST_ID: 'list1', ALLOW_LIST_ID: 'allow1', PERMANENT_LIST_ID: 'perm1', TRAP_RULE_ID: 'trap1', DRY_RUN: 'false' };
const ev = (ip, path = '/.env', at = NOW - MIN) => ({ clientIP: ip, datetime: new Date(at).toISOString(), clientRequestPath: path, clientCountryName: 'NL', clientAsn: '197170', ruleId: 'trap1', action: 'block' });
const managed = (id, ip, until) => ({ id, ip, comment: formatComment({ until, first: until - 3600e3, hits: 1, path: '/.git/config' }) });
const fast = { sleep: async () => {} };
const writes = (cf) => cf.state.calls.filter((c) => c.method !== 'GET' && c.path !== '/graphql').map((c) => `${c.method} ${c.path}`);
const withStatusTag = (cf, status) => {
  cf.state.lists[0].description = withStatus(cf.state.lists[0].description, { lastOk: NOW - 2 * MIN, failures: 0, alerted: false, op: null, defer: 0, trunc: 0, ta: false, full: false, ...status });
};

test('configuration: required lists, defaults, whole numbers, fail-safe dry run', () => {
  const cfg = readConfig(env);
  assert.deepEqual(
    { ttl: cfg.ttlHours, look: cfg.lookbackMinutes, max: cfg.maxItems, v6: cfg.v6Prefix, pages: cfg.eventPages, alert: cfg.alertAfter, dry: cfg.dryRun },
    { ttl: 72, look: 10, max: 1000, v6: 64, pages: 1, alert: 5, dry: false },
  );
  for (const value of [undefined, '', 'true', 'flase', 'no', '0']) {
    assert.equal(readConfig({ ...env, DRY_RUN: value }).dryRun, true, `DRY_RUN=${value}`);
  }
  assert.throws(() => readConfig({ ...env, ALLOW_LIST_ID: '' }), /Missing configuration: ALLOW_LIST_ID/);
  assert.throws(() => readConfig({ ...env, PERMANENT_LIST_ID: undefined }), /Missing configuration: PERMANENT_LIST_ID/);
  assert.throws(() => readConfig({ ...env, IPV6_PREFIX: '64.5' }), /Invalid IPV6_PREFIX: 64.5 \(whole number/);
  assert.throws(() => readConfig({ ...env, HEARTBEAT_URL: 'http://x' }), /Invalid HEARTBEAT_URL/);
  assert.deepEqual([...parseCountryTtl('hu:24, SK:48')], [['HU', 24], ['SK', 48]]);
  assert.throws(() => parseCountryTtl('HU=24'), /Invalid TTL_HOURS_BY_COUNTRY entry/);
  assert.throws(() => parseCountryTtl('HU:0'), /Invalid TTL_HOURS_BY_COUNTRY entry/);
});

test('new trap hit → appended and confirmed; status saved', async () => {
  const cf = mockCloudflare({ items: [managed('a', '192.0.2.1', NOW + 3600e3), { id: 'b', ip: '192.0.2.2', comment: 'manual' }], events: [ev('176.65.132.131'), ev('192.0.2.1')], opPolls: 3 });
  const report = await runSync(env, { fetch: cf.fetch, now: NOW, ...fast });
  assert.equal(report.ok, true, report.errors.join());
  assert.deepEqual(report.banned, ['176.65.132.131']);
  assert.equal(report.operation.status, 'completed');
  assert.equal(report.pendingOperation, null);
  assert.equal(cf.state.items.list1.length, 3);
  assert.equal(parseStatus(cf.state.lists[0].description).lastOk, NOW);
});

test('an operation still running after the polls is recorded and blocks the next write until it finishes', async () => {
  const cf = mockCloudflare({ events: [ev('192.0.2.1')], opPolls: 7 });
  const first = await runSync(env, { fetch: cf.fetch, now: NOW, ...fast });
  assert.equal(first.ok, true);
  assert.equal(first.operation.status, 'pending');
  assert.equal(parseStatus(cf.state.lists[0].description).op, first.operation.id);

  const second = await runSync(env, { fetch: cf.fetch, now: NOW + MIN, ...fast });
  assert.equal(second.waitingFor, first.operation.id, 'still running: no new write');
  assert.equal(second.deferredRuns, 1);
  assert.equal(writes(cf).filter((w) => w.endsWith('/items')).length, 1);

  const third = await runSync(env, { fetch: cf.fetch, now: NOW + 2 * MIN, ...fast });
  assert.equal(third.pendingOperation, null, 'completed meanwhile');
  assert.deepEqual(cf.state.items.list1.map((i) => i.ip), ['192.0.2.1']);
});

test('a previous operation that failed is reported', async () => {
  const cf = mockCloudflare({ opOutcome: 'failed' });
  cf.state.operations.set('op-old', { polls: 0, apply: () => {} });
  withStatusTag(cf, { op: 'op-old' });
  const report = await runSync(env, { fetch: cf.fetch, now: NOW, ...fast });
  assert.equal(report.ok, false);
  assert.match(report.errors[0], /previous list operation failed: item limit exceeded/);
  assert.equal(report.pendingOperation, null);
});

test('a failed status check keeps the pending operation for the next run', async () => {
  const cf = mockCloudflare({ events: [] });
  withStatusTag(cf, { op: 'op-lost' });
  const original = cf.fetch;
  const flaky = async (url, init = {}) => (String(url).includes('/bulk_operations/') ? new Response(JSON.stringify({ success: false, errors: [{ code: 1, message: 'timeout' }] }), { status: 503 }) : original(url, init));
  const report = await runSync(env, { fetch: flaky, now: NOW, ...fast });
  assert.equal(report.ok, false);
  assert.equal(parseStatus(cf.state.lists[0].description).op, 'op-lost');
});

test('a write without an operation ID is an error', async () => {
  const cf = mockCloudflare({ events: [ev('192.0.2.1')] });
  const original = cf.fetch;
  const noId = async (url, init = {}) => (init.method === 'POST' && String(url).endsWith('/items') ? new Response(JSON.stringify({ success: true, errors: [], result: {} })) : original(url, init));
  const report = await runSync(env, { fetch: noId, now: NOW, ...fast });
  assert.equal(report.ok, false);
  assert.match(report.errors[0], /returned no operation ID/);
});

test('dry run is read-only towards Cloudflare (no list, status or alert writes)', async () => {
  const cf = mockCloudflare({ events: [ev('176.65.132.131')] });
  const report = await runSync({ ...env, DRY_RUN: 'yes', NOTIFY_URL: 'https://ntfy.example/t' }, { fetch: cf.fetch, now: NOW, ...fast });
  assert.equal(report.op, 'append');
  assert.equal(report.dryRun, true);
  assert.deepEqual(writes(cf), []);
  assert.equal(cf.state.notifications.length, 0);
});

test('allowlist and permanent list: protected sources skipped, overlapping bans lifted', async () => {
  const cf = mockCloudflare({
    items: [managed('x', '203.0.113.10', NOW + 3600e3)],
    allowItems: [{ id: 'p', ip: '203.0.113.10', comment: 'payment gateway' }],
    permanentItems: [{ id: 'q', ip: '198.51.100.0/24', comment: 'permanent' }],
    events: [ev('203.0.113.10'), ev('198.51.100.20')],
  });
  const report = await runSync(env, { fetch: cf.fetch, now: NOW, ...fast });
  assert.equal(report.op, 'delete');
  assert.deepEqual([report.allowlisted, report.skippedAllowlist, report.skippedListed], [1, 1, 1]);
  assert.equal(cf.state.items.list1.length, 0);
  assert.equal(cf.state.items.perm1.length, 1, 'the permanent list is never written');
});

test('allowlist or permanent list unreadable: no new bans', async () => {
  const cf = mockCloudflare({ events: [ev('176.65.132.131')], lists: [{ id: 'list1', name: 'honeypot_ban', kind: 'ip', description: '' }, { id: 'perm1', name: 'honeypot_permanent', kind: 'ip', description: '' }] });
  const report = await runSync(env, { fetch: cf.fetch, now: NOW, ...fast });
  assert.equal(report.ok, false);
  assert.match(report.errors[0], /allowlist unavailable/);
  assert.equal(report.op, 'none');
});

test('GraphQL down: no new bans, expired entries still removed, the run reports the error', async () => {
  const cf = mockCloudflare({ items: [managed('old', '192.0.2.9', NOW - 11 * MIN)], events: [ev('176.65.132.131')], graphqlErrors: [{ message: 'rate limited' }] });
  const report = await runSync(env, { fetch: cf.fetch, now: NOW, ...fast });
  assert.equal(report.ok, false);
  assert.match(report.errors[0], /trap events unavailable, no new bans/);
  assert.equal(report.op, 'delete');
  assert.equal(cf.state.items.list1.length, 0);
});

test('a failed status write makes the run fail (no false "ok")', async () => {
  const cf = mockCloudflare({ events: [] });
  const original = cf.fetch;
  const denied = async (url, init = {}) => (init.method === 'PUT' && /lists\/list1$/.test(String(url)) ? new Response(JSON.stringify({ success: false, errors: [{ code: 1, message: 'denied' }] }), { status: 403 }) : original(url, init));
  const report = await runSync(env, { fetch: denied, now: NOW, ...fast });
  assert.equal(report.ok, false);
  assert.match(report.errors[0], /status not saved/);
});

test('busy account: deferred; N deferred runs in a row become a failure', async () => {
  const cf = mockCloudflare({ events: [ev('176.65.132.131')], failWrites: 'There is an outstanding bulk operation on this account' });
  const alertEnv = { ...env, ALERT_AFTER_FAILURES: '3' };
  const results = [];
  for (let i = 0; i < 3; i++) {
    results.push(await runSync(alertEnv, { fetch: cf.fetch, now: NOW + i * MIN, ...fast }));
  }
  assert.deepEqual(results.map((r) => [r.deferred, r.ok]), [[true, true], [true, true], [true, false]]);
  assert.match(results[2].errors[0], /list writes blocked for 3 consecutive runs/);
});

test('alerts: delivered once, retried when delivery fails, recovery announced', async () => {
  const cf = mockCloudflare({ graphqlErrors: [{ message: 'token expired' }] });
  let ntfyUp = false;
  const original = cf.fetch;
  const flaky = async (url, init) => (String(url).includes('ntfy') && !ntfyUp ? new Response('down', { status: 500 }) : original(url, init));
  const alertEnv = { ...env, NOTIFY_URL: 'https://ntfy.example/topic', ALERT_AFTER_FAILURES: '2' };
  await runSync(alertEnv, { fetch: flaky, now: NOW, ...fast });
  const second = await runSync(alertEnv, { fetch: flaky, now: NOW + MIN, ...fast });
  assert.deepEqual(second.alertsSent, [], 'ntfy down: not delivered');
  assert.equal(parseStatus(cf.state.lists[0].description).alerted, false);
  ntfyUp = true;
  const third = await runSync(alertEnv, { fetch: flaky, now: NOW + 2 * MIN, ...fast });
  assert.deepEqual(third.alertsSent, ['failing'], 'retried and delivered');
  const fourth = await runSync(alertEnv, { fetch: flaky, now: NOW + 3 * MIN, ...fast });
  assert.deepEqual(fourth.alertsSent, []);

  const healthy = mockCloudflare({ lists: cf.state.lists });
  const back = await runSync(alertEnv, { fetch: healthy.fetch, now: NOW + 4 * MIN, ...fast });
  assert.deepEqual(back.alertsSent, ['recovered']);
  assert.equal(healthy.state.notifications[0].title, 'Honeypot sync recovered');
});

test('ban list unreadable: the run fails; alerts at most hourly', async () => {
  const cf = mockCloudflare({ lists: [] });
  const alertEnv = { ...env, NOTIFY_URL: 'https://ntfy.example/topic' };
  await assert.rejects(runSync(alertEnv, { fetch: cf.fetch, now: NOW, ...fast }), /list not found/);
  assert.equal(cf.state.notifications.length, 0);
  await assert.rejects(runSync(alertEnv, { fetch: cf.fetch, now: Date.parse('2026-12-13T13:00:00Z'), ...fast }), /list not found/);
  assert.equal(cf.state.notifications.length, 1);
});

test('sustained truncation and a full list raise alerts; the list is not drained', async () => {
  const many = Array.from({ length: 1200 }, (_, i) => ev(`198.18.${(i >> 8) & 255}.${i & 255}`, '/.env', NOW - MIN));
  const cf = mockCloudflare({ items: Array.from({ length: 10 }, (_, i) => managed(`m${i}`, `10.0.0.${i}`, NOW + 3600e3)), events: many });
  const alertEnv = { ...env, NOTIFY_URL: 'https://ntfy.example/topic', ALERT_AFTER_FAILURES: '2', MAX_ITEMS: '10' };
  const first = await runSync(alertEnv, { fetch: cf.fetch, now: NOW, ...fast });
  assert.equal(first.eventsTruncated, true);
  assert.equal(first.saturated, true);
  assert.deepEqual(first.alertsSent, ['saturated']);
  const second = await runSync(alertEnv, { fetch: cf.fetch, now: NOW + MIN, ...fast });
  assert.deepEqual(second.alertsSent, ['truncated']);
  assert.ok(cf.state.items.list1.length >= 9, 'the list was not drained');
});

test('heartbeat ping after successful runs (also in dry run), not after failed ones', async () => {
  const ok = mockCloudflare({});
  await runSync({ ...env, DRY_RUN: 'true', HEARTBEAT_URL: 'https://hc.example/ping/abc' }, { fetch: ok.fetch, now: NOW, ...fast });
  assert.deepEqual(ok.state.notifications.map((n) => n.url), ['https://hc.example/ping/abc']);
  const bad = mockCloudflare({ graphqlErrors: [{ message: 'x' }] });
  await runSync({ ...env, HEARTBEAT_URL: 'https://hc.example/ping/abc' }, { fetch: bad.fetch, now: NOW, ...fast });
  assert.equal(bad.state.notifications.length, 0);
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

test('events are paginated by time; a full second is skipped instead of stopping', async () => {
  const events = Array.from({ length: 5 }, (_, i) => ev(`198.18.0.${i}`, '/.env', NOW - (9 - i) * MIN));
  const cf = mockCloudflare({ events });
  const api = createClient({ token: 'tok', fetch: cf.fetch });
  const window = { since: new Date(NOW - 10 * MIN).toISOString(), until: new Date(NOW).toISOString(), ruleIds: ['trap1'] };

  const all = await api.firewallEvents('zone', { ...window, limit: 2, maxPages: 10 });
  assert.equal(all.truncated, false);
  assert.deepEqual([...new Set(all.events.map((e) => e.clientIP))], events.map((e) => e.clientIP));

  const capped = await api.firewallEvents('zone', { ...window, limit: 2, maxPages: 2 });
  assert.equal(capped.truncated, true);

  const burst = [ev('198.18.1.1'), ev('198.18.1.2'), ev('198.18.1.3'), ev('198.18.2.1', '/.env', NOW - 30e3)];
  const skip = await createClient({ token: 'tok', fetch: mockCloudflare({ events: burst }).fetch }).firewallEvents('zone', { ...window, limit: 2, maxPages: 10 });
  assert.equal(skip.truncated, true, 'part of the full second was skipped');
  assert.ok(skip.events.some((e) => e.clientIP === '198.18.2.1'), 'later events are still read');
});

test('appending an already listed IP replaces its comment (Cloudflare semantics); the mock models it', async () => {
  const cf = mockCloudflare({ items: [{ id: 'h', ip: '192.0.2.5', comment: 'hand-made permanent ban' }] });
  const api = createClient({ token: 'tok', fetch: cf.fetch, sleep: async () => {} });
  const op = await api.appendItems('acc', 'list1', [{ ip: '192.0.2.5', comment: formatComment({ until: NOW, first: NOW, hits: 1, path: '/' }) }]);
  await api.waitForOperation('acc', op);
  assert.equal(cf.state.items.list1.length, 1);
  assert.ok(parseComment(cf.state.items.list1[0].comment), 'this is why permanent bans live in their own list');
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
  assert.equal((await worker.fetch(new Request('https://example.com/'))).status, 404);
});
