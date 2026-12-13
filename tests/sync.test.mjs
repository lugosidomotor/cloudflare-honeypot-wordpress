import assert from 'node:assert/strict';
import { test } from 'node:test';
import worker from '../worker/index.mjs';
import { formatComment, parseComment } from '../src/plan.mjs';
import { readConfig, runSync } from '../src/sync.mjs';
import { mockCloudflare } from './mock-cloudflare.mjs';

const NOW = Date.parse('2026-12-13T12:00:00Z');
const env = { CF_API_TOKEN: 'tok', ACCOUNT_ID: 'acc', ZONE_ID: 'zone', LIST_ID: 'list1', TRAP_RULE_ID: 'trap1', DRY_RUN: 'false' };
const ev = (ip, path = '/.env') => ({ clientIP: ip, datetime: new Date(NOW - 60e3).toISOString(), clientRequestPath: path, clientCountryName: 'NL', clientAsn: '197170', ruleId: 'trap1', action: 'block' });

test('configuration: required values, defaults and validation', () => {
  const cfg = readConfig(env);
  assert.deepEqual({ ttl: cfg.ttlHours, look: cfg.lookbackMinutes, max: cfg.maxItems, v6: cfg.v6Prefix, dry: cfg.dryRun }, { ttl: 168, look: 10, max: 5000, v6: 64, dry: false });
  assert.equal(readConfig({ ...env, DRY_RUN: 'true' }).dryRun, true);
  assert.throws(() => readConfig({ ...env, LIST_ID: '' }), /Missing configuration: LIST_ID/);
  assert.throws(() => readConfig({ ...env, TTL_HOURS: '0' }), /Invalid TTL_HOURS/);
  assert.throws(() => readConfig({ ...env, MAX_ITEMS: '20000' }), /Invalid MAX_ITEMS/);
  assert.throws(() => readConfig({ ...env, ALLOWLIST: 'x' }), /Invalid ALLOWLIST/);
});

test('new trap hit → appended to the ban list (paginated read, GraphQL window, token)', async () => {
  const existing = [
    { id: 'a', ip: '192.0.2.1', comment: formatComment({ until: NOW + 3600e3, first: NOW, hits: 1, path: '/.git/config' }) },
    { id: 'b', ip: '192.0.2.2', comment: 'manual' },
    { id: 'c', ip: '192.0.2.3' },
  ];
  const cf = mockCloudflare({ items: existing, events: [ev('176.65.132.131'), ev('192.0.2.1')] });
  const report = await runSync(env, { fetch: cf.fetch, now: NOW });

  assert.equal(report.op, 'append');
  assert.equal(report.applied, true);
  assert.deepEqual(report.banned, ['176.65.132.131']);
  assert.equal(report.listSize, 3);
  assert.equal(report.skippedListed, 1);
  assert.ok(report.operationId);
  assert.equal(cf.state.items.length, 4);
  assert.equal(parseComment(cf.state.items[3].comment).until, NOW + 168 * 3600e3);

  const gql = cf.state.calls.find((c) => c.path === '/graphql');
  assert.deepEqual(gql.body.variables.rules, ['trap1']);
  assert.equal(gql.body.variables.since, new Date(NOW - 10 * 60e3).toISOString());
  assert.equal(gql.body.variables.until, new Date(NOW).toISOString());
  assert.equal(cf.state.calls.filter((c) => c.method === 'GET' && c.path.endsWith('/items')).length, 2, 'two pages read');
  assert.ok(cf.state.calls.every((c) => c.auth === 'Bearer tok'));
});

test('dry run computes but never writes', async () => {
  const cf = mockCloudflare({ events: [ev('176.65.132.131')] });
  const report = await runSync({ ...env, DRY_RUN: 'true' }, { fetch: cf.fetch, now: NOW });
  assert.equal(report.op, 'append');
  assert.equal(report.applied, false);
  assert.equal(cf.state.items.length, 0);
  assert.ok(!cf.state.calls.some((c) => c.method !== 'GET' && c.path !== '/graphql'));
});

test('expired entries are removed', async () => {
  const cf = mockCloudflare({ items: [{ id: 'x', ip: '192.0.2.9', comment: formatComment({ until: NOW - 1, first: NOW - 9e8, hits: 1, path: '/.env' }) }] });
  const report = await runSync(env, { fetch: cf.fetch, now: NOW });
  assert.equal(report.op, 'delete');
  assert.equal(cf.state.items.length, 0);
});

test('GraphQL errors abort before any write', async () => {
  const cf = mockCloudflare({ events: [ev('176.65.132.131')], graphqlErrors: [{ message: 'not authorized for that account' }] });
  await assert.rejects(runSync(env, { fetch: cf.fetch, now: NOW }), /GraphQL: not authorized/);
  assert.ok(!cf.state.calls.some((c) => ['POST', 'PUT', 'DELETE'].includes(c.method) && c.path !== '/graphql'));
});

test('a rejected write (pending bulk operation) surfaces as an error; the next run retries', async () => {
  const cf = mockCloudflare({ events: [ev('176.65.132.131')], failWrites: true });
  await assert.rejects(runSync(env, { fetch: cf.fetch, now: NOW }), /outstanding bulk operation/);
});

test('worker: scheduled run logs a report; HTTP requests get 404', async () => {
  const cf = mockCloudflare({ events: [ev('2a03:2880:16ff:55::7')] });
  const original = globalThis.fetch;
  const logs = [];
  const originalLog = console.log;
  globalThis.fetch = cf.fetch;
  console.log = (line) => logs.push(line);
  try {
    const pending = [];
    await worker.scheduled({ scheduledTime: NOW }, env, { waitUntil: (p) => pending.push(p) });
    await Promise.all(pending);
  } finally {
    globalThis.fetch = original;
    console.log = originalLog;
  }
  const report = JSON.parse(logs[0]);
  assert.equal(report.honeypot, 'ok');
  assert.deepEqual(report.banned, ['2a03:2880:16ff:55::/64']);
  const res = await worker.fetch(new Request('https://example.com/'));
  assert.equal(res.status, 404);
});
