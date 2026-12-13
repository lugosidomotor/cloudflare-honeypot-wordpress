import assert from 'node:assert/strict';
import { test } from 'node:test';
import { nextStatus, parseStatus, withStatus } from '../src/health.mjs';

const NOW = Date.parse('2026-12-13T12:00:00Z');

test('status round trip inside the list description', () => {
  const d = withStatus('Sources that hit the honeypot trap.', { lastOk: NOW, failures: 2, alerted: true });
  assert.equal(d, 'Sources that hit the honeypot trap. [honeypot-sync ok=2026-12-13T12:00:00.000Z failures=2 alerted=1]');
  assert.deepEqual(parseStatus(d), { lastOk: NOW, failures: 2, alerted: true });
  assert.equal(withStatus(d, { lastOk: NOW, failures: 0, alerted: false }), 'Sources that hit the honeypot trap. [honeypot-sync ok=2026-12-13T12:00:00.000Z failures=0 alerted=0]');
  assert.deepEqual(parseStatus('no tag'), { lastOk: null, failures: 0, alerted: false });
  assert.ok(withStatus('x'.repeat(600), { lastOk: null, failures: 1, alerted: false }).length <= 500);
});

test('successful runs write a heartbeat at most every 10 minutes', () => {
  const fresh = { lastOk: NOW - 5 * 60e3, failures: 0, alerted: false };
  assert.equal(nextStatus(fresh, { ok: true, now: NOW, alertAfter: 5 }).write, false);
  assert.equal(nextStatus({ ...fresh, lastOk: NOW - 11 * 60e3 }, { ok: true, now: NOW, alertAfter: 5 }).write, true);
  assert.equal(nextStatus({ lastOk: null, failures: 0, alerted: false }, { ok: true, now: NOW, alertAfter: 5 }).write, true);
});

test('failures count up, alert once at the threshold, recover once', () => {
  let s = { lastOk: NOW - 3600e3, failures: 0, alerted: false };
  const notes = [];
  for (let i = 0; i < 6; i++) {
    const r = nextStatus(s, { ok: false, now: NOW + i, alertAfter: 3 });
    assert.equal(r.write, true);
    notes.push(r.notify);
    s = r.status;
  }
  assert.deepEqual(notes, [null, null, 'failing', null, null, null]);
  assert.equal(s.failures, 6);
  assert.equal(s.lastOk, NOW - 3600e3, 'last success is kept');
  const back = nextStatus(s, { ok: true, now: NOW + 10, alertAfter: 3 });
  assert.deepEqual([back.notify, back.write, back.status.failures, back.status.alerted], ['recovered', true, 0, false]);
});
