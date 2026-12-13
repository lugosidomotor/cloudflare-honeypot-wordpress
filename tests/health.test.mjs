import assert from 'node:assert/strict';
import { test } from 'node:test';
import { nextStatus, parseStatus, withStatus } from '../src/health.mjs';

const NOW = Date.parse('2026-12-13T12:00:00Z');
const clean = { lastOk: NOW - 60e3, failures: 0, alerted: false, op: null, defer: 0, trunc: 0, ta: false, full: false };
const run = (prev, extra = {}) => nextStatus(prev, { ok: true, now: NOW, alertAfter: 3, ...extra });

test('status round trip inside the list description', () => {
  const s = { lastOk: NOW, failures: 2, alerted: true, op: 'op-123', defer: 1, trunc: 4, ta: true, full: true };
  const d = withStatus('Sources that hit the honeypot trap.', s);
  assert.equal(d, 'Sources that hit the honeypot trap. [honeypot-sync ok=2026-12-13T12:00:00.000Z failures=2 alerted=1 op=op-123 defer=1 trunc=4 ta=1 full=1]');
  assert.deepEqual(parseStatus(d), s);
  assert.equal(withStatus(d, clean).match(/\[.*\]/g).length, 1, 'the tag is replaced, not appended');
  assert.deepEqual(parseStatus('no tag'), { lastOk: null, failures: 0, alerted: false, op: null, defer: 0, trunc: 0, ta: false, full: false });
  assert.ok(withStatus('x'.repeat(600), s).length <= 500);
});

test('routine successful runs write only a heartbeat every 10 minutes', () => {
  assert.equal(run(clean).commit().write, false);
  assert.equal(run({ ...clean, lastOk: NOW - 11 * 60e3 }).commit().write, true);
  assert.equal(run({ ...clean, lastOk: null }).commit().write, true);
  assert.equal(run(clean, { op: 'op-9' }).commit().write, true, 'a pending operation is recorded at once');
});

test('failures: alert once at the threshold, only marked when delivered, recover once', () => {
  let s = clean;
  const notes = [];
  for (let i = 0; i < 5; i++) {
    const r = nextStatus(s, { ok: false, now: NOW + i, alertAfter: 3 });
    notes.push(r.notify.join());
    const delivered = i === 2 ? new Set() : new Set(r.notify); // the first attempt (3rd failure) is not delivered
    s = r.commit(delivered).status;
  }
  assert.deepEqual(notes, ['', '', 'failing', 'failing', ''], 'retried after a failed delivery, then silent');
  assert.equal(s.failures, 5);
  assert.equal(s.lastOk, clean.lastOk, 'last success is kept');
  const back = run(s);
  assert.deepEqual(back.notify, ['recovered']);
  assert.deepEqual([back.commit().status.failures, back.commit().status.alerted], [0, false]);
});

test('deferred runs, truncation and saturation are tracked', () => {
  let s = clean;
  for (let i = 0; i < 3; i++) {
    const r = run(s, { deferred: true, truncated: true });
    if (i === 2) {
      assert.deepEqual(r.notify, ['truncated']);
    }
    s = r.commit(new Set(r.notify)).status;
  }
  assert.deepEqual([s.defer, s.trunc, s.ta], [3, 3, true]);
  const calm = run(s);
  assert.deepEqual([calm.commit().status.defer, calm.commit().status.trunc, calm.commit().status.ta], [0, 0, false]);

  const full = run(clean, { saturated: true });
  assert.deepEqual(full.notify, ['saturated']);
  const stillFull = run(full.commit(new Set(['saturated'])).status, { saturated: true });
  assert.deepEqual(stillFull.notify, [], 'alerted once per saturation period');
});
