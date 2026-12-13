/**
 * Health tracking without extra storage: the run state is kept in the ban list's description
 * ("… [honeypot-sync ok=… failures=… alerted=… op=… defer=… trunc=… ta=… full=…]"), visible in the dashboard.
 *
 *   ok        last fully successful run
 *   failures  consecutive failed runs           alerted  "failing" alert delivered (1) or not (0)
 *   op        list operation still pending      defer    consecutive runs that could not write
 *   trunc     consecutive truncated event reads ta       "truncated" alert delivered
 *   full      "list full" alert delivered while the list stays saturated
 *
 * Alert flags are only set after the notification was actually delivered, so a failed delivery is retried.
 */

const TAG = /\s*\[honeypot-sync [^\]]*\]\s*$/;
const HEARTBEAT_MS = 10 * 60e3;

export function parseStatus(description) {
  const m = /\[honeypot-sync ([^\]]*)\]\s*$/.exec(String(description || ''));
  const f = Object.fromEntries((m ? m[1] : '').split(/\s+/).filter(Boolean).map((kv) => kv.split('=')));
  const int = (v) => Math.max(0, Number.parseInt(v, 10) || 0);
  const lastOk = Date.parse(f.ok || '');
  return {
    lastOk: Number.isFinite(lastOk) ? lastOk : null,
    failures: int(f.failures),
    alerted: f.alerted === '1',
    op: f.op && f.op !== '-' ? f.op : null,
    defer: int(f.defer),
    trunc: int(f.trunc),
    ta: f.ta === '1',
    full: f.full === '1',
  };
}

export function withStatus(description, s) {
  const base = String(description || '').replace(TAG, '').trim();
  const tag = `[honeypot-sync ok=${s.lastOk ? new Date(s.lastOk).toISOString() : '-'} failures=${s.failures} alerted=${s.alerted ? 1 : 0} op=${s.op || '-'} defer=${s.defer} trunc=${s.trunc} ta=${s.ta ? 1 : 0} full=${s.full ? 1 : 0}]`;
  return `${base.slice(0, Math.max(0, 500 - tag.length - 1))} ${tag}`.trim();
}

const STATE_KEYS = ['failures', 'alerted', 'op', 'defer', 'trunc', 'ta', 'full'];

/**
 * Next status after a run. Returns the draft status, the notifications it calls for, and `commit(sent)`,
 * which applies the delivery results (alert flags only for delivered notifications) and tells whether the
 * description must be written.
 *
 * @param {object} prev     parsed previous status
 * @param {object} run      { ok, now, alertAfter, op, deferred, truncated, saturated }
 */
export function nextStatus(prev, { ok, now, alertAfter, op = null, deferred = false, truncated = false, saturated = false }) {
  const status = {
    lastOk: ok ? now : prev.lastOk,
    failures: ok ? 0 : prev.failures + 1,
    alerted: ok ? false : prev.alerted,
    op,
    defer: deferred ? prev.defer + 1 : 0,
    trunc: truncated ? prev.trunc + 1 : 0,
    ta: truncated ? prev.ta : false,
    full: saturated ? prev.full : false,
  };

  const notify = [];
  if (ok && prev.alerted) {
    notify.push('recovered');
  }
  if (!ok && !prev.alerted && status.failures >= alertAfter) {
    notify.push('failing');
  }
  if (truncated && !prev.ta && status.trunc >= alertAfter) {
    notify.push('truncated');
  }
  if (saturated && !prev.full) {
    notify.push('saturated');
  }

  const commit = (sent = new Set()) => {
    const final = { ...status };
    if (sent.has('failing')) final.alerted = true;
    if (sent.has('truncated')) final.ta = true;
    if (sent.has('saturated')) final.full = true;
    const changed = STATE_KEYS.some((k) => final[k] !== prev[k]);
    const heartbeatDue = ok && (!prev.lastOk || now - prev.lastOk >= HEARTBEAT_MS);
    return { status: final, write: changed || heartbeatDue };
  };

  return { status, notify, commit };
}

/**
 * Plain-text POST (ntfy-compatible: the title goes into the "Title" header). Titles must be ASCII.
 */
export async function sendNotification(url, { title, message }, doFetch = globalThis.fetch) {
  const res = await doFetch(url, { method: 'POST', headers: { 'Content-Type': 'text/plain; charset=utf-8', Title: title }, body: message });
  if (!res.ok) {
    throw new Error(`Notification failed: HTTP ${res.status}`);
  }
}
