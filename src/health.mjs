/**
 * Health tracking without extra storage: the last successful run and the number of consecutive failures
 * are kept in the ban list's description ("… [honeypot-sync ok=… failures=… alerted=…]"), visible in the
 * dashboard. Alerts go to an optional webhook (e.g. an ntfy topic URL).
 */

const TAG = /\s*\[honeypot-sync [^\]]*\]\s*$/;
const HEARTBEAT_MS = 10 * 60e3;

export function parseStatus(description) {
  const m = /\[honeypot-sync ([^\]]*)\]\s*$/.exec(String(description || ''));
  const fields = Object.fromEntries((m ? m[1] : '').split(/\s+/).filter(Boolean).map((kv) => kv.split('=')));
  const lastOk = Date.parse(fields.ok || '');
  return {
    lastOk: Number.isFinite(lastOk) ? lastOk : null,
    failures: Math.max(0, Number.parseInt(fields.failures, 10) || 0),
    alerted: fields.alerted === '1',
  };
}

export function withStatus(description, { lastOk, failures, alerted }) {
  const base = String(description || '').replace(TAG, '').trim();
  const tag = `[honeypot-sync ok=${lastOk ? new Date(lastOk).toISOString() : '-'} failures=${failures} alerted=${alerted ? 1 : 0}]`;
  return `${base.slice(0, 500 - tag.length - 1)} ${tag}`.trim();
}

/**
 * Next status after a run; `write` says whether the description must be updated, `notify` is
 * 'failing' (once, after `alertAfter` consecutive failures), 'recovered' or null.
 */
export function nextStatus(prev, { ok, now, alertAfter }) {
  if (ok) {
    const status = { lastOk: now, failures: 0, alerted: false };
    const write = prev.failures > 0 || prev.alerted || !prev.lastOk || now - prev.lastOk >= HEARTBEAT_MS;
    return { status, write, notify: prev.alerted ? 'recovered' : null };
  }
  const failures = prev.failures + 1;
  const alert = !prev.alerted && failures >= alertAfter;
  return { status: { lastOk: prev.lastOk, failures, alerted: prev.alerted || alert }, write: true, notify: alert ? 'failing' : null };
}

/**
 * Plain-text POST (ntfy-compatible: the title goes into the "Title" header).
 */
export async function sendNotification(url, { title, message }, doFetch = globalThis.fetch) {
  const res = await doFetch(url, { method: 'POST', headers: { 'Content-Type': 'text/plain; charset=utf-8', Title: title }, body: message });
  if (!res.ok) {
    throw new Error(`Notification failed: HTTP ${res.status}`);
  }
}
