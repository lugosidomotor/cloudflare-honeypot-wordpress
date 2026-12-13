/**
 * honeypot-sync: a cron-only Worker (no routes, no workers.dev URL). Every minute it adds the sources
 * of new trap hits to the ban list and removes expired or allowlisted entries. Logs one JSON line per
 * run; a failed run is also marked as failed in the Workers dashboard.
 */
import { runSync } from '../src/sync.mjs';

export default {
  async scheduled(controller, env, ctx) {
    ctx.waitUntil(
      runSync(env, { now: controller.scheduledTime }).then(
        (report) => {
          if (report.ok) {
            console.log(JSON.stringify({ honeypot: 'ok', ...report }));
            return;
          }
          console.error(JSON.stringify({ honeypot: 'error', ...report }));
          throw new Error(report.errors.join('; '));
        },
        (error) => {
          console.error(JSON.stringify({ honeypot: 'error', message: String(error?.message || error) }));
          throw error;
        },
      ),
    );
  },

  async fetch() {
    return new Response('Not Found', { status: 404 });
  },
};
