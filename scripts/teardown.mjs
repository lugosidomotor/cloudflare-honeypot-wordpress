#!/usr/bin/env node
/**
 * Removes the honeypot rules (and with --delete-lists, both lists). The emergency kill switch is simpler:
 * disable the "Honeypot ban" rules in the dashboard, or empty the ban list. Remove the Worker itself with
 * `npx wrangler delete` in the worker folder (do that first, so it cannot write to a list being deleted).
 *
 *   CF_API_TOKEN=… CF_ACCOUNT_ID=… CF_ZONE_ID=… node scripts/teardown.mjs [--delete-lists] [--delete-permanent]
 *     [--list=honeypot_ban] [--allow-list=honeypot_allow] [--permanent-list=honeypot_permanent]
 *
 * --delete-lists removes the ban and allow lists; the permanent list (your hand-made bans) is only removed
 * with --delete-permanent as well.
 */
import { pathToFileURL } from 'node:url';
import { createClient } from '../src/cloudflare.mjs';
import { LEGACY_REFS, REFS } from './setup.mjs';

export async function teardown({ client, accountId, zoneId, banList = 'honeypot_ban', allowList = 'honeypot_allow', permanentList = 'honeypot_permanent', deleteLists = false, deletePermanent = false }) {
  const removed = [];
  let ruleset = null;
  try {
    ruleset = (await client.call('GET', `/zones/${zoneId}/rulesets/phases/http_request_firewall_custom/entrypoint`)).result;
  } catch (error) {
    if (error.status !== 404) {
      throw error;
    }
  }
  const refs = new Set([...Object.values(REFS), ...Object.keys(LEGACY_REFS)]);
  for (const rule of ruleset?.rules || []) {
    if (refs.has(rule.ref)) {
      await client.call('DELETE', `/zones/${zoneId}/rulesets/${ruleset.id}/rules/${rule.id}`);
      removed.push(rule.ref);
    }
  }
  if (deleteLists) {
    for (const name of deletePermanent ? [banList, allowList, permanentList] : [banList, allowList]) {
      const list = await client.findList(accountId, name);
      if (list) {
        await client.call('DELETE', `/accounts/${accountId}/rules/lists/${list.id}`);
        removed.push(`list ${name}`);
      }
    }
  }
  return removed;
}

if (import.meta.url === pathToFileURL(process.argv[1] || '').href) {
  const argv = process.argv.slice(2);
  const value = (name, fallback) => (argv.find((a) => a.startsWith(`--${name}=`)) || '').split('=')[1] || fallback;
  teardown({
    client: createClient({ token: process.env.CF_API_TOKEN }),
    accountId: process.env.CF_ACCOUNT_ID,
    zoneId: process.env.CF_ZONE_ID,
    banList: value('list', 'honeypot_ban'),
    allowList: value('allow-list', 'honeypot_allow'),
    permanentList: value('permanent-list', 'honeypot_permanent'),
    deleteLists: argv.includes('--delete-lists'),
    deletePermanent: argv.includes('--delete-permanent'),
  })
    .then((removed) => console.log(removed.length ? `Removed: ${removed.join(', ')}` : 'Nothing to remove.'))
    .catch((error) => {
      console.error(`Teardown failed: ${error.message}`);
      process.exit(1);
    });
}
