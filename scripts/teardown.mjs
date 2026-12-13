#!/usr/bin/env node
/**
 * Removes the honeypot rules (and with --delete-list, the ban list). The kill switch for emergencies is
 * simpler: disable the two ban rules in the dashboard, or empty the list.
 *
 *   CF_API_TOKEN=… CF_ACCOUNT_ID=… CF_ZONE_ID=… node scripts/teardown.mjs [--list=honeypot_ban] [--delete-list]
 */
import { pathToFileURL } from 'node:url';
import { createClient } from '../src/cloudflare.mjs';
import { REFS } from './setup.mjs';

export async function teardown({ client, accountId, zoneId, listName = 'honeypot_ban', deleteList = false }) {
  const removed = [];
  let ruleset = null;
  try {
    ruleset = (await client.call('GET', `/zones/${zoneId}/rulesets/phases/http_request_firewall_custom/entrypoint`)).result;
  } catch (error) {
    if (error.status !== 404) {
      throw error;
    }
  }
  const refs = new Set(Object.values(REFS));
  for (const rule of ruleset?.rules || []) {
    if (refs.has(rule.ref)) {
      await client.call('DELETE', `/zones/${zoneId}/rulesets/${ruleset.id}/rules/${rule.id}`);
      removed.push(rule.ref);
    }
  }
  if (deleteList) {
    const list = await client.findList(accountId, listName);
    if (list) {
      await client.call('DELETE', `/accounts/${accountId}/rules/lists/${list.id}`);
      removed.push(`list ${listName}`);
    }
  }
  return removed;
}

if (import.meta.url === pathToFileURL(process.argv[1] || '').href) {
  const argv = process.argv.slice(2);
  const listArg = argv.find((a) => a.startsWith('--list='));
  teardown({
    client: createClient({ token: process.env.CF_API_TOKEN }),
    accountId: process.env.CF_ACCOUNT_ID,
    zoneId: process.env.CF_ZONE_ID,
    listName: listArg ? listArg.slice(7) : 'honeypot_ban',
    deleteList: argv.includes('--delete-list'),
  })
    .then((removed) => console.log(removed.length ? `Removed: ${removed.join(', ')}` : 'Nothing to remove.'))
    .catch((error) => {
      console.error(`Teardown failed: ${error.message}`);
      process.exit(1);
    });
}
