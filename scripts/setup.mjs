#!/usr/bin/env node
/**
 * Creates or updates (idempotently, by rule `ref`) the Cloudflare side of the honeypot:
 *   - IP list `honeypot_ban` (account level)
 *   - custom rule `honeypot_ban_block`      ban list → block (or managed challenge in trial mode)
 *   - custom rule `honeypot_ban_challenge`  ban list + home country → managed challenge (shared IPs)
 *   - custom rule `honeypot_trap`           clearly malicious paths → edge 404
 *
 * Usage:
 *   CF_API_TOKEN=… CF_ACCOUNT_ID=… CF_ZONE_ID=… node scripts/setup.mjs [--mode=challenge|block]
 *     [--home-country=HU] [--list=honeypot_ban] [--position=top|bottom] [--dry-run]
 *
 * Token permissions: Account › Account Filter Lists › Edit, Zone › Zone WAF › Edit.
 */
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { createClient } from '../src/cloudflare.mjs';
import { buildTrapExpression } from '../src/trap.mjs';

export const REFS = { block: 'honeypot_ban_block', challenge: 'honeypot_ban_challenge', trap: 'honeypot_trap' };
const PHASE = 'http_request_firewall_custom';

export function loadSpec() {
  return JSON.parse(readFileSync(new URL('../config/trap-paths.json', import.meta.url), 'utf8'));
}

export function desiredRules({ listName, mode, homeCountry, trapExpression }) {
  if (!/^[A-Za-z0-9_]{1,50}$/.test(listName)) {
    throw new Error(`Invalid list name: ${listName}`);
  }
  if (homeCountry && !/^[A-Z]{2}$/.test(homeCountry)) {
    throw new Error(`Invalid home country (ISO 3166-1 alpha-2, e.g. HU): ${homeCountry}`);
  }
  if (!['challenge', 'block'].includes(mode)) {
    throw new Error(`Invalid mode: ${mode} (challenge or block)`);
  }

  const banned = `ip.src in $${listName} and not cf.client.bot`;
  const rules = [
    {
      ref: REFS.block,
      description: mode === 'block' ? 'Honeypot ban: block' : 'Honeypot ban: managed challenge (trial mode)',
      expression: `(${banned}${homeCountry ? ` and ip.geoip.country ne "${homeCountry}"` : ''})`,
      action: mode === 'block' ? 'block' : 'managed_challenge',
      enabled: true,
    },
  ];
  if (homeCountry) {
    rules.push({
      ref: REFS.challenge,
      description: `Honeypot ban: managed challenge in ${homeCountry} (shared mobile IPs)`,
      expression: `(${banned} and ip.geoip.country eq "${homeCountry}")`,
      action: 'managed_challenge',
      enabled: true,
    });
  }
  rules.push({
    ref: REFS.trap,
    description: 'Honeypot trap: clearly malicious probes (edge 404)',
    expression: trapExpression,
    action: 'block',
    action_parameters: { response: { status_code: 404, content_type: 'text/plain', content: 'Not Found' } },
    enabled: true,
  });
  return rules;
}

async function getEntrypoint(client, zoneId) {
  try {
    return (await client.call('GET', `/zones/${zoneId}/rulesets/phases/${PHASE}/entrypoint`)).result;
  } catch (error) {
    if (error.status === 404) {
      return null;
    }
    throw error;
  }
}

export async function setup({ client, accountId, zoneId, listName = 'honeypot_ban', mode = 'challenge', homeCountry = '', position = 'top', trapExpression }) {
  const rules = desiredRules({ listName, mode, homeCountry, trapExpression });

  let list = await client.findList(accountId, listName);
  const listCreated = !list;
  if (!list) {
    list = await client.createList(accountId, listName, 'Sources that hit the honeypot trap. Managed by honeypot-sync; entries expire automatically.');
  }

  let ruleset = await getEntrypoint(client, zoneId);
  const changes = [];
  if (!ruleset) {
    ruleset = (await client.call('PUT', `/zones/${zoneId}/rulesets/phases/${PHASE}/entrypoint`, { body: { rules } })).result;
    changes.push(...rules.map((r) => `created ${r.ref}`));
  } else {
    const existing = new Map((ruleset.rules || []).map((r) => [r.ref, r]));
    let previousId = null;
    for (const rule of rules) {
      const current = existing.get(rule.ref);
      if (current) {
        ruleset = (await client.call('PATCH', `/zones/${zoneId}/rulesets/${ruleset.id}/rules/${current.id}`, { body: rule })).result;
        changes.push(`updated ${rule.ref}`);
      } else {
        const where = previousId ? { after: previousId } : position === 'top' ? { before: '' } : null;
        ruleset = (await client.call('POST', `/zones/${zoneId}/rulesets/${ruleset.id}/rules`, { body: where ? { ...rule, position: where } : rule })).result;
        changes.push(`created ${rule.ref}`);
      }
      previousId = ruleset.rules.find((r) => r.ref === rule.ref)?.id || previousId;
    }
    const stale = !homeCountry && existing.get(REFS.challenge);
    if (stale) {
      ruleset = (await client.call('DELETE', `/zones/${zoneId}/rulesets/${ruleset.id}/rules/${stale.id}`)).result;
      changes.push(`deleted ${REFS.challenge}`);
    }
  }

  const trap = (ruleset.rules || []).find((r) => r.ref === REFS.trap);
  if (!trap) {
    throw new Error('Trap rule not found after setup');
  }
  return { listId: list.id, listName, listCreated, trapRuleId: trap.id, rulesetId: ruleset.id, mode, changes };
}

function args(argv) {
  const out = {};
  for (const a of argv) {
    const m = /^--([a-z-]+)(?:=(.*))?$/.exec(a);
    if (!m) {
      throw new Error(`Unknown argument: ${a}`);
    }
    out[m[1]] = m[2] ?? true;
  }
  return out;
}

async function main() {
  const a = args(process.argv.slice(2));
  const options = {
    listName: a.list || process.env.LIST_NAME || 'honeypot_ban',
    mode: a.mode || process.env.MODE || 'challenge',
    homeCountry: String(a['home-country'] ?? process.env.HOME_COUNTRY ?? '').toUpperCase(),
    position: a.position || 'top',
    trapExpression: buildTrapExpression(loadSpec()),
  };

  if (a['dry-run']) {
    console.log(JSON.stringify(desiredRules(options), null, 2));
    return;
  }
  for (const key of ['CF_API_TOKEN', 'CF_ACCOUNT_ID', 'CF_ZONE_ID']) {
    if (!process.env[key]) {
      throw new Error(`Missing environment variable: ${key}`);
    }
  }
  const result = await setup({
    client: createClient({ token: process.env.CF_API_TOKEN }),
    accountId: process.env.CF_ACCOUNT_ID,
    zoneId: process.env.CF_ZONE_ID,
    ...options,
  });
  console.log(result.changes.map((c) => `  ${c}`).join('\n'));
  console.log(`\nMode: ${result.mode}. Put these into worker/wrangler.toml [vars]:\n`);
  console.log(`ACCOUNT_ID = "${process.env.CF_ACCOUNT_ID}"\nZONE_ID = "${process.env.CF_ZONE_ID}"\nLIST_ID = "${result.listId}"\nTRAP_RULE_ID = "${result.trapRuleId}"`);
}

if (import.meta.url === pathToFileURL(process.argv[1] || '').href) {
  main().catch((error) => {
    console.error(`Setup failed: ${error.message}`);
    process.exit(1);
  });
}
