#!/usr/bin/env node
/**
 * Creates or updates (idempotently, by rule `ref`) the Cloudflare side of the honeypot:
 *   - IP list `honeypot_ban`    managed by the Worker (entries expire)
 *   - IP list `honeypot_allow`  never banned: payment gateways, webhooks, your office / VPN (edit by hand)
 *   - custom rules, in this order, after your existing rules by default:
 *       honeypot_trap_ban       ban-tier paths (not verified bots) → edge 404; feeds the ban list
 *       honeypot_trap_block     block-tier paths, ban-tier paths of verified bots → edge 404
 *       honeypot_ban_block      banned sources → block (managed challenge in trial mode)
 *       honeypot_ban_challenge  banned sources in the home country → managed challenge (shared IPs)
 *
 * Usage:
 *   CF_API_TOKEN=… CF_ACCOUNT_ID=… CF_ZONE_ID=… node scripts/setup.mjs [--mode=challenge|block]
 *     [--home-country=HU] [--allow=203.0.113.10,198.51.100.0/24] [--position=bottom|top]
 *     [--list=honeypot_ban] [--allow-list=honeypot_allow] [--dry-run]
 *
 * Token permissions: Account › Account Filter Lists › Edit, Zone › Zone WAF › Edit.
 */
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { createClient } from '../src/cloudflare.mjs';
import { formatCidr, parseCidr } from '../src/ip.mjs';
import { buildTrapExpressions } from '../src/trap.mjs';

export const REFS = {
  trapBan: 'honeypot_trap_ban',
  trapBlock: 'honeypot_trap_block',
  banBlock: 'honeypot_ban_block',
  banChallenge: 'honeypot_ban_challenge',
};
// v1 had a single trap rule; it becomes the ban-tier trap (same rule ID, so TRAP_RULE_ID stays valid).
export const LEGACY_REFS = { honeypot_trap: REFS.trapBan };
const PHASE = 'http_request_firewall_custom';
const NOT_FOUND = { response: { status_code: 404, content_type: 'text/plain', content: 'Not Found' } };

export function loadSpec() {
  return JSON.parse(readFileSync(new URL('../config/trap-paths.json', import.meta.url), 'utf8'));
}

export function desiredRules({ banList, allowList, mode, homeCountry, expressions }) {
  for (const name of [banList, allowList]) {
    if (!/^[A-Za-z0-9_]{1,50}$/.test(name)) {
      throw new Error(`Invalid list name: ${name}`);
    }
  }
  if (homeCountry && !/^[A-Z]{2}$/.test(homeCountry)) {
    throw new Error(`Invalid home country (ISO 3166-1 alpha-2, e.g. HU): ${homeCountry}`);
  }
  if (!['challenge', 'block'].includes(mode)) {
    throw new Error(`Invalid mode: ${mode} (challenge or block)`);
  }

  const banned = `ip.src in $${banList} and not ip.src in $${allowList} and not cf.client.bot`;
  const rules = [
    { ref: REFS.trapBan, description: 'Honeypot trap: secrets / exploit probes (edge 404, source banned)', expression: expressions.ban, action: 'block', action_parameters: NOT_FOUND, enabled: true },
    { ref: REFS.trapBlock, description: 'Honeypot trap: suspicious paths (edge 404, no ban)', expression: expressions.block, action: 'block', action_parameters: NOT_FOUND, enabled: true },
    {
      ref: REFS.banBlock,
      description: mode === 'block' ? 'Honeypot ban: block' : 'Honeypot ban: managed challenge (trial mode)',
      expression: `(${banned}${homeCountry ? ` and ip.geoip.country ne "${homeCountry}"` : ''})`,
      action: mode === 'block' ? 'block' : 'managed_challenge',
      enabled: true,
    },
  ];
  if (homeCountry) {
    rules.push({
      ref: REFS.banChallenge,
      description: `Honeypot ban: managed challenge in ${homeCountry} (shared mobile IPs)`,
      expression: `(${banned} and ip.geoip.country eq "${homeCountry}")`,
      action: 'managed_challenge',
      enabled: true,
    });
  }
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

async function ensureList(client, accountId, name, description) {
  const found = await client.findList(accountId, name);
  return found ? { list: found, created: false } : { list: await client.createList(accountId, name, description), created: true };
}

/**
 * Adds the given entries to the allow list unless they are already present (one bulk operation).
 */
async function seedAllowList(client, accountId, listId, entries) {
  const wanted = entries.map((e) => {
    const c = parseCidr(e);
    if (!c) {
      throw new Error(`Invalid --allow entry: ${e}`);
    }
    return formatCidr(c);
  });
  if (!wanted.length) {
    return [];
  }
  const present = new Set((await client.listItems(accountId, listId)).map((i) => formatCidr(parseCidr(i.ip) || { v: 4, bits: 32, net: 0n })));
  const missing = [...new Set(wanted)].filter((ip) => !present.has(ip));
  if (missing.length) {
    const operationId = await client.appendItems(accountId, listId, missing.map((ip) => ({ ip, comment: 'allowlisted by setup' })));
    const outcome = await client.waitForOperation(accountId, operationId, { attempts: 15 });
    if (outcome.status !== 'completed') {
      throw new Error(`Adding to the allow list ${outcome.status}${outcome.error ? `: ${outcome.error}` : ''}`);
    }
  }
  return missing;
}

export async function setup({ client, accountId, zoneId, banList = 'honeypot_ban', allowList = 'honeypot_allow', allow = [], mode = 'challenge', homeCountry = '', position = 'bottom', expressions }) {
  const rules = desiredRules({ banList, allowList, mode, homeCountry, expressions });
  const changes = [];

  // Lists first: rules that reference a missing list are rejected.
  const ban = await ensureList(client, accountId, banList, 'Sources that hit the honeypot trap. Managed by honeypot-sync; entries expire automatically.');
  const allowed = await ensureList(client, accountId, allowList, 'Never banned by the honeypot: payment gateways, webhooks, office / VPN. Edit by hand.');
  if (ban.created) changes.push(`created list ${banList}`);
  if (allowed.created) changes.push(`created list ${allowList}`);
  const seeded = await seedAllowList(client, accountId, allowed.list.id, allow);
  if (seeded.length) changes.push(`allowlisted ${seeded.join(', ')}`);

  let ruleset = await getEntrypoint(client, zoneId);
  if (!ruleset) {
    ruleset = (await client.call('PUT', `/zones/${zoneId}/rulesets/phases/${PHASE}/entrypoint`, { body: { rules } })).result;
    changes.push(...rules.map((r) => `created ${r.ref}`));
  } else {
    const ours = new Set([...Object.values(REFS), ...Object.keys(LEGACY_REFS)]);
    const byRef = new Map();
    for (const r of ruleset.rules || []) {
      const ref = LEGACY_REFS[r.ref] || r.ref;
      if (ours.has(r.ref) && !(byRef.has(ref) && r.ref in LEGACY_REFS)) {
        byRef.set(ref, r);
      }
    }
    const foreign = (ruleset.rules || []).filter((r) => !ours.has(r.ref));
    const anchor = position === 'top' || !foreign.length ? { before: '' } : { after: foreign[foreign.length - 1].id };

    let previousId = null;
    const kept = new Set();
    for (const rule of rules) {
      const where = previousId ? { after: previousId } : anchor;
      const current = byRef.get(rule.ref);
      let id;
      if (current) {
        // A migrated v1 rule keeps its original ref (refs are not rewritten), and so its rule ID.
        ruleset = (await client.call('PATCH', `/zones/${zoneId}/rulesets/${ruleset.id}/rules/${current.id}`, { body: { ...rule, ref: current.ref, position: where } })).result;
        changes.push(current.ref === rule.ref ? `updated ${rule.ref}` : `migrated ${current.ref} → ${rule.ref}`);
        id = current.id;
      } else {
        ruleset = (await client.call('POST', `/zones/${zoneId}/rulesets/${ruleset.id}/rules`, { body: { ...rule, position: where } })).result;
        changes.push(`created ${rule.ref}`);
        id = ruleset.rules.find((r) => r.ref === rule.ref)?.id;
      }
      kept.add(id);
      previousId = id || previousId;
    }

    // Stale rules: the home-country rule when no home country is set, leftover legacy duplicates.
    for (const r of [...(ruleset.rules || [])]) {
      if (ours.has(r.ref) && !kept.has(r.id)) {
        ruleset = (await client.call('DELETE', `/zones/${zoneId}/rulesets/${ruleset.id}/rules/${r.id}`)).result;
        changes.push(`deleted ${r.ref}`);
      }
    }
  }

  const trap = (ruleset.rules || []).find((r) => (LEGACY_REFS[r.ref] || r.ref) === REFS.trapBan);
  if (!trap) {
    throw new Error('Trap rule not found after setup');
  }
  return { banListId: ban.list.id, allowListId: allowed.list.id, trapRuleId: trap.id, rulesetId: ruleset.id, mode, changes };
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
    banList: a.list || process.env.LIST_NAME || 'honeypot_ban',
    allowList: a['allow-list'] || process.env.ALLOW_LIST_NAME || 'honeypot_allow',
    allow: String(a.allow || '').split(/[\s,]+/).filter(Boolean),
    mode: a.mode || process.env.MODE || 'challenge',
    homeCountry: String(a['home-country'] ?? process.env.HOME_COUNTRY ?? '').toUpperCase(),
    position: a.position || 'bottom',
    expressions: buildTrapExpressions(loadSpec()),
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
  console.log(
    [
      `ACCOUNT_ID = "${process.env.CF_ACCOUNT_ID}"`,
      `ZONE_ID = "${process.env.CF_ZONE_ID}"`,
      `LIST_ID = "${result.banListId}"`,
      `ALLOW_LIST_ID = "${result.allowListId}"`,
      `TRAP_RULE_ID = "${result.trapRuleId}"`,
    ].join('\n'),
  );
}

if (import.meta.url === pathToFileURL(process.argv[1] || '').href) {
  main().catch((error) => {
    console.error(`Setup failed: ${error.message}`);
    process.exit(1);
  });
}
