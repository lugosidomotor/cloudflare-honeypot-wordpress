import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { createClient } from '../src/cloudflare.mjs';
import { buildTrapExpressions } from '../src/trap.mjs';
import { LEGACY_REFS, REFS, desiredRules, loadSpec, preflight, setup } from '../scripts/setup.mjs';
import { teardown } from '../scripts/teardown.mjs';
import { mockCloudflare } from './mock-cloudflare.mjs';

const expressions = buildTrapExpressions(loadSpec());
const client = (cf) => createClient({ token: 't', fetch: cf.fetch, sleep: async () => {} });
const run = (cf, options = {}) => setup({ client: client(cf), accountId: 'acc', zoneId: 'zone', expressions, ...options });
const noLists = () => mockCloudflare({ lists: [] });
const A = 'a'.repeat(32);
const B = 'b'.repeat(32);
const existingRules = () => [
  { id: A, ref: A, description: 'Barion allow', action: 'skip', expression: '(ip.src eq 192.0.2.1)' },
  { id: B, ref: B, description: 'Geo block', action: 'block', expression: '(ip.geoip.continent eq "AN")' },
];
const refs = (cf) => cf.state.ruleset.rules.map((r) => r.ref);
const ORDER = [REFS.trapBan, REFS.trapBlock, REFS.banBlock, REFS.banChallenge];

test('rule definitions: order, allowlist exclusion, trial / block mode, home country', () => {
  const trial = desiredRules({ banList: 'honeypot_ban', allowList: 'honeypot_allow', mode: 'challenge', homeCountry: 'HU', expressions });
  assert.deepEqual(trial.map((r) => [r.ref, r.action]), [[REFS.trapBan, 'block'], [REFS.trapBlock, 'block'], [REFS.banBlock, 'managed_challenge'], [REFS.banChallenge, 'managed_challenge']]);
  assert.equal(trial[2].expression, '((ip.src in $honeypot_ban or ip.src in $honeypot_permanent) and not ip.src in $honeypot_allow and not cf.client.bot and ip.geoip.country ne "HU")');
  assert.equal(trial[3].expression, '((ip.src in $honeypot_ban or ip.src in $honeypot_permanent) and not ip.src in $honeypot_allow and not cf.client.bot and ip.geoip.country eq "HU")');
  assert.equal(trial[0].expression, expressions.ban);
  assert.equal(trial[1].expression, expressions.block);
  assert.deepEqual(trial[0].action_parameters.response, { status_code: 404, content_type: 'text/plain', content: 'Not Found' });

  const block = desiredRules({ banList: 'honeypot_ban', allowList: 'honeypot_allow', mode: 'block', homeCountry: '', expressions });
  assert.deepEqual(block.map((r) => r.ref), [REFS.trapBan, REFS.trapBlock, REFS.banBlock]);
  assert.equal(block[2].action, 'block');

  assert.throws(() => desiredRules({ banList: 'bad-name', allowList: 'x', mode: 'block', expressions }), /Invalid list name/);
  assert.throws(() => desiredRules({ banList: 'x', allowList: 'y', mode: 'block', homeCountry: 'Hungary', expressions }), /Invalid home country/);
  assert.throws(() => desiredRules({ banList: 'x', allowList: 'y', mode: 'log', expressions }), /Invalid mode/);
});

test('fresh zone: creates the three lists, seeds the allowlist, creates the entrypoint', async () => {
  const cf = noLists();
  const result = await run(cf, { homeCountry: 'HU', allow: ['203.0.113.10', '198.51.100.7/24'] });
  assert.deepEqual(cf.state.lists.map((l) => l.name), ['honeypot_ban', 'honeypot_permanent', 'honeypot_allow']);
  assert.ok(result.permanentListId);
  assert.deepEqual(cf.state.items[result.allowListId].map((i) => i.ip), ['203.0.113.10', '198.51.100.0/24']);
  assert.deepEqual(refs(cf), ORDER);
  assert.equal(result.trapRuleId, cf.state.ruleset.rules[0].id);
  assert.ok(result.changes.includes('allowlisted 203.0.113.10, 198.51.100.0/24'));
});

test('default placement: after the existing rules (allow / skip rules keep working); rerun only updates', async () => {
  const cf = mockCloudflare({ lists: [], rules: existingRules() });
  await run(cf, { homeCountry: 'HU' });
  assert.deepEqual(refs(cf), [A, B, ...ORDER]);
  const ids = cf.state.ruleset.rules.map((r) => r.id);

  const second = await run(cf, { homeCountry: 'HU', mode: 'block', allow: ['203.0.113.10'] });
  assert.deepEqual(second.changes.filter((c) => c.startsWith('updated')), ORDER.map((r) => `updated ${r}`));
  assert.deepEqual(cf.state.ruleset.rules.map((r) => r.id), ids, 'same rules, no duplicates');
  assert.equal(cf.state.lists.length, 3, 'lists reused');
  const third = await run(cf, { homeCountry: 'HU', mode: 'block', allow: ['203.0.113.10'] });
  assert.ok(!third.changes.some((c) => c.startsWith('allowlisted')), 'allowlist seeding is idempotent');
});

test('updates restore the documented order, wherever the rules were moved', async () => {
  const cf = mockCloudflare({ lists: [], rules: existingRules() });
  await run(cf, { homeCountry: 'HU' });
  const rs = cf.state.ruleset.rules;
  rs.unshift(...rs.splice(rs.findIndex((r) => r.ref === REFS.banChallenge), 1)); // someone dragged it to the top
  await run(cf, { homeCountry: 'HU' });
  assert.deepEqual(refs(cf), [A, B, ...ORDER]);
});

test('position=top puts the honeypot rules first; dropping the home country removes its rule', async () => {
  const cf = mockCloudflare({ lists: [], rules: existingRules() });
  await run(cf, { homeCountry: 'HU', position: 'top' });
  assert.deepEqual(refs(cf), [...ORDER, A, B]);
  const result = await run(cf, { homeCountry: '', position: 'top' });
  assert.ok(result.changes.includes(`deleted ${REFS.banChallenge}`));
  assert.deepEqual(refs(cf), [REFS.trapBan, REFS.trapBlock, REFS.banBlock, A, B]);
});

test('v1 installation is migrated: the old trap rule keeps its ID (TRAP_RULE_ID stays valid)', async () => {
  const legacy = Object.keys(LEGACY_REFS)[0];
  const cf = mockCloudflare({
    lists: [],
    rules: [
      { id: 'c'.repeat(32), ref: REFS.banBlock, description: 'old ban', action: 'managed_challenge', expression: '(ip.src in $honeypot_ban and not cf.client.bot)' },
      { id: 'd'.repeat(32), ref: legacy, description: 'old trap', action: 'block', expression: '(x)' },
      ...existingRules(),
    ],
  });
  const result = await run(cf, { homeCountry: '' });
  assert.equal(result.trapRuleId, 'd'.repeat(32));
  assert.ok(result.changes.includes(`migrated ${legacy} → ${REFS.trapBan}`));
  assert.deepEqual(refs(cf), [A, B, legacy, REFS.trapBlock, REFS.banBlock]);
  const migrated = cf.state.ruleset.rules.find((r) => r.id === 'd'.repeat(32));
  assert.equal(migrated.expression, expressions.ban, 'the old trap rule now carries the ban-tier expression');
  assert.match(cf.state.ruleset.rules.find((r) => r.ref === REFS.banBlock).expression, /not ip\.src in \$honeypot_allow/);

  const again = await run(cf, { homeCountry: '' });
  assert.equal(again.trapRuleId, 'd'.repeat(32), 'still recognised on later runs');
  assert.equal(cf.state.ruleset.rules.length, 5, 'no duplicate trap rule');
});

test('teardown removes only the honeypot rules; the permanent list only with an explicit flag', async () => {
  const cf = mockCloudflare({ lists: [], rules: existingRules() });
  await run(cf, { homeCountry: 'HU' });
  const removed = await teardown({ client: client(cf), accountId: 'acc', zoneId: 'zone', deleteLists: true });
  assert.deepEqual(removed, [...ORDER, 'list honeypot_ban', 'list honeypot_allow']);
  assert.deepEqual(refs(cf), [A, B]);
  assert.deepEqual(cf.state.lists.map((l) => l.name), ['honeypot_permanent'], 'hand-made permanent bans are kept');
  const more = await teardown({ client: client(cf), accountId: 'acc', zoneId: 'zone', deleteLists: true, deletePermanent: true });
  assert.deepEqual(more, ['list honeypot_permanent']);
  assert.equal(cf.state.lists.length, 0);
});

test('preflight: Free plan, list quota, rule quota and wrong list kinds stop the setup before any change', async () => {
  const freeZone = mockCloudflare({ lists: [], plan: 'free' });
  await assert.rejects(run(freeZone), /Preflight failed, nothing was changed:[\s\S]*free plan/);
  assert.deepEqual(freeZone.state.calls.filter((c) => c.method !== 'GET').map((c) => c.path), [], 'no write at all');

  const fullAccount = mockCloudflare({ lists: Array.from({ length: 9 }, (_, i) => ({ id: `l${i}`, name: `other_${i}`, kind: 'ip' })) });
  await assert.rejects(run(fullAccount), /Needs 3 new list\(s\), but the account already has 9 of 10/);

  const manyRules = mockCloudflare({ lists: [], rules: Array.from({ length: 18 }, (_, i) => ({ id: `${i}`.padStart(32, 'e'), ref: `r${i}`, action: 'block', expression: '(x)' })) });
  await assert.rejects(run(manyRules, { homeCountry: 'HU' }), /Needs 4 custom rules, but the zone already has 18 of 20/);

  const wrongKind = mockCloudflare({ lists: [{ id: 'x', name: 'honeypot_allow', kind: 'hostname' }] });
  await assert.rejects(run(wrongKind), /List honeypot_allow exists but is of kind "hostname"/);
});

test('preflight: an unreadable zone plan is a warning, not a stop (Pro limits assumed)', async () => {
  const cf = mockCloudflare({ lists: [], rules: existingRules(), plan: null });
  const check = await preflight({ client: client(cf), accountId: 'acc', zoneId: 'zone', listNames: ['honeypot_ban', 'honeypot_permanent', 'honeypot_allow'], ruleCount: 4 });
  assert.deepEqual([check.plan, check.problems, check.existingRules, check.existingLists], ['unknown', [], 2, 0]);
  assert.match(check.warnings[0], /Zone plan not readable/);
  const result = await run(cf, { homeCountry: 'HU' });
  assert.equal(result.warnings.length, 1);
});

test('README shows exactly the generated trap expressions', () => {
  const readme = readFileSync(new URL('../README.md', import.meta.url), 'utf8');
  assert.ok(readme.includes(expressions.ban), 'run `npm run expression` and update the README (ban)');
  assert.ok(readme.includes(expressions.block), 'run `npm run expression` and update the README (block)');
});
