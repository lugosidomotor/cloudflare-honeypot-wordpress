import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { createClient } from '../src/cloudflare.mjs';
import { buildTrapExpression } from '../src/trap.mjs';
import { REFS, desiredRules, loadSpec, setup } from '../scripts/setup.mjs';
import { teardown } from '../scripts/teardown.mjs';
import { mockCloudflare } from './mock-cloudflare.mjs';

const trapExpression = buildTrapExpression(loadSpec());
const run = (cf, options = {}) => setup({ client: createClient({ token: 't', fetch: cf.fetch }), accountId: 'acc', zoneId: 'zone', trapExpression, ...options });
const existingRules = () => [
  { id: 'a'.repeat(32), ref: 'a'.repeat(32), description: 'Existing allow', action: 'skip', expression: '(ip.src eq 192.0.2.1)' },
  { id: 'b'.repeat(32), ref: 'b'.repeat(32), description: 'Existing geo block', action: 'block', expression: '(ip.geoip.continent eq "AN")' },
];

test('rule definitions: trial mode, block mode, home-country challenge', () => {
  const trial = desiredRules({ listName: 'honeypot_ban', mode: 'challenge', homeCountry: 'HU', trapExpression });
  assert.deepEqual(trial.map((r) => [r.ref, r.action]), [[REFS.block, 'managed_challenge'], [REFS.challenge, 'managed_challenge'], [REFS.trap, 'block']]);
  assert.equal(trial[0].expression, '(ip.src in $honeypot_ban and not cf.client.bot and ip.geoip.country ne "HU")');
  assert.equal(trial[1].expression, '(ip.src in $honeypot_ban and not cf.client.bot and ip.geoip.country eq "HU")');
  assert.deepEqual(trial[2].action_parameters.response, { status_code: 404, content_type: 'text/plain', content: 'Not Found' });

  const block = desiredRules({ listName: 'honeypot_ban', mode: 'block', homeCountry: '', trapExpression });
  assert.deepEqual(block.map((r) => [r.ref, r.action]), [[REFS.block, 'block'], [REFS.trap, 'block']]);
  assert.equal(block[0].expression, '(ip.src in $honeypot_ban and not cf.client.bot)');

  assert.throws(() => desiredRules({ listName: 'bad-name', mode: 'block', trapExpression }), /Invalid list name/);
  assert.throws(() => desiredRules({ listName: 'x', mode: 'block', homeCountry: 'Hungary', trapExpression }), /Invalid home country/);
  assert.throws(() => desiredRules({ listName: 'x', mode: 'log', trapExpression }), /Invalid mode/);
});

test('fresh zone: creates the list and the entrypoint with the three rules', async () => {
  const cf = mockCloudflare();
  const result = await run(cf, { homeCountry: 'HU' });
  assert.equal(result.listCreated, true);
  assert.equal(cf.state.lists[0].name, 'honeypot_ban');
  assert.deepEqual(cf.state.ruleset.rules.map((r) => r.ref), [REFS.block, REFS.challenge, REFS.trap]);
  assert.equal(result.trapRuleId, cf.state.ruleset.rules[2].id);
});

test('existing rules: inserted at the top in order, other rules untouched; rerun only updates', async () => {
  const cf = mockCloudflare({ rules: existingRules() });
  await run(cf, { homeCountry: 'HU' });
  assert.deepEqual(cf.state.ruleset.rules.map((r) => r.ref), [REFS.block, REFS.challenge, REFS.trap, 'a'.repeat(32), 'b'.repeat(32)]);
  const ids = cf.state.ruleset.rules.map((r) => r.id);

  const second = await run(cf, { homeCountry: 'HU', mode: 'block' });
  assert.deepEqual(second.changes, [`updated ${REFS.block}`, `updated ${REFS.challenge}`, `updated ${REFS.trap}`]);
  assert.deepEqual(cf.state.ruleset.rules.map((r) => r.id), ids, 'no duplicates, same rules');
  assert.equal(cf.state.ruleset.rules[0].action, 'block');
  assert.equal(cf.state.lists.length, 1, 'list reused');
});

test('position=bottom appends after the existing rules; dropping the home country removes its rule', async () => {
  const cf = mockCloudflare({ rules: existingRules() });
  await run(cf, { homeCountry: 'HU', position: 'bottom' });
  assert.deepEqual(cf.state.ruleset.rules.map((r) => r.ref), ['a'.repeat(32), 'b'.repeat(32), REFS.block, REFS.challenge, REFS.trap]);
  const result = await run(cf, { homeCountry: '' });
  assert.ok(result.changes.includes(`deleted ${REFS.challenge}`));
  assert.ok(!cf.state.ruleset.rules.some((r) => r.ref === REFS.challenge));
});

test('teardown removes only the honeypot rules, and the list on request', async () => {
  const cf = mockCloudflare({ rules: existingRules() });
  await run(cf, { homeCountry: 'HU' });
  const removed = await teardown({ client: createClient({ token: 't', fetch: cf.fetch }), accountId: 'acc', zoneId: 'zone', deleteList: true });
  assert.deepEqual(removed, [REFS.block, REFS.challenge, REFS.trap, 'list honeypot_ban']);
  assert.deepEqual(cf.state.ruleset.rules.map((r) => r.ref), ['a'.repeat(32), 'b'.repeat(32)]);
  assert.equal(cf.state.lists.length, 0);
});

test('README shows exactly the generated trap expression', () => {
  const readme = readFileSync(new URL('../README.md', import.meta.url), 'utf8');
  assert.ok(readme.includes(trapExpression), 'run `npm run expression` and update the README');
});
