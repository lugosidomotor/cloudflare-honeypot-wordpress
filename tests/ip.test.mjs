import assert from 'node:assert/strict';
import { test } from 'node:test';
import { banTarget, covers, formatCidr, parseAllowlist, parseCidr, parseIp } from '../src/ip.mjs';

test('parses IPv4 and IPv6, rejects garbage', () => {
  assert.equal(parseIp('203.0.113.7').v, 4);
  assert.equal(parseIp('2a03:2880:16ff:55::').v, 6);
  assert.equal(parseIp('::1').v, 6);
  assert.equal(parseIp('::ffff:192.0.2.1').v, 6);
  for (const bad of ['', '256.1.1.1', '01.2.3.4', '1.2.3', '1:2:3:4:5:6:7:8:9', '1::2::3', 'fe80::1%eth0', 'abc', null, '12345::']) {
    assert.equal(parseIp(bad), null, String(bad));
  }
});

test('canonical formatting and CIDR normalization', () => {
  assert.equal(formatCidr(parseCidr('203.0.113.7')), '203.0.113.7');
  assert.equal(formatCidr(parseCidr('203.0.113.77/24')), '203.0.113.0/24');
  assert.equal(formatCidr(parseCidr('2001:0DB8:0000:0000:0001:0000:0000:0001')), '2001:db8::1:0:0:1');
  assert.equal(formatCidr(parseCidr('2001:db8:1:2:3:4:5:6/64')), '2001:db8:1:2::/64');
  assert.equal(formatCidr(parseCidr('::/0')), '::/0');
  assert.equal(parseCidr('1.2.3.4/33'), null);
  assert.equal(parseCidr('1.2.3.4/x'), null);
  assert.equal(parseCidr('2001:db8::/129'), null);
});

test('ban target: IPv4 address, IPv6 /64 network', () => {
  assert.equal(banTarget('176.65.132.131').key, '176.65.132.131');
  assert.equal(banTarget('2a03:2880:16ff:55:1234:5678:9abc:def0').key, '2a03:2880:16ff:55::/64');
  assert.equal(banTarget('2a03:2880:16ff:55::1', 48).key, '2a03:2880:16ff::/48');
  assert.equal(banTarget('nope'), null);
});

test('coverage checks', () => {
  const net = parseCidr('198.51.100.0/24');
  assert.ok(covers(net, '198.51.100.200'));
  assert.ok(!covers(net, '198.51.101.1'));
  assert.ok(!covers(net, '2001:db8::1'));
  const v6 = parseCidr('2001:db8:1:2::/64');
  assert.ok(covers(v6, '2001:db8:1:2:ffff::1'));
  assert.ok(covers(v6, parseCidr('2001:db8:1:2::/80')));
  assert.ok(!covers(v6, parseCidr('2001:db8:1::/48')));
});

test('allowlist parsing', () => {
  const allow = parseAllowlist(' 203.0.113.10, 198.51.100.0/24\n2001:db8::/32 ');
  assert.equal(allow.length, 3);
  assert.deepEqual(parseAllowlist(''), []);
  assert.throws(() => parseAllowlist('203.0.113.10, nonsense'), /Invalid ALLOWLIST entry: nonsense/);
});

test('overlap and index lookups', async () => {
  const { overlaps, buildIndex } = await import('../src/ip.mjs');
  assert.ok(overlaps(parseCidr('2001:db8:1::/64'), parseCidr('2001:db8:1::1')));
  assert.ok(overlaps(parseCidr('2001:db8:1::1'), parseCidr('2001:db8:1::/64')));
  assert.ok(!overlaps(parseCidr('2001:db8:1::/64'), parseCidr('2001:db8:2::1')));
  assert.ok(!overlaps(parseCidr('10.0.0.0/8'), parseCidr('2001:db8::1')));
  const index = buildIndex([parseCidr('192.0.2.7'), parseCidr('198.51.100.0/24'), parseCidr('2001:db8:1::/64'), null]);
  assert.equal(index.size, 3);
  assert.ok(index.covers(parseCidr('192.0.2.7')));
  assert.ok(!index.covers(parseCidr('192.0.2.8')));
  assert.ok(index.covers(parseCidr('198.51.100.99')));
  assert.ok(index.covers(parseCidr('2001:db8:1::abcd')));
  assert.ok(index.covers(parseCidr('2001:db8:1::/80')));
  assert.ok(!index.covers(parseCidr('2001:db8:1::/48')), 'a wider network is not covered by a narrower entry');
});
