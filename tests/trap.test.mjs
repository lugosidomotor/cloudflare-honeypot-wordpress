import assert from 'node:assert/strict';
import { test } from 'node:test';
import { buildTrapExpression, matchesTrap, validateSpec } from '../src/trap.mjs';
import { loadSpec } from '../scripts/setup.mjs';

const spec = loadSpec();

// Real probes seen in production logs.
const MALICIOUS = [
  '/.env', '/.env.save', '/.env.local', '/.env.production', '/.env.backup1', '/mailjet/.env', '/backup/.env', '/backups/.env',
  '/.git/config', '/.git/HEAD', '/.git/.env', '/.svn/entries', '/.hg/hgrc', '/.aws/credentials', '/.ssh/id_rsa',
  '/.vscode/sftp.json', '/.DS_Store', '/.htpasswd', '/wp-content/plugins/some-plugin/.htaccess',
  '/wp-config.php', '/wp-config.php~', '/wp-config.php.bak', '/WP-CONFIG.PHP.OLD', '/wp-config.php.swp',
  '/phpinfo.php', '/webmail/phpinfo.php', '/qa/PHPINFO.php', '/info.php', '/INFO.PHP', '/phpinfo.php.bak',
  '/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php', '/cgi-bin/luci', '/ALFA_DATA/alfacgiapi/perl.alfa',
  '/db.sql', '/backup.sql.gz', '/wordpress.SQL', '/database.sqlite',
  '/wp-admin/setup-config.php', '/wp-admin/install.php',
];

// Legitimate traffic of a WordPress / WooCommerce shop that must never be trapped.
const LEGIT = [
  '/', '/shop/', '/shop/chairs/shelly-dining-chair/', '/shop/bar-stools/shelly-70-bar-stool/',
  '/product-category/furniture/sofas/', '/product-category/lamps/info-lamp/', '/my-account/orders/', '/checkout/',
  '/.well-known/security.txt', '/.well-known/acme-challenge/abc123', '/.well-known/apple-app-site-association',
  '/wp-login.php', '/xmlrpc.php', '/wp-admin/', '/wp-admin/admin-ajax.php', '/wp-json/wc/store/v1/cart',
  '/wp-content/uploads/2024/05/infographic.png', '/wp-content/uploads/2024/05/backup-chair.jpg',
  '/wp-content/plugins/woocommerce/assets/js/frontend/cart.min.js', '/wp-includes/js/jquery/jquery.min.js',
  '/blog/mysql-tips/', '/admin-desk/', '/backup-sofa/', '/feed/', '/sitemap_index.xml', '/robots.txt', '/favicon.ico',
  '/information/', '/shop/info-php-stand/',
];

test('every observed probe is trapped', () => {
  for (const path of MALICIOUS) {
    assert.equal(matchesTrap(path, spec), true, path);
  }
});

test('legitimate shop traffic is never trapped (including "shell", "admin", "backup", "info" lookalikes)', () => {
  for (const path of LEGIT) {
    assert.equal(matchesTrap(path, spec), false, path);
  }
});

test('expression uses only plan-independent operators and excludes verified bots', () => {
  const expr = buildTrapExpression(spec);
  assert.doesNotMatch(expr, /\bmatches\b|~/, 'regular expressions need Business or higher');
  assert.match(expr, /and not cf\.client\.bot$/);
  assert.match(expr, /not starts_with\(http\.request\.uri\.path, "\/\.well-known\/"\)/);
  let depth = 0;
  for (const ch of expr) {
    depth += ch === '(' ? 1 : ch === ')' ? -1 : 0;
    assert.ok(depth >= 0, 'balanced parentheses');
  }
  assert.equal(depth, 0);
});

test('expression and matcher come from the same data', () => {
  const custom = { dotfiles: { enabled: false }, patterns: [{ type: 'contains', value: 'Evil', lower: true }], excludeVerifiedBots: false };
  assert.equal(buildTrapExpression(custom), '(lower(http.request.uri.path) contains "evil")');
  assert.equal(matchesTrap('/x/EVIL/y', custom), true);
  assert.equal(matchesTrap('/x/good', custom), false);
});

test('invalid specs are rejected', () => {
  assert.throws(() => validateSpec({ patterns: [{ type: 'regex', value: 'x' }] }), /Unknown trap pattern type/);
  assert.throws(() => validateSpec({ patterns: [{ type: 'contains', value: 'a"b' }] }), /Unsupported trap value/);
  assert.throws(() => validateSpec({ patterns: [{ type: 'wildcard', value: '*x', lower: true }] }), /already case-insensitive/);
  assert.throws(() => buildTrapExpression({ dotfiles: { enabled: false }, patterns: [] }), /matches nothing/);
});
