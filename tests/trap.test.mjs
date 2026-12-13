import assert from 'node:assert/strict';
import { test } from 'node:test';
import { buildTrapExpressions, classifyPath, tierCondition, validateSpec } from '../src/trap.mjs';
import { loadSpec } from '../scripts/setup.mjs';

const spec = loadSpec();

// Unambiguous probes (most seen in production logs): edge 404 and ban.
const BAN = [
  '/.env', '/.env.save', '/.env.local', '/.env.production', '/.env.backup1', '/mailjet/.env', '/backup/.env', '/backups/.env',
  '/.well-known/.env', '/.git/config', '/.git/HEAD', '/.git/.env', '/.git', '/repo/.git', '/.gitconfig', '/.git-credentials', '/.svn/entries', '/.hg/hgrc', '/.aws/credentials', '/.ssh/id_rsa',
  '/wp-config.php', '/wp-config.php~', '/wp-config.php.bak', '/WP-CONFIG.PHP.OLD', '/wp-config.php.swp',
  '/phpinfo.php', '/webmail/phpinfo.php', '/qa/PHPINFO.php', '/phpinfo.php.bak',
  '/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php', '/ALFA_DATA/alfacgiapi/perl.alfa', '/wp-includes/alfacgiapi/x',
  '/db.sql', '/backup.sql.gz', '/wordpress.SQL', '/dump.sql.zip', '/site.sql.bz2', '/database.sqlite',
];

// Suspicious, legitimate in rare cases: edge 404, never banned.
const BLOCK = [
  '/.DS_Store', '/.htpasswd', '/.htaccess', '/.gitignore', '/.github/workflows/deploy.yml', '/.gitlab-ci.yml', '/.vscode/sftp.json', '/.idea/workspace.xml', '/wp-content/plugins/some-plugin/.cache/x',
  '/.well-known/acme-challenge/.hidden', '/info.php', '/INFO.PHP', '/cgi-bin/luci', '/wp-admin/install.php', '/wp-admin/install.php?step=1', '/wp-admin/setup-config.php',
];

// Legitimate traffic of a WordPress / WooCommerce shop: never trapped.
const LEGIT = [
  '/', '/shop/', '/shop/chairs/shelly-dining-chair/', '/shop/bar-stools/shelly-70-bar-stool/', '/shop/phpinfo-poster/', '/shop/sql-adapter/',
  '/product-category/furniture/sofas/', '/product-category/lamps/info-lamp/', '/my-account/orders/', '/checkout/',
  '/.well-known/security.txt', '/.well-known/acme-challenge/abc123', '/.well-known/apple-app-site-association',
  '/wp-login.php', '/xmlrpc.php', '/wp-admin/', '/wp-admin/admin-ajax.php', '/wp-json/wc/store/v1/cart',
  '/wp-content/uploads/2024/05/infographic.png', '/wp-content/uploads/2024/05/backup-chair.jpg', '/wp-content/uploads/2024/05/sql-guide.pdf',
  '/wp-content/plugins/woocommerce/assets/js/frontend/cart.min.js', '/wp-includes/js/jquery/jquery.min.js',
  '/blog/mysql-tips/', '/admin-desk/', '/backup-sofa/', '/feed/', '/sitemap_index.xml', '/robots.txt', '/favicon.ico',
  '/information/', '/shop/info-php-stand/', '/environment-friendly-chair/',
];

test('unambiguous probes are trapped and banned', () => {
  for (const path of BAN) {
    assert.equal(classifyPath(path, spec), 'ban', path);
  }
});

test('suspicious paths are blocked but never banned (installer included)', () => {
  for (const path of BLOCK.map((p) => p.split('?')[0])) {
    assert.equal(classifyPath(path, spec), 'block', path);
  }
});

test('verified bots are blocked on ban-tier paths, never banned', () => {
  assert.equal(classifyPath('/.env', spec, { verifiedBot: true }), 'block');
  assert.equal(classifyPath('/.git/config', spec, { verifiedBot: true }), 'block');
  assert.equal(classifyPath('/', spec, { verifiedBot: true }), null);
});

test('legitimate shop traffic is never trapped ("shell", "phpinfo", "sql", "backup", "info" lookalikes)', () => {
  for (const path of LEGIT) {
    assert.equal(classifyPath(path, spec), null, path);
  }
});

test('expressions: plan-independent operators, bot handling, .well-known nesting', () => {
  const { ban, block } = buildTrapExpressions(spec);
  for (const expr of [ban, block]) {
    assert.doesNotMatch(expr, /\bmatches\b|~/, 'regular expressions need Business or higher');
    assert.ok(expr.length < 4096, 'Cloudflare expression length limit');
    let depth = 0;
    for (const ch of expr) {
      depth += ch === '(' ? 1 : ch === ')' ? -1 : 0;
      assert.ok(depth >= 0, 'balanced parentheses');
    }
    assert.equal(depth, 0);
  }
  assert.match(ban, /and not cf\.client\.bot$/);
  assert.ok(block.endsWith(`or (${tierCondition(spec.tiers.ban)} and cf.client.bot)`));
  assert.match(block, /http\.request\.uri\.path wildcard "\/\.well-known\*\/\.\*"/);
  assert.match(block, /not starts_with\(http\.request\.uri\.path, "\/\.well-known\/"\)/);
});

test('expressions and classifier come from the same data', () => {
  const custom = {
    tiers: {
      ban: { patterns: [{ type: 'contains', value: 'Evil', lower: true }] },
      block: { patterns: [{ type: 'prefix', value: '/odd/' }] },
    },
  };
  const { ban, block } = buildTrapExpressions(custom);
  assert.equal(ban, '(lower(http.request.uri.path) contains "evil") and not cf.client.bot');
  assert.equal(block, '(starts_with(http.request.uri.path, "/odd/")) or ((lower(http.request.uri.path) contains "evil") and cf.client.bot)');
  assert.equal(classifyPath('/x/EVIL/y', custom), 'ban');
  assert.equal(classifyPath('/odd/thing', custom), 'block');
  assert.equal(classifyPath('/x/good', custom), null);
});

test('invalid specs are rejected', () => {
  const tier = (patterns, extra = {}) => ({ tiers: { ban: { patterns }, block: { patterns: [{ type: 'prefix', value: '/x' }], ...extra } } });
  assert.throws(() => validateSpec({}), /needs "tiers"/);
  assert.throws(() => validateSpec(tier([{ type: 'regex', value: 'x' }])), /Unknown trap pattern type/);
  assert.throws(() => validateSpec(tier([{ type: 'contains', value: 'a"b' }])), /Unsupported trap value/);
  assert.throws(() => validateSpec(tier([{ type: 'wildcard', value: '*x', lower: true }])), /already case-insensitive/);
  assert.throws(() => validateSpec(tier([], { dotfiles: { enabled: true, exceptPrefixes: ['/.well-known'] } })), /must start and end with/);
  assert.throws(() => tierCondition({ patterns: [] }), /matches nothing/);
});
