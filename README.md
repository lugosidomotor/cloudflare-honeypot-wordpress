<p align="center">
  <img src="assets/logo.jpg" alt="Cloudflare Honeypot logo: a honey pot on a shield" width="180" />
</p>

# Cloudflare Honeypot for WordPress / WooCommerce

> [!WARNING]
> **Saját webáruházra fejlesztve.** Ezt a megoldást a saját WooCommerce webáruházam védelmére készítettem; a csapda-útvonalak és az alapértékek ehhez igazodnak, ezért más oldalon alapos tesztelés nélkül ne használd élesben.
> **Egyedi implementáció:** ha a saját oldaladra szabott változatra van szükséged, keress bátran a [lugosidomotor.hu](https://lugosidomotor.hu) oldalon keresztül.
>
> **Built for my own store.** I built this to protect my own WooCommerce shop; trap paths and defaults are tuned to it, so test thoroughly before using it elsewhere. **Custom implementation:** for a version tailored to your site, get in touch via [lugosidomotor.hu](https://lugosidomotor.hu).

<p align="center">
  <a href="https://github.com/lugosidomotor/cloudflare-honeypot-wordpress/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/lugosidomotor/cloudflare-honeypot-wordpress/ci.yml?style=flat-square&label=CI" alt="CI" /></a>
  <img src="https://img.shields.io/badge/Cloudflare-Pro%20plan%20compatible-f38020?style=flat-square" alt="Cloudflare Pro plan compatible" />
  <img src="https://img.shields.io/badge/dependencies-0-1e6f3d?style=flat-square" alt="Zero dependencies" />
  <img src="https://img.shields.io/badge/license-MIT-blue?style=flat-square" alt="MIT" />
</p>

Every WordPress site gets a constant stream of probes such as `/.env`, `/.git/config`, `/wp-config.php~` or `/phpinfo.php`. No real visitor or search engine ever asks for these, so a request for them identifies the sender as a scanner.

This project turns those requests into a **honeypot**:

1. **Trap.** A Cloudflare custom rule answers these paths at the edge with a plain 404. WordPress never boots for them.
2. **Ban.** The source IP goes on an **expiring ban list**, so the scanner's *other* requests are blocked too, for example the plugin exploits that look like normal URLs.
3. **Sync.** A small cron Worker keeps the list in sync. It has no dependencies and works on the **Pro plan**.

## How It Works

```text
 scanner ──► /.env ──► [honeypot_trap]  edge 404 (WordPress never runs)
                            │  Security Events (ruleId)
                            ▼
                 honeypot-sync Worker  (cron, every minute)
                 reads trap events via GraphQL → adds new sources,
                 removes expired ones (7 days) → IP list $honeypot_ban
                            │
 scanner ──► /any-url ──► [honeypot_ban_block]      block (or challenge in trial mode)
 home-country IP ───────► [honeypot_ban_challenge]  managed challenge (shared mobile IPs)
```

**Why a Worker, and not just a rate limiting rule?** The Pro plan has two limits that rule out a native solution:

- **No separate counting expression.** On Pro, a rate limiting rule can only act on the requests that match it. Banning an IP *site-wide* after a trap hit needs a separate counting expression, which requires Business or higher.
- **No regular expressions.** The rules therefore use only `contains`, `wildcard`, `starts_with()` and `lower()`.

IP lists are available on Pro (10 lists, 10,000 items), and the Worker runs comfortably within the free Workers limits.

## What It Traps

Defined in [`config/trap-paths.json`](config/trap-paths.json). The rule expression and the test matcher are both generated from this file:

| Pattern | Catches |
| :--- | :--- |
| any path containing `/.` except `/.well-known/` | `.env*`, `.git/`, `.svn/`, `.hg/`, `.aws/`, `.ssh/`, `.vscode/`, `.DS_Store`, `.htaccess`, `.htpasswd` in any folder |
| starts with `/wp-config.php` (case-insensitive) | `wp-config.php` and its backups: `~`, `.bak`, `.old`, `.save`, `.swp` |
| contains `phpinfo`, or `/info.php*` | phpinfo pages |
| contains `eval-stdin.php` | PHPUnit RCE (CVE-2017-9841) |
| starts with `/cgi-bin/` | CGI exploits |
| contains `alfacgiapi` | ALFA web shell |
| contains `.sql` (case-insensitive) | database dumps |
| `/wp-admin/setup-config.php`, `/wp-admin/install.php` | installer of an unconfigured WordPress |

Generated expression (`npm run expression`):

```text
((http.request.uri.path contains "/." and not starts_with(http.request.uri.path, "/.well-known/")) or starts_with(lower(http.request.uri.path), "/wp-config.php") or lower(http.request.uri.path) contains "phpinfo" or http.request.uri.path wildcard "/info.php*" or http.request.uri.path contains "eval-stdin.php" or starts_with(http.request.uri.path, "/cgi-bin/") or lower(http.request.uri.path) contains "alfacgiapi" or lower(http.request.uri.path) contains ".sql" or starts_with(http.request.uri.path, "/wp-admin/setup-config.php") or starts_with(http.request.uri.path, "/wp-admin/install.php")) and not cf.client.bot
```

**Deliberately not trapped:**

- **Broad substrings** such as `shell`, `admin` or `backup`. On the shop this was built for, a `shell` pattern would have matched 300+ requests a day to a real product line called *Shelly*.
- **Paths a legitimate client may request:**
  - `xmlrpc.php` (block it with its own rule if you do not use it);
  - `wp-login.php` (protect it with a challenge);
  - `wlwmanifest.xml` and `readme.html`;
  - archives under `/wp-content/uploads/`.
- **`/.well-known/`**: certificate validation, `security.txt` and app links live there.

The test suite checks the trap against real probes and against lookalike legitimate URLs; see [`tests/trap.test.mjs`](tests/trap.test.mjs).

### Before You Deploy: Check Your Own Traffic

On the shop this was built for, there were about 250 such probes a day. About 98% were already stopped by a continent filter and Cloudflare's managed rules. The value of the honeypot is therefore mostly:

- **the remaining probes** that come from European and North American cloud providers;
- **the ban**, which also stops a scanner's follow-up requests;
- **one clean Security Events stream** for reporting.

Blocked requests still show up in Security Events, now under the honeypot rules. They disappear from your origin's access log.

## Safety

- **Verified bots** (`cf.client.bot`, e.g. Googlebot, Bingbot, Meta) are excluded from the trap and from the ban rules.
- **`ALLOWLIST`**: your office or VPN, payment gateway callbacks, and uptime monitors are never banned.
- **Home country.** IPs from your home country are challenged instead of blocked. Mobile carriers put many customers behind one IP (CGNAT), so one infected phone must not lock out real buyers.
- **Expiry.** Bans expire (default 7 days). A repeat offender is banned again within a minute of its next trap hit.
- **IPv6** sources are banned as `/64` networks, because scanners rotate addresses inside one allocation.
- **Manual list entries** (without the tool's comment) are never modified or removed.
- **Bounded list.** The list stays within `MAX_ITEMS`; when it is full, the managed entries expiring first are evicted.
- **Trial mode.** The Pro plan has no log-only action, so the first deployment challenges banned IPs instead of blocking them, and the Worker starts with `DRY_RUN=true`.

## Setup

**Requirements:** Node.js 22+, a Cloudflare zone on any plan (built for Pro), and Wrangler (`npx wrangler`).

### 1. Create two API tokens

Under **My Profile → API Tokens → Create Token → Custom token**:

| Token | Permissions | Used by |
| :--- | :--- | :--- |
| setup | Account › Account Filter Lists › Edit, Zone › Zone WAF › Edit | `scripts/setup.mjs` (one-off, on your machine) |
| worker | Account › Account Filter Lists › Edit, Zone › Analytics › Read | the Worker (stored as a secret) |

### 2. Create the list and the rules

```bash
export CF_API_TOKEN=…  CF_ACCOUNT_ID=…  CF_ZONE_ID=…
node scripts/setup.mjs --dry-run                      # preview the rules, no API calls
node scripts/setup.mjs --mode=challenge --home-country=HU
```

The script is idempotent: it finds its rules by `ref` and updates them on every run. It inserts them at the top of your custom rules (use `--position=bottom` to append), and leaves your other rules untouched. It prints `LIST_ID` and `TRAP_RULE_ID` for the next step.

### 3. Deploy the Worker

```bash
cd worker
cp wrangler.example.toml wrangler.toml                # git-ignored; fill in the printed IDs and ALLOWLIST
npx wrangler secret put CF_API_TOKEN                   # the "worker" token
npx wrangler deploy
npx wrangler tail                                      # one JSON line per run
```

### 4. Roll out

1. **Week 1:** `DRY_RUN=true`. Read the Worker logs and check which sources would be banned (`banned`, `skippedAllowlist`).
2. Set `DRY_RUN=false` and redeploy. The list fills up, but banned IPs only get a managed challenge for now.
3. Once you are confident: `node scripts/setup.mjs --mode=block --home-country=HU`.

## Operations

- **Unban one IP:** **Manage Account → Configurations → Lists → honeypot_ban**, delete the entry. Add it to `ALLOWLIST` if it should never come back.
- **Kill switch:** disable the two `Honeypot ban` rules in **Security → Security rules**. The trap rule alone is harmless, since it only answers paths that do not exist.
- **Remove everything:** `node scripts/teardown.mjs --delete-list` (rules first, then the list).
- **Reports:** Security Events, filtered by the rule descriptions (`Honeypot trap`, `Honeypot ban`).

## Worker Configuration

| Variable | Default | Meaning |
| :--- | :--- | :--- |
| `CF_API_TOKEN` | required (secret) | API token: Account Filter Lists Edit, Zone Analytics Read |
| `ACCOUNT_ID`, `ZONE_ID` | required | Your account and zone |
| `LIST_ID`, `TRAP_RULE_ID` | required | Printed by `scripts/setup.mjs` |
| `TTL_HOURS` | `168` | Ban length |
| `LOOKBACK_MINUTES` | `10` | Event window read on every run (overlap is harmless) |
| `MAX_ITEMS` | `5000` | Upper bound for the list (account limit: 10,000 across all lists) |
| `IPV6_PREFIX` | `64` | IPv6 ban granularity |
| `ALLOWLIST` | empty | Comma-separated IPs / CIDRs that are never banned |
| `DRY_RUN` | `true` in the example | Compute and log only |

**One write per run.** Cloudflare allows one pending bulk list operation per account, so each run does at most one write:

- `append` (new sources);
- `delete` (expired entries);
- `replace` (both at once).

A rejected write is simply retried by the next run.

## Limitations

- **Bans start up to about a minute after the first trap hit.** The first burst is stopped by the trap rule itself; the ban catches the follow-up requests and returning visits.
- **Botnets with thousands of rotating IPs** are mitigated per IP, but not prevented. The list size limit applies.
- **The trap list is a strict allowlist of known-bad paths.** Archives and other ambiguous files are left out on purpose, because without regular expressions they cannot be matched only at the site root.
- **Trap path changes** in `config/trap-paths.json` take effect after `scripts/setup.mjs` runs again.

## Development

```bash
npm test                                              # node:test, no dependencies
npm run expression                                    # print the generated trap expression
```

CI runs the tests on Node 22 and 24, and bundles the Worker with `wrangler deploy --dry-run`.

## License

[MIT](LICENSE)
