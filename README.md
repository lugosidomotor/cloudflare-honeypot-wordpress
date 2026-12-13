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

Every WordPress site gets a constant stream of probes such as `/.env`, `/.git/config`, `/wp-config.php~` or `/phpinfo.php`. No real visitor ever asks for these, so a request for them identifies the sender as a scanner.

This project turns those requests into a **honeypot**:

1. **Trap.** Cloudflare custom rules answer the trap paths at the edge with a plain 404. WordPress never boots for them.
2. **Ban.** For unambiguous probes, the source IP goes on an **expiring ban list**, so the scanner's *other* requests are blocked too, for example plugin exploits that look like normal URLs.
3. **Sync.** A small cron Worker keeps the list in sync. It has no dependencies and works on the **Pro plan**.

It is **best-effort automated mitigation**, not a guaranteed, complete IP ban system. The trap always works at the edge, but detection relies on sampled Security Events (see [Guarantees](#guarantees)).

## How It Works

```text
 scanner ──► /.env ─────► [honeypot_trap_ban]    edge 404 ── Security Events (rule ID)
 scanner ──► /.DS_Store ► [honeypot_trap_block]  edge 404, never banned          │
 Googlebot ► /.env ─────► [honeypot_trap_block]  edge 404, never banned          ▼
                                             honeypot-sync Worker (cron, every minute)
                                             new sources → $honeypot_ban (72 h)
                                             expired / allowlisted → removed
 scanner ──► /any-url ──► [honeypot_ban_block]      block (managed challenge in trial mode)
 home-country IP ───────► [honeypot_ban_challenge]  managed challenge (shared mobile IPs)
 payment gateway, office ─ $honeypot_allow ──────►  never banned (also excluded in the WAF rules)
```

**Why a Worker, and not just a rate limiting rule?**

- **No site-wide ban on Pro.** On the Pro plan, a rate limiting rule can only act on the requests that match it. Banning an IP *site-wide* after a trap hit needs a separate counting expression, which requires Business or higher.
- **No regular expressions.** These also need Business or higher, so the rules use only `contains`, `wildcard`, `starts_with()` and `lower()`.

IP lists are available on Pro (10 lists, 10,000 items).

**Workers Free plan:**

- **CPU limit:** a cron run may use **10 ms CPU**. The planner is linear: about 0.6 ms for 300 bans × 20 events, and 3.6 ms for 2,000 × 200, measured with Node 22. Hence the default `MAX_ITEMS = 2000`. Larger lists need Workers Paid.
- **Cron triggers:** at most 5 per account.
- **Subrequests:** at most 50 per run. A run uses about 10–20.

## What It Traps

Defined in [`config/trap-paths.json`](config/trap-paths.json). Both rule expressions and the test classifier are generated from this file.

| Tier | Paths | Action |
| :--- | :--- | :--- |
| **ban** | `/.env` and `/.git` in any folder, `/.svn/`, `/.hg/`, `/.aws/`, `/.ssh/`, `/wp-config.php*` (incl. `~ .bak .old .save .swp`), `phpinfo.php`, `eval-stdin.php` (CVE-2017-9841), ALFA web shell, `*.sql`, `*.sql.gz`, `*.sql.zip`, `*.sql.bz2`, `*.sqlite` | edge 404 **and ban** (verified bots: 404 only) |
| **block** | any other dot segment (`.DS_Store`, `.htaccess`, `.vscode` …), nested dot segments under `/.well-known/` (`/.well-known/.env`), `/info.php*`, `/cgi-bin/`, `/wp-admin/install.php`, `/wp-admin/setup-config.php` | edge 404, never banned |

**Why the installer is not banned.** When WordPress briefly believes it is not installed, typically during database trouble, it redirects real visitors to `/wp-admin/install.php`. Blocking that page is harmless, and it keeps the installer hidden. Banning those visitors would lock out customers.

`honeypot_trap_ban` (`npm run expression`):

```text
(lower(http.request.uri.path) contains "/.env" or lower(http.request.uri.path) contains "/.git" or lower(http.request.uri.path) contains "/.svn/" or lower(http.request.uri.path) contains "/.hg/" or lower(http.request.uri.path) contains "/.aws/" or lower(http.request.uri.path) contains "/.ssh/" or starts_with(lower(http.request.uri.path), "/wp-config.php") or lower(http.request.uri.path) contains "phpinfo.php" or http.request.uri.path contains "eval-stdin.php" or lower(http.request.uri.path) contains "alfacgiapi" or lower(http.request.uri.path) contains "/alfa_data/" or http.request.uri.path wildcard "*.sql" or http.request.uri.path wildcard "*.sql.gz" or http.request.uri.path wildcard "*.sql.zip" or http.request.uri.path wildcard "*.sql.bz2" or http.request.uri.path wildcard "*.sqlite") and not cf.client.bot
```

`honeypot_trap_block`:

```text
((http.request.uri.path contains "/." and not starts_with(http.request.uri.path, "/.well-known/")) or http.request.uri.path wildcard "/.well-known*/.*" or http.request.uri.path wildcard "/info.php*" or starts_with(http.request.uri.path, "/cgi-bin/") or starts_with(http.request.uri.path, "/wp-admin/install.php") or starts_with(http.request.uri.path, "/wp-admin/setup-config.php")) or ((lower(http.request.uri.path) contains "/.env" or lower(http.request.uri.path) contains "/.git" or lower(http.request.uri.path) contains "/.svn/" or lower(http.request.uri.path) contains "/.hg/" or lower(http.request.uri.path) contains "/.aws/" or lower(http.request.uri.path) contains "/.ssh/" or starts_with(lower(http.request.uri.path), "/wp-config.php") or lower(http.request.uri.path) contains "phpinfo.php" or http.request.uri.path contains "eval-stdin.php" or lower(http.request.uri.path) contains "alfacgiapi" or lower(http.request.uri.path) contains "/alfa_data/" or http.request.uri.path wildcard "*.sql" or http.request.uri.path wildcard "*.sql.gz" or http.request.uri.path wildcard "*.sql.zip" or http.request.uri.path wildcard "*.sql.bz2" or http.request.uri.path wildcard "*.sqlite") and cf.client.bot)
```

**Deliberately not trapped:**

- **Broad substrings** such as `shell`, `admin`, `backup`, a bare `phpinfo` or `sql`. On the shop this was built for, a `shell` pattern would have matched 300+ requests a day to a real product line called *Shelly*.
- **Paths a legitimate client may request:**
  - `xmlrpc.php` (block it with its own rule if you do not use it);
  - `wp-login.php` (protect it with a challenge);
  - `wlwmanifest.xml` and `readme.html`;
  - archives under `/wp-content/uploads/`.

The tests check every observed probe and a set of lookalike legitimate URLs; see [`tests/trap.test.mjs`](tests/trap.test.mjs). The JavaScript classifier mirrors the expressions, but it cannot prove Cloudflare's URL normalization behaves the same in every configuration. Verify a new setup on a test zone, or with a few `curl` requests in trial mode.

### Before You Deploy: Check Your Own Traffic

On the shop this was built for, there were about 250 such probes a day. About 98% were already stopped by a continent filter and Cloudflare's managed rules. The value of the honeypot is therefore mostly:

- **the remaining probes** from European and North American cloud providers;
- **the ban**, which also stops a scanner's follow-up requests;
- **one clean Security Events stream** for reporting.

Blocked requests still show up in Security Events, now under the honeypot rules. They disappear from your origin's access log.

## Guarantees

| Behaviour | Guaranteed? |
| :--- | :--- |
| Trap paths answered at the edge with 404 | **Yes**, as long as the rules are enabled and no earlier rule skips them |
| Every trap hit leads to a ban | **No.** Security Events (`firewallEventsAdaptive`) are adaptively sampled and can omit events under heavy load. Each run reads up to 5 pages of 1,000 events. |
| Ban within one minute | **Usually** 1–2 minutes; not guaranteed (sampling, deferred list operations) |
| Bans expire | **Only while the Worker runs.** If it stops, bans stay until you empty the list, so watch the health status and alerts. |
| Allowlisted sources never banned | **Yes**, enforced in the WAF rules (`not ip.src in $honeypot_allow`). The Worker also lifts existing bans that overlap the allowlist. |
| Entries added by hand are kept | **Yes.** The list is never replaced as a whole, and only entries carrying the tool's comment are ever removed. |

## Safety

- **Allowlist in the WAF.** The `honeypot_allow` list (payment gateways, webhooks, shipping integrations, your office or VPN) is excluded directly in the ban rules. Edit it in the dashboard; the Worker also lifts any ban that overlaps it within a minute. Not every legitimate service is a Cloudflare verified bot, so add payment and shipping callbacks explicitly.
- **IPv6.** Sources are banned as `/64` networks, because scanners rotate addresses inside one allocation. If that `/64` would cover an allowlisted address, only the single address is banned.
- **Verified bots** (`cf.client.bot`, e.g. Googlebot, Bingbot, Meta) still get the trap's 404 for `/.env` and the like, but they are never banned.
- **Home country.** IPs from your home country are challenged instead of blocked. Mobile carriers put many customers behind one IP (CGNAT), so one infected phone must not lock out real buyers.
- **Expiry.**
  - Bans expire after 72 hours by default. A repeat offender is banned again on its next trap hit.
  - An entry is removed only once its expiry is older than the event window. This way the source's own earlier trap hits cannot ban it again straight away.
- **Bounded list.** The list stays within `MAX_ITEMS`; when it is full, the managed entries expiring first are evicted.
- **Fail-safe configuration.** The Worker writes only when `DRY_RUN` is exactly `false`; a missing or mistyped value means dry run. Numeric settings must be whole numbers within range.
- **Trial mode.** The Pro plan has no log-only action, so the first deployment challenges banned IPs instead of blocking them.

## Setup

**Requirements:** Node.js 22+, a Cloudflare zone on any plan (built for Pro), and Wrangler (`npx wrangler`).

### 1. Create two API tokens

Under **My Profile → API Tokens → Create Token → Custom token**:

| Token | Permissions | Used by |
| :--- | :--- | :--- |
| setup | Account › Account Filter Lists › Edit, Zone › Zone WAF › Edit | `scripts/setup.mjs` (one-off, on your machine) |
| worker | Account › Account Filter Lists › Edit, Zone › Analytics › Read | the Worker (stored as a secret) |

### 2. Create the lists and the rules

```bash
export CF_API_TOKEN=…  CF_ACCOUNT_ID=…  CF_ZONE_ID=…
node scripts/setup.mjs --dry-run                       # preview the rules, no API calls
node scripts/setup.mjs --mode=challenge --home-country=HU \
  --allow=203.0.113.10,198.51.100.0/24                 # payment gateways, webhooks, office / VPN
```

The script is idempotent: it finds its rules by `ref`, updates them, and restores their order on every run.

- **Where the rules go.** By default it places them **after your existing custom rules**, so your allow and skip rules (for example a payment gateway exception) still take effect first. `--position=top` puts them first.
- **Order:** trap (ban), trap (block), ban (block), ban (home-country challenge). A banned IP that requests `/.env` therefore gets the trap's 404, not a challenge.
- **Output:** it prints `LIST_ID`, `ALLOW_LIST_ID` and `TRAP_RULE_ID` for the next step.

**Upgrading from 1.0:** run the script again. The old `honeypot_trap` rule takes over the ban-tier role. It keeps its ref and rule ID, so `TRAP_RULE_ID` stays valid. Add `ALLOW_LIST_ID` to `wrangler.toml`.

### 3. Deploy the Worker

```bash
cd worker
cp wrangler.example.toml wrangler.toml                # git-ignored; fill in the printed IDs
npx wrangler secret put CF_API_TOKEN                   # the "worker" token
npx wrangler secret put NOTIFY_URL                     # optional: e.g. https://ntfy.sh/<secret-topic>
npx wrangler deploy
npx wrangler tail                                      # one JSON line per run
```

### 4. Roll out

1. **Week 1:** `DRY_RUN = "true"`. Read the logs: `banned`, `narrowed`, `skippedAllowlist`, `eventsTruncated`.
2. Set `DRY_RUN = "false"` and redeploy. Banned IPs only get a managed challenge for now.
3. Once you are confident: `node scripts/setup.mjs --mode=block --home-country=HU`.

## Operations

- **Health.** The ban list's description shows `[honeypot-sync ok=<last success> failures=<n> alerted=<0|1>]` (**Manage Account → Configurations → Lists**). With `NOTIFY_URL` set, the Worker sends one alert after `ALERT_AFTER_FAILURES` consecutive failed runs, and one when it recovers. If it cannot even read the list (for example an expired token), it alerts at most once an hour. Failed runs are also marked as failed in the Workers dashboard.
- **Unban one IP:** delete its entry from `honeypot_ban`. To keep it from ever being banned again, add it to `honeypot_allow`.
- **Kill switch:** disable the two `Honeypot ban` rules in **Security → Security rules**. The trap rules alone are harmless, since they only answer paths that do not exist.
- **Remove everything:** first `npx wrangler delete` in `worker/`, then `node scripts/teardown.mjs --delete-lists`.
- **Reports:** Security Events, filtered by the rule descriptions (`Honeypot trap`, `Honeypot ban`).

### Several Sites

The rules belong to a zone, the lists and the Worker to the account. For each additional WordPress site:

- **Separate (recommended):** its own lists (`--list=shop2_ban --allow-list=shop2_allow`), and its own Worker with a unique `name` in `wrangler.toml`. Two Workers must never manage the same list.
- **Shared threat list:** possible later with one Worker reading several zones' trap rules. Not implemented yet.

Sites on hosted platforms (e.g. Shopify) cannot use this: there is no WordPress, and you do not control their Cloudflare rules.

## Worker Configuration

| Variable | Default | Meaning |
| :--- | :--- | :--- |
| `CF_API_TOKEN` | required (secret) | Account Filter Lists Edit, Zone Analytics Read |
| `NOTIFY_URL` | optional (secret) | `https://` webhook for alerts (ntfy compatible) |
| `ACCOUNT_ID`, `ZONE_ID` | required | Your account and zone |
| `LIST_ID`, `ALLOW_LIST_ID`, `TRAP_RULE_ID` | required, except `ALLOW_LIST_ID` | Printed by `scripts/setup.mjs` |
| `TTL_HOURS` | `72` | Ban length |
| `LOOKBACK_MINUTES` | `10` | Event window per run; also the expiry grace period |
| `MAX_ITEMS` | `2000` | Upper bound for the ban list |
| `IPV6_PREFIX` | `64` | IPv6 ban granularity |
| `EVENT_PAGES` | `5` | Pages of 1,000 events read per run |
| `ALERT_AFTER_FAILURES` | `5` | Consecutive failed runs before an alert |
| `ALLOWLIST` | empty | Extra never-ban entries besides the `honeypot_allow` list |
| `DRY_RUN` | dry run unless exactly `false` | Fail-safe write switch |

**How the Worker writes:**

- **One operation per run.** Cloudflare allows one pending bulk list operation per account. Additions go first; when removals are also pending, every 10th minute is a removal turn.
- **Never a whole-list replace.**
- **Every operation is confirmed.** The Worker polls Cloudflare until the operation completes. A failed operation is reported as an error; a write rejected because another operation is still running is deferred to the next run.

**When something is unavailable:**

- **Trap events or the allowlist:** no new bans, but expired and allowlisted bans are still removed.
- **The ban list itself:** the run fails.

## Limitations

- **Sampling.** Detection depends on sampled Security Events; on Pro there is no unsampled source (Logpush / Log Explorer are Enterprise or a paid add-on).
- **Bans start after the first burst.** The trap rules stop that burst themselves; the ban catches follow-up requests and returning visits.
- **Botnets with thousands of rotating IPs** are mitigated per IP, but not prevented. The list size limit applies.
- **Expiry requires a running Worker.** If the Worker stops, use the alerts and the kill switch.
- **Archives and other ambiguous files** are left out on purpose, because without regular expressions they cannot be matched only at the site root.
- **Trap path changes** in `config/trap-paths.json` take effect after `scripts/setup.mjs` runs again.

## Development

```bash
npm test                                              # node:test, no dependencies, Cloudflare API mocked (async operations included)
npm run expression                                    # print both generated trap expressions
```

CI runs the tests on Node 22 and 24, and bundles the Worker with `wrangler deploy --dry-run`. See [CHANGELOG.md](CHANGELOG.md).

## License

[MIT](LICENSE)
