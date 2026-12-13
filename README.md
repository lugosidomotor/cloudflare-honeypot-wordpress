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
  <img src="https://img.shields.io/badge/Cloudflare-Pro%2B%20plan-f38020?style=flat-square" alt="Cloudflare Pro plan or higher" />
  <img src="https://img.shields.io/badge/dependencies-0-1e6f3d?style=flat-square" alt="Zero dependencies" />
  <img src="https://img.shields.io/badge/license-MIT-blue?style=flat-square" alt="MIT" />
</p>

Every WordPress site gets a constant stream of probes such as `/.env`, `/.git/config`, `/wp-config.php~` or `/phpinfo.php`. No real visitor ever asks for these, so a request for them identifies the sender as a scanner.

This project turns those requests into a **honeypot**:

1. **Trap.** Cloudflare custom rules answer the trap paths at the edge with a plain 404. WordPress never boots for them.
2. **Ban.** For unambiguous probes, the source IP goes on an **expiring ban list**, so the scanner's *other* requests are blocked too, for example plugin exploits that look like normal URLs.
3. **Sync.** A small cron Worker keeps the list in sync. It has no dependencies.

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
 hand-made bans ─ $honeypot_permanent ────────────► treated like the ban list, never touched by the Worker
 payment gateway, office ─ $honeypot_allow ───────► never banned (excluded in the WAF rules)
```

### Requirements and Plan Limits

- **Cloudflare Pro or higher.** Free has one IP list and no custom block response; this needs three lists and a 404 response. `node scripts/setup.mjs --check` verifies your zone before changing anything.
- **Why a Worker and not just a rate limiting rule.** On Pro, a rate limiting rule can only act on the requests that match it. Banning an IP *site-wide* after a trap hit needs a separate counting expression (Business+). Regular expressions also need Business+, so the rules use only `contains`, `wildcard`, `starts_with()`, `ends_with()` and `lower()`.
- **Workers Free CPU.** A cron run may use **10 ms CPU**. Workers Free / Paid is a separate subscription from the zone's Pro plan. Events are collapsed per source before parsing. Measured with Node 22:

  | Bans in the list | Events per run | Sources | Planning time |
  | :--- | :--- | :--- | :--- |
  | 300 | 20 | 20 | 0.7 ms |
  | 1,000 | 1,000 | 50 | 1.9 ms |
  | 1,000 | 1,000 | 1,000 | 4.8 ms |
  | 2,000 | 5,000 | 50 | 3.7 ms |
  | 2,000 | 5,000 | 5,000 | 20.4 ms |

  Hence the defaults: `MAX_ITEMS = 1000` and `EVENT_PAGES = 1` (1,000 events). For larger lists or more pages, use Workers Paid, or measure the real CPU time first.
- **Other Workers Free limits:** at most 5 cron triggers per account, and 50 subrequests per run (a run uses about 10–20).

## What It Traps

Defined in [`config/trap-paths.json`](config/trap-paths.json). Both rule expressions and the test classifier are generated from this file.

| Tier | Paths | Action |
| :--- | :--- | :--- |
| **ban** | `/.env` in any folder, Git repositories (`/.git/`, a path ending in `/.git`, `/.gitconfig`, `/.git-credentials`), `/.svn/`, `/.hg/`, `/.aws/`, `/.ssh/`, `/wp-config.php*` (incl. `~ .bak .old .save .swp`), `phpinfo.php`, `eval-stdin.php` (CVE-2017-9841), ALFA web shell, `*.sql`, `*.sql.gz`, `*.sql.zip`, `*.sql.bz2`, `*.sqlite` | edge 404 **and ban** (verified bots: 404 only) |
| **block** | any other dot segment (`.DS_Store`, `.htaccess`, `.gitignore`, `.github/`, `.vscode` …), nested dot segments under `/.well-known/` (`/.well-known/.env`), `/info.php*`, `/cgi-bin/`, `/wp-admin/install.php`, `/wp-admin/setup-config.php` | edge 404, never banned |

**Why the installer is not banned.** When WordPress briefly believes it is not installed, typically during database trouble, it redirects real visitors to `/wp-admin/install.php`. Blocking that page is harmless, and it keeps the installer hidden. Banning those visitors would lock out customers.

`honeypot_trap_ban` (`npm run expression`):

```text
(lower(http.request.uri.path) contains "/.env" or lower(http.request.uri.path) contains "/.git/" or ends_with(lower(http.request.uri.path), "/.git") or lower(http.request.uri.path) contains "/.gitconfig" or lower(http.request.uri.path) contains "/.git-credentials" or lower(http.request.uri.path) contains "/.svn/" or lower(http.request.uri.path) contains "/.hg/" or lower(http.request.uri.path) contains "/.aws/" or lower(http.request.uri.path) contains "/.ssh/" or starts_with(lower(http.request.uri.path), "/wp-config.php") or lower(http.request.uri.path) contains "phpinfo.php" or http.request.uri.path contains "eval-stdin.php" or lower(http.request.uri.path) contains "alfacgiapi" or lower(http.request.uri.path) contains "/alfa_data/" or http.request.uri.path wildcard "*.sql" or http.request.uri.path wildcard "*.sql.gz" or http.request.uri.path wildcard "*.sql.zip" or http.request.uri.path wildcard "*.sql.bz2" or http.request.uri.path wildcard "*.sqlite") and not cf.client.bot
```

`honeypot_trap_block`:

```text
((http.request.uri.path contains "/." and not starts_with(http.request.uri.path, "/.well-known/")) or http.request.uri.path wildcard "/.well-known*/.*" or http.request.uri.path wildcard "/info.php*" or starts_with(http.request.uri.path, "/cgi-bin/") or starts_with(http.request.uri.path, "/wp-admin/install.php") or starts_with(http.request.uri.path, "/wp-admin/setup-config.php")) or ((lower(http.request.uri.path) contains "/.env" or lower(http.request.uri.path) contains "/.git/" or ends_with(lower(http.request.uri.path), "/.git") or lower(http.request.uri.path) contains "/.gitconfig" or lower(http.request.uri.path) contains "/.git-credentials" or lower(http.request.uri.path) contains "/.svn/" or lower(http.request.uri.path) contains "/.hg/" or lower(http.request.uri.path) contains "/.aws/" or lower(http.request.uri.path) contains "/.ssh/" or starts_with(lower(http.request.uri.path), "/wp-config.php") or lower(http.request.uri.path) contains "phpinfo.php" or http.request.uri.path contains "eval-stdin.php" or lower(http.request.uri.path) contains "alfacgiapi" or lower(http.request.uri.path) contains "/alfa_data/" or http.request.uri.path wildcard "*.sql" or http.request.uri.path wildcard "*.sql.gz" or http.request.uri.path wildcard "*.sql.zip" or http.request.uri.path wildcard "*.sql.bz2" or http.request.uri.path wildcard "*.sqlite") and cf.client.bot)
```

**Deliberately not trapped:**

- **Broad substrings** such as `shell`, `admin`, `backup`, a bare `phpinfo` or `sql`. On the shop this was built for, a `shell` pattern would have matched 300+ requests a day to a real product line called *Shelly*.
- **Paths a legitimate client may request:**
  - `xmlrpc.php` (block it with its own rule if you do not use it);
  - `wp-login.php` (protect it with a challenge);
  - `wlwmanifest.xml` and `readme.html`;
  - archives under `/wp-content/uploads/`.

The tests check every observed probe and a set of lookalike legitimate URLs; see [`tests/trap.test.mjs`](tests/trap.test.mjs). The JavaScript classifier mirrors the expressions, but it cannot prove Cloudflare's URL normalization behaves the same in every configuration. Verify a new setup with a few `curl` requests in trial mode.

### Before You Deploy: Check Your Own Traffic

On the shop this was built for, there were about 250 such probes a day. About 98% were already stopped by a continent filter and Cloudflare's managed rules. The value of the honeypot is therefore mostly:

- **the remaining probes** from European and North American cloud providers;
- **the ban**, which also stops a scanner's follow-up requests;
- **one clean Security Events stream** for reporting.

**Trade-off of the rule order.** The honeypot rules come after your existing rules, so your exceptions still win. A request that an earlier, terminating rule (for example a geo block) already stopped never reaches the trap, so its source is not added to the ban list. That source is already blocked by that rule, though.

## Guarantees

| Behaviour | Guaranteed? |
| :--- | :--- |
| Trap paths answered at the edge with 404 | **Yes**, as long as the rules are enabled and no earlier rule skips them |
| Every trap hit leads to a ban | **No.** Security Events (`firewallEventsAdaptive`) are adaptively sampled and can omit events under heavy load; each run reads `EVENT_PAGES` pages of 1,000 events. Sustained truncation raises an alert. |
| Ban within one minute | **Usually** 1–2 minutes; not guaranteed (sampling, list operations still running) |
| Bans expire | **Only while the Worker runs.** Use the heartbeat monitor (see [Operations](#operations)). |
| Allowlisted sources never banned | **Yes**, enforced in the WAF rules. The Worker also lifts existing bans that overlap the allowlist. |
| Permanent bans stay | **Yes.** They live in `honeypot_permanent`, which the Worker only reads. |
| A full list keeps protecting | **Yes.** At most 10% of the list is evicted per run, and a full list raises an alert. |

## Safety

- **Three lists.**
  - `honeypot_ban` is managed by the Worker.
  - `honeypot_permanent` holds your hand-made permanent bans; the Worker never writes it.
  - `honeypot_allow` holds payment gateways, webhooks, shipping integrations and your office or VPN; it is excluded directly in the ban rules.

  Put manual entries into `honeypot_permanent` or `honeypot_allow`, never into `honeypot_ban`. Cloudflare's "add items" call *replaces* an existing entry and its comment, so a manual entry there could be overwritten by an automatic ban.
- **Not every legitimate service is a Cloudflare verified bot.** Add payment and shipping callbacks to `honeypot_allow` explicitly, and keep the providers' own webhook signature checks in place.
- **IPv6.** Sources are banned as `/64` networks, because scanners rotate addresses inside one allocation. If that `/64` would cover an allowlisted address, only the single address is banned.
- **Verified bots** (`cf.client.bot`, e.g. Googlebot, Bingbot, Meta) get the trap's 404 for `/.env` and the like, but they are never banned.
- **Home country.** IPs from your home country are challenged instead of blocked, because mobile carriers put many customers behind one IP (CGNAT). The ban length can also be set per country (`TTL_HOURS_BY_COUNTRY`).
- **Expiry.**
  - Bans expire after 72 hours by default. A repeat offender is banned again on its next trap hit.
  - An entry is removed only once its expiry is older than the event window. This way the source's own earlier trap hits cannot ban it again straight away.
- **Capacity.**
  - The list stays within `MAX_ITEMS`. When it is full, at most 10% of it is evicted per run (the entries expiring first, never manual ones).
  - The most recently active offenders get the room first, and an alert is sent.
- **Fail-safe configuration.**
  - The Worker writes only when `DRY_RUN` is exactly `false`.
  - The dry run is read-only towards Cloudflare: no list writes, no status writes, no alerts.
  - Numeric settings must be whole numbers within range, and all list IDs are required.
- **Trial mode.** The Pro plan has no log-only action, so the first deployment challenges banned IPs instead of blocking them.

## Setup

**Requirements:** Node.js 22+, a Cloudflare zone on Pro or higher, and Wrangler (`npx wrangler`).

### 1. Create two API tokens

Under **My Profile → API Tokens → Create Token → Custom token**:

| Token | Permissions | Used by |
| :--- | :--- | :--- |
| setup | Account › Account Filter Lists › Edit, Zone › Zone WAF › Edit (+ Zone › Zone › Read lets the preflight read the plan) | `scripts/setup.mjs` (one-off, on your machine) |
| worker | Account › Account Filter Lists › Edit, Zone › Analytics › Read | the Worker (stored as a secret) |

### 2. Check, then create the lists and the rules

```bash
export CF_API_TOKEN=…  CF_ACCOUNT_ID=…  CF_ZONE_ID=…
node scripts/setup.mjs --check                         # read-only: plan, list quota, rule quota, permissions
node scripts/setup.mjs --dry-run                       # print the rules, no API calls
node scripts/setup.mjs --mode=challenge --home-country=HU \
  --allow=203.0.113.10,198.51.100.0/24                 # payment gateways, webhooks, office / VPN
```

Every run starts with the same preflight. A quota or permission problem therefore stops it before any change, so it never leaves a half-finished install.

The script is idempotent: it finds its rules by `ref`, updates them, and restores their order on every run.

- **Where the rules go.** By default it places them **after your existing custom rules**, so your allow and skip rules still take effect first. `--position=top` puts them first.
- **Order:** trap (ban), trap (block), ban (block), ban (home-country challenge).
- **Output:** it prints `LIST_ID`, `PERMANENT_LIST_ID`, `ALLOW_LIST_ID` and `TRAP_RULE_ID`.

**Upgrading from 1.1:** run the script again. It creates `honeypot_permanent` and adds it to the ban rules; add `PERMANENT_LIST_ID` to `wrangler.toml`. `ALLOW_LIST_ID` is now required. Upgrading from 1.0 also works: the old trap rule keeps its ID.

### 3. Deploy the Worker

```bash
cd worker
cp wrangler.example.toml wrangler.toml                # git-ignored; fill in the printed IDs
npx wrangler secret put CF_API_TOKEN                   # the "worker" token
npx wrangler secret put NOTIFY_URL                     # optional: alerts, e.g. https://ntfy.sh/<secret-topic>
npx wrangler secret put HEARTBEAT_URL                  # optional: dead-man's switch ping URL
npx wrangler deploy
npx wrangler tail                                      # one JSON line per run
```

### 4. Roll out

1. **Week 1:** `DRY_RUN = "true"`. Read the logs: `banned`, `narrowed`, `skippedAllowlist`, `eventsTruncated`, `saturated`.
2. Set `DRY_RUN = "false"` and redeploy. Banned IPs only get a managed challenge for now.
3. Once you are confident: `node scripts/setup.mjs --mode=block --home-country=HU`.

## Operations

**Health.** The ban list's description shows the run state: `[honeypot-sync ok=… failures=… alerted=… op=… defer=… trunc=… ta=… full=…]`. The fields are:

- the last fully successful run (`ok`);
- consecutive failures (`failures`);
- a list operation still running (`op`), which blocks new writes until it finishes;
- consecutive deferred runs (`defer`) and truncated event reads (`trunc`);
- the alert flags (`alerted`, `ta`, `full`).

**Alerts (`NOTIFY_URL`, ntfy compatible).** The Worker sends an alert:

- after `ALERT_AFTER_FAILURES` consecutive failed runs, and once more when it recovers;
- when list writes stay blocked for that many runs, because a list operation never finishes;
- when event reads stay truncated for that many runs;
- when the ban list becomes full.

An alert counts as sent only once it was delivered, so a failed delivery is retried on the next run. If the Worker cannot even read the list (for example an expired token), it alerts at most once an hour.

**Dead-man's switch (`HEARTBEAT_URL`).** A Worker that has stopped cannot report on itself. Set `HEARTBEAT_URL` to a ping URL of a monitoring service that alerts when pings stop (for example healthchecks.io), with a period of about 15 minutes. Every successful run sends one GET, in the dry run too.

- **Unban one IP:** delete its entry from `honeypot_ban`. To keep it from ever being banned again, add it to `honeypot_allow`.
- **Ban an IP permanently:** add it to `honeypot_permanent`.
- **Kill switch:** disable the two `Honeypot ban` rules in **Security → Security rules**. The trap rules alone are harmless, since they only answer paths that do not exist.
- **Remove everything:**
  1. `npx wrangler delete` in `worker/`.
  2. `node scripts/teardown.mjs --delete-lists` (rules, ban list, allow list).
  3. Add `--delete-permanent` only if the permanent bans should go too.

### Several Sites

The rules belong to a zone, the lists and the Worker to the account. For each additional WordPress site:

- **Separate (recommended):** its own lists (`--list=shop2_ban --permanent-list=shop2_permanent --allow-list=shop2_allow`), and its own Worker with a unique `name` in `wrangler.toml`. Two Workers must never manage the same ban list.
- **Shared threat list:** one Worker for several zones; not implemented yet.

Sites on hosted platforms (e.g. Shopify) cannot use this: there is no WordPress, and you do not control their Cloudflare rules.

## Worker Configuration

| Variable | Default | Meaning |
| :--- | :--- | :--- |
| `CF_API_TOKEN` | required (secret) | Account Filter Lists Edit, Zone Analytics Read |
| `NOTIFY_URL` | optional (secret) | `https://` webhook for alerts (ntfy compatible) |
| `HEARTBEAT_URL` | optional (secret) | `https://` ping URL of a dead-man's switch monitor |
| `ACCOUNT_ID`, `ZONE_ID` | required | Your account and zone |
| `LIST_ID`, `PERMANENT_LIST_ID`, `ALLOW_LIST_ID`, `TRAP_RULE_ID` | required | Printed by `scripts/setup.mjs` |
| `TTL_HOURS` | `72` | Default ban length (max. 90 days) |
| `TTL_HOURS_BY_COUNTRY` | empty | Per-country ban length, e.g. `HU:24, DE:168` |
| `LOOKBACK_MINUTES` | `10` | Event window per run; also the expiry grace period |
| `MAX_ITEMS` | `1000` | Upper bound for the ban list |
| `IPV6_PREFIX` | `64` | IPv6 ban granularity |
| `EVENT_PAGES` | `1` | Pages of 1,000 events read per run |
| `ALERT_AFTER_FAILURES` | `5` | Consecutive failed, deferred or truncated runs before an alert |
| `ALLOWLIST` | empty | Extra never-ban entries besides `honeypot_allow` |
| `DRY_RUN` | dry run unless exactly `false` | Fail-safe write switch; read-only towards Cloudflare |

**How the Worker writes:**

- **One operation per run.** Cloudflare allows one pending bulk list operation per account and rejects the rest. Additions go first; when removals are also pending, every 10th minute is a removal turn.
- **Never a whole-list replace.**
- **Every operation is tracked to the end.** The Worker polls Cloudflare for a few seconds. An operation still running is recorded in the status and checked at the start of the next run, which writes nothing until it has finished. A write without an operation ID is an error.

**When something is unavailable:**

- **Trap events, the allowlist or the permanent list:** no new bans, but expired and allowlisted bans are still removed.
- **The ban list itself:** the run fails.

## Limitations

- **Sampling.** Detection depends on sampled Security Events; on Pro there is no unsampled source (Logpush / Log Explorer are Enterprise or a paid add-on).
- **Bans start after the first burst.** The trap rules stop that burst themselves; the ban catches follow-up requests and returning visits.
- **Botnets with thousands of rotating IPs** are mitigated per IP, but not prevented. The list saturates (with an alert) rather than draining.
- **Expiry requires a running Worker.** Use the heartbeat monitor and the kill switch.
- **No automatic permanent bans.** IP addresses change hands, and a long-lived automatic ban could later hit a legitimate service. Permanent bans are made by hand.
- **Archives and other ambiguous files** are left out on purpose, because without regular expressions they cannot be matched only at the site root.
- **Trap path changes** in `config/trap-paths.json` take effect after `scripts/setup.mjs` runs again.

## Development

```bash
npm test                                              # node:test, no dependencies, Cloudflare API mocked (async operations, replace-on-append)
npm run expression                                    # print both generated trap expressions
```

CI runs the tests on Node 22 and 24, and bundles the Worker with `wrangler deploy --dry-run`. See [CHANGELOG.md](CHANGELOG.md).

## License

[MIT](LICENSE)
