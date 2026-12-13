# Changelog

## 1.2.0

Second review round.

**Safety**
- **Permanent list.** A new `honeypot_permanent` list holds hand-made permanent bans; it is read by the Worker and never written. Cloudflare's "add items" call replaces an existing entry and its comment, so manual bans no longer share a list with automatic ones.
- **A full list is never drained.** At most 10% is evicted per run, the most recently active offenders get the room, and an alert is sent.
- **Required list IDs.** `ALLOW_LIST_ID` and `PERMANENT_LIST_ID` are now required.
- **Read-only dry run.** It writes nothing to Cloudflare: no list writes, no status writes, no alerts.
- **Precise Git patterns.** `/.git/`, a path ending in `/.git`, `/.gitconfig` and `/.git-credentials` are banned; `.github/` and `.gitignore` are blocked only.

**Reliability**
- **Operation tracking.** A list operation still running is recorded in the status, and the next run checks it before writing anything. A failed or missing operation ID is reported as an error.
- **Honest health status.** A failed status write fails the run. Alert flags are set only after delivery, so failed deliveries are retried. Writes deferred N runs in a row count as a failure.
- **New alerts:** sustained event truncation, and a full ban list.
- **Event pagination continues past a full second** instead of stopping.
- **Dead-man's switch.** An optional `HEARTBEAT_URL` is pinged after every successful run.
- **Setup preflight.** Plan, list quota and kinds, rule quota and permissions are checked before any change; `--check` runs only the preflight.

**Performance and configuration**
- **Faster planning.** Events are collapsed per source before parsing. Defaults for Workers Free: `MAX_ITEMS=1000`, `EVENT_PAGES=1`.
- **Per-country ban length** (`TTL_HOURS_BY_COUNTRY`).
- **Pro or higher** is now documented as a requirement.

**Upgrading:** run `scripts/setup.mjs` again, then add `PERMANENT_LIST_ID` (and `ALLOW_LIST_ID`, if missing) to `wrangler.toml`.

## 1.1.0

Review fixes.

**Safety**
- **Allowlist in the WAF.** A new `honeypot_allow` list is excluded directly in the ban rules. The Worker also lifts existing bans that overlap it.
- **IPv6 narrowing.** If a `/64` ban would cover an allowlisted address, only the single address is banned.
- **Two trap tiers.** Unambiguous probes are blocked and banned; suspicious paths are blocked only.
  - The WordPress installer pages are no longer banned.
  - Patterns are tightened: `phpinfo.php` instead of `phpinfo`, exact database dump extensions.
  - `/.well-known/.env` is now trapped.
- **Verified bots** get the trap's 404 as well, but are never banned.
- **No whole-list replace.** Additions and removals are separate operations, so entries added by hand can never be lost.
- **Expiry grace.** An entry is removed only once its expiry is older than the event window, so its own old events cannot ban it again.
- **Rule placement.** Rules go after your existing custom rules by default, and their order is restored on every setup run. The trap rules come before the ban rules.

**Reliability**
- **Confirmed operations.** List writes are polled until Cloudflare completes them; a failed operation is reported, a busy account defers the write.
- **Expiry keeps working.** Expired and allowlisted bans are still removed when trap events or the allowlist cannot be read.
- **Paginated events.** Trap events are read in pages (`EVENT_PAGES`).
- **Health and alerts.** Status is kept in the ban list description; an optional `NOTIFY_URL` alert is sent after N consecutive failures and on recovery.
- **Fail-safe configuration.** `DRY_RUN` writes only when exactly `false`. Numeric settings must be whole numbers.

**Performance**
- **Indexed planner.** It is linear instead of `O(events × bans)`: 5,000 × 1,000 takes about 10 ms instead of about 250 ms.
- **Free-plan defaults.** `MAX_ITEMS` is now 2000 and `TTL_HOURS` is 72.

**Upgrading:** run `scripts/setup.mjs` again. The 1.0 trap rule takes over the ban-tier role and keeps its rule ID, so `TRAP_RULE_ID` stays valid. Add `ALLOW_LIST_ID` to `wrangler.toml`.

## 1.0.0

First release.
