# Changelog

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
