# RahVPN ideas in WallWeb official 1.0 — 2026-12-14

Clean-room implementation of ideas only; no RahVPN code, assets or
texts. Base commit `d368da4` (official 1.0, code 115) → code **116**,
versionName stays **1.0**. No SOCKS5 changes. No Psiphon embedding
(permission still pending). MASQUE priority, ask-user, chain
semantics, RU/CN exclusion, fixed large map, one-page no-scroll
home, lean FA/EN parity and both themes preserved.

## Adopted

### 1. In-app notifications inbox
- Bell button with red unread badge overlaid on the Home header's
  top-end corner (portrait + landscape). It is an absolute overlay
  inside a `wrap_content` FrameLayout: no new row, no height added,
  `applyHomeSize` fixedDp budget and the fixed 224dp map unchanged
  (sim-checked). RTL: `top|end` gravity flips with layout direction.
- Bottom sheet list: title, body, relative time, unread dot.
  Tap an item = mark that item read; "Mark all read" button;
  empty state. Sheet rows use theme colors (`ww_text`/`ww_text_dim`,
  `bg_protocols_country`), badge `ww_red` in both themes.
- Persisted in Prefs (`inbox_v1` JSON), bounded to **30** entries,
  newest first, **deduped by key** — a repeated event never spams
  and never resurrects a read entry as unread.
- Sources (important local events only, no server push, no new
  permission):
  - update available (Settings update check; key `update:<version>`)
  - sudden disconnect (existing disconnect watcher alert; keyed by
    its 10-minute throttle window; recorded even when system
    notifications are off or the alert is throttled — that is
    the point of the inbox)
  - config catalog collapse (alive ≥50 → <50 on a complete load)
    and refill (back ≥50), day-keyed dedupe, previous count
    persisted across restarts.
- Degraded/failover/config-refresh stay system-notification only:
  they can repeat every throttle window and would fill the inbox.
- Badge refresh is revision-gated (`Prefs.inboxRevision`), checked
  in `renderInfo` and on the 30 s home tick — no per-second
  prefs parsing.

### 2. Error codes
Small stable registry (`ErrorCodes.kt`); codes are never reused or
renumbered. The code rides in the FA/EN user-visible string and as
`code=WW-Exxx` in the DiagLog line for that failure, so a user can
quote one code instead of describing the failure.

| Code | Meaning | User text | Log |
|---|---|---|---|
| WW-E101 | All routes failed | `error_all_routes_failed` | `all routes failed` |
| WW-E102 | Proof failed / exit rejected | `error_config_failed` | route proof rejected, config stage proof failed |
| WW-E103 | Report/log copy failed | `diag_copy_failed` (new) | `report copy result=failed` |
| WW-E104 | Update check/download/verify failed | `update_failed`, `update_verify_failed` | update check failed, sha mismatch |
| WW-E105 | TUN could not start | `error_tun_failed` | `tun establish failed` |
| WW-E106 | No usable core for device/ABI | `error_core_missing` | `core missing for location` |

Not every log line is churned — only main failure paths.

### 3. Fresh search each connect (tightening)
- **MASQUE gateway quarantine (new):** when a gateway attempt fails
  and the lastconn cache is invalidated (dead cached ring,
  exit-loc failure, hunt-slice failure, h3→h2 fallback), the failed
  peer is quarantined for **30 minutes**, scoped
  carrier+exitLoc+network (same scoping as the lastconn cache
  file), persisted in Prefs (cap 64). On the next connect the
  quarantined peer is stripped from the restored quick-reconnect
  ring (union with the existing wrong-exit negative cache), so the
  same dead gateway is not retried first — including after an app
  restart, which previously forgot the failure.
- Deprioritize, never ban: the Aether core has no exclusion list,
  so its scan may still pick the peer and proof decides; a later
  proof of that peer clears the quarantine. A healthy cached ring
  passes through untouched, so a proven cached connect stays fast.
  Quarantine decisions are logged (`quarantined=…`, ring strip /
  all-negative lines; peer addresses never logged).
- **Config endpoints (already strong, verified + sim-checked):**
  proof-failed (24 h, route-scoped) and burnt IP/SNI endpoints are
  deprioritized by `ConfigRanking` memoryTier (primary key) and
  skipped in `candidatesFor` unless every candidate is bad.
  Nothing is deleted; chain-reserve rules unchanged.

### 4. Auto = MASQUE priority (Farham re-emphasis, verified)
«حالت اتوماتیک میخوام حتما اولویت با ماسک باشه» — verified in
plain Auto (Auto location + Auto warp mode, no country pick, not
ask-user), no code change needed:
- Ladder: `masqueH2, masqueH3, masqueForeign, config, volunteers,
  WG family, Tor` (`Candidates.forSelection`).
- Learned ranking + TCP-first reorder, then the MASQUE-priority
  block moves plain MASQUE to the front regardless
  (`masque priority order` / `ordered.addAll(0, masque)`); manual
  WireGuard mode is the user's explicit carrier choice and is
  never pre-empted.
- NetworkAutopilot cannot demote MASQUE below config: it only
  hints which MASQUE carrier (h2/h3) and SNI lead, and config
  transport rank only orders inside the config pool.
- Parallel race: config/Tor may prove faster, but their win is
  held for a grace of up to **60 s from race start** while both
  plain MASQUE carriers get their verdict (second carrier runs
  sequentially inside the MASQUE deferred); a MASQUE success
  inside the grace replaces the config/Tor win. Bounded grace: a
  MASQUE landing after 60 s does not displace an already-proven
  config (holding a proven tunnel longer would hurt connect
  speed; documented residual).
- Final winner sort in plain Auto is MASQUE-first, latency second.
- Ask-user unchanged (user picks, never auto-pick; sheet order is
  MASQUE-first). Chosen-location unchanged (every method tested,
  best speed/ping + IP risk; MASQUE not forced).
- Explicit opt-in exception: ByeDPI light mode (Settings toggle,
  default **off**) still runs first in Auto when the user turned
  it on — that toggle is the user's explicit light-mode choice.
  With it off (default), plain Auto is MASQUE-first as above.
- Sim mirror proves: config@5s + MASQUE@30s → MASQUE wins;
  Tor@5s + MASQUE@45s → MASQUE; MASQUE fail verdict → config;
  MASQUE@70s (past grace) → config.

## Not adopted / evaluation only

### x86_64 + minSdk
- `jniLibs/x86_64` ships only `libamneziawg`, `libbyedpi`,
  `libwallwebovpn`; the main cores `libaether`, `libdnshelper`,
  `libtor`, `libxray` are missing there. `abiFilters` and splits
  are arm64-v8a + armeabi-v7a (+ universal). Adding an x86_64
  split today would ship a broken variant (no MASQUE/Tor/Xray),
  so **no x86_64 split is added** and no native builds were
  attempted (parent-only/heavy). x86_64 devices/emulators remain
  unsupported honestly; `error_core_missing` (WW-E106) already
  says so in-app.
- **minSdk stays 29**: Aether v2.5.0 Android builds require
  API 29+; lowering it would break the main core on API <29.
  Sim guards both (`minSdk = 29`, no `x86_64` in gradle).

## Verification
- `tools/sim_test.py`: 124-series checks (inbox bounds/dedupe,
  bell overlay/no height growth, error-code uniqueness + FA/EN +
  log tags, quarantine ordering mirror + wiring, config
  deprioritize, MASQUE-first race mirror + ladder guards,
  ask/chosen unchanged, version 116/1.0, minSdk/x86 guards) plus
  the full existing suite.
- `compileReleaseKotlin` (offline, local Maven).
- Whole-app re-check on touched areas: home layout budget
  (portrait+landscape id parity, map fixed), settings/update flow
  (inbox dedupe, E104), connect paths (quarantine, MASQUE
  priority, config ordering), FA/EN parity, both themes.
- No APK build/push/publish in this round.

## Residuals / phone-test items
- Bell overlay sits over the header corner: portrait title is
  padded 44dp both sides and the landscape header row reserves
  44dp at the end so the bell never sits on the status pill
  (verified in layout; width only, no height growth). Still
  check on phone in FA/EN, light/dark, portrait and landscape
  that it does not visually collide, and that the badge
  count/dots/mark-read behave. Inbox title/body text is frozen
  in the language active when the event was recorded; entries
  do not re-translate after a language switch (accepted).
- Inbox entries from a real sudden disconnect, a real update
  check, and a catalog collapse/refill need phone confirmation.
- Error codes visible on real failures (E101 home error, E104
  update, E103 copy) and quotable in a copied report.
- Quarantine: fail a MASQUE connect, reconnect — log should show
  quarantine + ring strip / full scan instead of quick-reconnect
  to the same gateway; healthy reconnect stays fast.
- MASQUE-first Auto on phone: config proving faster must still
  yield to MASQUE inside the 60 s grace.
- x86_64 remains unsupported (missing main cores); minSdk 29.
