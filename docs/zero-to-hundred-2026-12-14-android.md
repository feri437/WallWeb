# WallWeb Android zero-to-hundred debug — 2026-12-14

Base: official 1.0, versionCode 116, commit `92af217`.
Result: versionCode **117**, versionName stays **1.0** (in-app
version still reads 1.0). No SOCKS5 changes. No Psiphon /
Windscribe / Proton or other permission-gated embedding
(Psiphon remains an unavailable card + empty sponsor stub).
RU/CN exits excluded everywhere checked. Credit
«توسعه داده شده توسط @Mr_f_ho» / "Developed by @Mr_f_ho"
unchanged. Lean texts unchanged (no string changes this
round; FA/EN parity re-verified 674/674 keys, format
placeholders match — `%%` vs `٪` is the only diff shape).

Method: three passes. Pass 1 audit + fix across all four
sections and all cores. Pass 2 fresh-eyes re-audit of every
touched file plus a dedicated **smart connection** audit
(Farham add: «اسمارت کانکشن رو هم چک کن»). Pass 3 final
verification (full sim suite + Kotlin compile; results at
the end). No APK built, nothing pushed/published (parent
does release mechanics).

## Pass 1 findings + fixes

### F1 (P1) 1.0 → 1.0 update was never offered
`UpdateChecker` parsed the release-notes version code only
as `version code[:=]N`, but `tools/prepare_github_release.py`
wrote ``versionCode `116` `` — no colon, so the code parsed
as absent. With versionName stuck at 1.0, newness fell back
to name compare (1.0 == 1.0) and the update was silently
never offered. Fix both sides: the regex now accepts
`Version code: N`, `version code = N` and
``versionCode `N` ``; the prepare script emits the canonical
`- Version code: N` line. `UpdateAvailable` also carries
`latestCode`, and the inbox dedupe key is now
`update:<version>:<code>` — a name-only key deduped the
second 1.0 update away even after the parse fix.

### F2 (P2) Home emergency tier defeated by render ticks
On short screens the emergency tier (6) hides
notice/last-used/suggestion so the bottom cards are not
clipped. But `renderInfo` re-showed the notice on every
~1 s tick, and `applyHomeSize` then saw its old size key
and returned early — the hide was undone and the bottom
could clip again (the exact Farham screenshot class).
Fix: intended visibility (notice from `noticeRes`,
last-used/suggestion from explicit flags set in
`refreshMemoryUi`) now drives the height budget and the
size key; render ticks respect tier 6; rows restore as
soon as they fit. The fixed 224dp map and the tier budgets
are unchanged.

### F3 (P3) Inbox long-key dedupe
`inboxAdd` compared the raw key but stored `key.take(80)`;
a >80-char key never matched its stored form and repeats
duplicated. Key is now normalized before dedupe. (Current
keys are short; latent.)

### F4 (P3) Diagnostic report could not name its build
Report header said only `WallWeb 1.0`. With 1.0 builds
differing only by versionCode, a copied report could not
say which build it came from. Header now
`WallWeb 1.0 (code 117) — diagnostic report`.

### F5 (P3) Stale-contract comments
- `configChain` comment claimed explicit chain falls back
  to direct — the opposite of the enforced rule. Corrected
  (explicit chain never direct; only an Auto/Foreign ladder
  chain candidate may degrade, reported as config_direct).
- `CoreAvailability` claimed Aether/Xray/Tor arm64-only;
  arm32 ships every core now, x86_64 ships only
  AmneziaWG/ByeDPI/OpenVPN. Corrected.
- Duplicate picked-country ranking comment (risk-first old
  vs ping-first current) merged to the current rule.
- Mojibake in a DNS comment fixed.

## Pass 2 — smart connection («اسمارت کانکشن»)

Audited: Auto/smart selection, MASQUE priority, autopilot /
per-network learning, failover/reconnect, anti-flap,
ask-user vs auto, chosen location, instant switch,
dead-server/gateway quarantine, network-change recovery
(operator / Wi-Fi / data-SIM), probing/radar battery+data.

Verified holding (no change):
- Plain Auto ladder MASQUE h2 → h3 → masque_foreign →
  config → volunteers → WG family → Tor; learned ranking +
  TCP-first order only inside that; MASQUE-priority block
  re-fronts plain MASQUE; manual WireGuard mode is never
  pre-empted. Parallel race holds a config/Tor win up to
  60 s from race start for both MASQUE carriers' verdict;
  a MASQUE success inside the grace replaces it; past the
  grace a proven config is not displaced (bounded, by
  design). ByeDPI light mode runs first in Auto only when
  the user explicitly enabled it (default off).
- Ask-user: sheet is non-cancelable with explicit Cancel,
  no timeout auto-pick, a failed pick re-asks instead of
  substituting. Chosen location (Auto/Foreign + country)
  tests every method that can exit there, winner by
  speed/ping score then IP-risk; explicit protocol +
  country keeps exactly that protocol, pinned.
- Explicit chain: MASQUE first hop, exit = config country,
  never direct fallback; chain-held configs stay visible
  and counted (labelled), mass-failure real-delay batches
  stay inconclusive and do not exile the catalog;
  manual refresh re-arms automatic real-delay.
- Gateway quarantine: failed MASQUE peer quarantined 30 min
  scoped carrier+exitLoc+network, persisted, stripped from
  the quick-reconnect ring, cleared on proof; deprioritize
  never ban. Config proof-failed (24 h) / burnt endpoints
  deprioritized, never deleted.
- Network change: capability signature includes data-SIM
  subscription id; debounce; captive portal pauses without
  killing; reconnect loop wakes on network change instead
  of sleeping out its backoff; smart-reconnect off leaves
  the tunnel and says so; DNS-only rides through.
- Instant switch: SwitchDispatch restarts the session on
  the new pick now, identical re-picks deduped service-side,
  honest toast when dispatch fails.
- Learning: per-network candidate scores (weighted ping +
  connect duration, time-of-day, failure penalty decaying
  over ~6 h, 7-day remembered-best expiry, country-scoped),
  autopilot profile per network fingerprint (operator +
  transport + network key; SSID only as existing HMAC).

### S1 (P2) Anti-flap could postpone failover forever
`ConnectionHealth`: a degraded verdict, one good sample,
then degraded again reset the 18 s hold from zero — an
intermittent bad/good/bad tunnel never escalated. Fix:
accumulated degraded time survives a brief recovery (only
the clean interval is excluded); a full 20 s clean
recovery still resets; real death still bypasses at once.
Sim mirror proves both shapes.

### S2 (P2) Autopilot freshness refreshed without proof
A Tor/volunteer win called `recordSuccess` with no learned
fields, which still bumped `successAtMs` — keeping a stale
MASQUE carrier/SNI/config-transport preference "fresh" for
another 7 days, indefinitely. Fix: nothing learned → no
write. Future-dated stamps (clock moved back) also no
longer read as fresh for preferences or calibration.

### S3 (P2) MASQUE-foreign win learned nothing
`masque_foreign` is plain MASQUE h2, but
`recordAutopilotSuccess` mapped only masque_h2/h3, so its
carrier+SNI proof was discarded. Now learns h2 + SNI;
mim/gool learn SNI only (outer hop), not the plain carrier
choice.

### S4 (P3) Radar cap reset on process death
Config radar warm is bounded 16 configs / 10 min / 20 s,
battery-profile and thermal/QoS gated — but the timestamp
was in-memory, so repeated cold starts could re-radar far
oftener. Persisted (`radar_last_ms`); future stamp never
blocks.

Pass 2 also re-read every pass-1 diff fresh: one extra
guard added (blank config-transport string cannot count as
learned). No other defects in touched code.

## Per-core / protocol verdicts (code-level)

- **MASQUE h3/h2**: ladder/grace/quarantine/SNI rotation
  (MCI+SamanTel grok.com first, Irancell/others
  chatgpt.com first, never www.cloudflare.com) verified.
  Operator classification MCCMNC-first (43211 MCI, 43235
  Irancell, 43220/21 Rightel, 43210 SamanTel, 43208/50
  Shatel), name fallback EN+FA, validated Wi-Fi = Modem
  beats data-SIM, unvalidated Wi-Fi does not.
- **WireGuard / AmneziaWG / WARP scan / nested (gool/mim/
  gool-classic/WARP-in-WARP)**: explicit-only where
  required (warp2 never in Auto/Foreign), gool omitted for
  non-NAT64 countries in picked-country ladders, exit proof
  RU/CN-rejecting. No defect found.
- **Xray config direct + chain**: see smart section;
  catalog/refresh/real-delay guards verified.
- **OpenVPN / SSTP / SoftEther (VPN Gate)**: volunteer
  ladder order, AUTH_FAILED handling, in-place next-server
  recovery with blocking TUN, renegotiation grace. No
  defect found.
- **Tor + Tor-over-WARP**: explicit Tor reserves the
  Tor-over-WARP fallback budget; transports
  webtunnel/obfs4/snowflake/meek_lite/dnstt; exit
  RU/CN excluded; bootstrap stage honest. No defect found.
- **ByeDPI**: light mode explicit opt-in, strategy learning
  per network, judged probe. No defect found. (SOCKS5
  untouched per Farham.)
- **VPNBook**: explicit-only (never Auto/Foreign/country
  ladders), WG → Outline → OpenVPN, trust warning. No
  defect found.
- **VPN Gate**: feed RU/CN-filtered, country pin honoured.
  No defect found.
- **DNS modes**: auto/Cloudflare/Google/AdGuard/Quad9/
  OpenDNS, encrypted DoQ/DNSCrypt/anon fail-closed via
  helper, Iran anti-sanction (Shecan/Electro/Begzar/
  403.online) DNS-only/direct only, in-tunnel fallback to
  Cloudflare is noticed, never silent. No defect found.
- **Home**: bell overlay (no height growth, RTL end),
  badge revision-gated, inbox sheet mark-read/all, fixed
  large map + exit-flag pill (IR honest), bottom budget
  tiers + F2 fix.
- **Protocols**: grouped cards, ByeDPI/DNS rows, core-missing
  honest state (WW-E106), explicit protocol stays.
- **Configs**: catalog load-once, manual refresh, search/
  chips, chain toggle two-way sync, detail real-delay,
  chain-held visible/counted.
- **Settings/Diagnostics**: copy report (WW-E103 on
  failure), backup export/import strict allowlist both
  directions (RU/CN pins rejected, defaults faithful),
  update check (F1 fix, WW-E104, SHA-256 + cert continuity
  verify), theme system/light/dark/AMOLED, FA/EN switch.
- **Widget / tile / shortcuts**: state/method/fresh-ping
  only, double-tap guards, consent fallback opens app,
  shortcut connect/disconnect confirm in-app (exported
  activity), theme/language repaint.
- **Lifecycle**: fragments view-lifecycle scoped, dialogs/
  sheets dismissed on destroyView, ask sheet re-shows after
  rotation, tab + diagnostics origin restored, configChanges
  recreate keeps the service session.
- **Error codes** WW-E101..E106: registry unique, FA/EN
  strings carry the code, main failure logs tag
  `code=WW-Exxx`.

## Ranked residuals

1. **Release tag/asset shape (parent)**: 1.0 → 1.0 needs a
   new tag or replaced assets plus the `Version code:` line
   in notes (now emitted by the prepare script, and old
   shapes parse). `prepare_github_release.py` still bundles
   a single APK; the three-variant release (universal/
   arm64/arm32) is parent mechanics — the in-app picker
   already ABI-matches and verifies per-asset digest.
2. MASQUE grace is bounded at 60 s from race start: a
   MASQUE landing later does not displace a proven config
   (deliberate connect-speed trade-off, documented).
3. Inbox title/body frozen in the language active when the
   event was recorded; no re-translation after switch.
4. x86_64 unsupported (main cores missing there; no split
   shipped, WW-E106 says so in-app); minSdk 29 (Aether).
5. Same-operator data-SIM switch keeps the network key, so
   no proactive reconnect; monitor failover covers a dead
   tunnel. Captive portal on the same Wi-Fi key shows no
   new notice until the key/validation changes.
6. Mass-failure real-delay batch clears the previous ping
   on failed rows (inconclusive = unmeasured, by design);
   rows stay direct and re-measure on the next pass.
7. Play Protect scan warning for sideloaded builds remains
   a distribution fact, not an app defect.

## Phone-test items (Farham)

- Update check from 116: 117 offered as update (1.0 → 1.0),
  inbox bell badge appears once, not duplicated on re-check.
- Short screen / large font + error up: bottom cards not
  clipped, notice does not flicker back over the error.
- Smart: Auto connect — config proving first still yields
  to MASQUE inside ~60 s; ask mode never auto-picks;
  picked country tests all methods; explicit protocol +
  country stays that protocol.
- Smart: degrade a tunnel intermittently (bad/good/bad) —
  failover eventually escalates; a single dip does not.
- Network switch MCI ↔ SamanTel ↔ modem Wi-Fi while
  connected: operator label updates at once, reconnect on
  the new network, learned method for that network leads.
- Kill/reopen the app repeatedly on Home: radar does not
  re-probe configs every cold start (log `config radar
  warm` at most once per 10 min).
- Bell/inbox in FA/EN, light/dark/AMOLED, portrait +
  landscape; copy report shows `(code 117)`.

## Pass 3 verification

- `tools/sim_test.py`: full suite ALL PASS, including new
  125-series (update notes shapes, inbox keys, home
  emergency intended rows, diag code, stale comments,
  smart anti-flap mirrors, autopilot proof-only freshness,
  radar persistence, smart semantics guards, version
  117/1.0 + FA/EN changelog).
- `compileReleaseKotlin` (offline, local Maven):
  BUILD SUCCESSFUL on the final code (only pre-existing
  deprecation / always-true-condition warnings).
- No APK, no push, no publish in this round.
