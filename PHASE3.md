# Phase 3 — OpenVPN/VPN Gate + Tor + Psiphon honesty (2026-12-11)

Version 0.3.0 (code 6) → 0.3.1 (code 7) → **0.3.2 (code 8)**, minSdk 29.
APK: `dist/WallWeb.apk` (= `dist/wallweb-v0.3.2-debug.apk`), debug-signed.
Clean v0.2.4 hotfix (same connect fix, no phase-3 protocols):
`dist/wallweb-v0.2.4-debug.apk`, 18,855,374 B, MD5
`b1495bb60453e2e3a44e72e0558d4733`, branch `hotfix-0.2.4` commit
`64b393e`. Install v0.2.4 before v0.3.2 if testing both (downgrade block).

## v0.3.1 hotfix — v0.2.3 connect regression (field report 21:09)

Farham on v0.2.3, Outside-Iran ladder: Foreign exit ×2, MASQUE ×2,
WireGuard — all "No answer in time", nothing connected. Cause was the
v0.2.3 test-all probing design, not identity/network: budgets were
fair-share divided (`remaining/left`) inside a 180 s total with a 100 s
primary window, so gool/mim got ~50 s each and the WARP-nearest
fallback routes were starved to ~17 s each — too short for Aether
registration/scan on Iranian mobile networks. Auto mode also probed
every method before connecting and restarted the winner (30 s budget),
so even a working route could be lost.

His diagnostic log pinned it exactly: gool budget 49,999 ms, mim
49,662 ms, fallback masque_h3 16,552 ms, masque_h2 16,385 ms, wg
16,037 ms — all killed by the app while the core's balanced scan
(2,079 candidates, target 6 successes, 120 s core deadline, ~5 s RTT)
was still working; masque_h2 found 3 candidates at 21:09:14-15 and was
killed at 21:09:15. The core works; app budgets starved it.

Fix (v0.2.4 hotfix + v0.3.2):
- Auto mode: **first success wins immediately** (v0.2.2 behavior),
  remembered/learned fastest first, connect with that process, no
  probing the rest, no restart. Results card shows tested-up-to-winner.
- Per-method budgets full, never fair-share divided, aligned with scan
  reality: MASQUE 75 s, WireGuard 60 s, foreign nested 120 s,
  OpenVPN 45 s, Tor 150 s. Totals sized to budget sums (auto 450 s,
  ask-after-test 600 s), bounded with stage progress + cancel; ask
  mode keeps per-method results; winner restart gets full budget.
- Scan mode per route instead of balanced everywhere: **turbo** for
  nearest (first answering candidate, 45 s core deadline) and
  **verified** for gool/mim (60 s, hops in separate ranges — what
  moves the exit out of Iran).
- Endpoint cache shared across routes/connects: core persists a
  last-good gateway ring (`aether-lastconn.toml`) and
  `--quick-reconnect` verifies+reuses it, skipping the scan — but one
  file serves all carriers and mismatches are ignored/overwritten, so
  MASQUE and WireGuard clobbered each other. App now keeps per-carrier
  copies (`lastconn-cache-<carrier>.toml`), restores before start,
  snapshots on stop.
Farham's order: add the remaining protocols marked coming-soon.
Kept: free-only, no user configs (VPN Gate exception), FA/EN, connection
memory/smart/auto-best, bounded probing, plain errors, diagnostics per
route, approved UI identity.

## Per-protocol verdict

- **OpenVPN + VPN Gate: integrated.** OpenVPN3 core 3.12 (MPL-2.0) +
  own JNI glue, built for arm64-v8a/armeabi-v7a/x86_64
  (`libwallwebovpn.so`, `tools-build-openvpn.sh`, glue in
  `native/openvpn-glue/`). Picking a VPN Gate country (or "Best server")
  selects the VPN Gate location; Connect uses that country's best server
  (UDP → ping → speed) with failover to the next servers (max 3,
  45 s budget). License texts in `assets/licenses/openvpn/` + Settings.
- **Tor: integrated.** tor 0.4.9.18 via vendored tor-android 0.4.9.18.1
  (`libtor.so` arm64 + GeoIP from the AAR; TorService/jtorctl sources
  recompiled in-app because the AAR needs minCompileSdk 37 / Java 24 —
  see `tools-fetch-tor.sh`), IPtProxy 5.10.0 AAR (Lyrebird
  webtunnel/obfs4/meek_lite, Snowflake, DNSTT) as a normal Gradle
  dependency (prefetched into the VM local Maven; committed Gradle files
  stay standard mavenCentral). Bridges fetched in-app from Moat
  circumvention settings (country=ir) over meek_lite fronting, Guardian
  DNSTT tunnel second, direct HTTPS last; defaults/builtin fallbacks;
  cached in private storage, never hardcoded, never logged. Exit country
  Auto + curated list in Locations, persisted, applied via torrc +
  control SETCONF ExitNodes/StrictNodes. License texts in
  `assets/licenses/tor/` + Settings.
- **Psiphon: blocked on sponsor permission — not embedded.** No core, no
  placeholder IDs, no extracted config. The location card now explains
  plainly (spike §6 "before sending" wording, FA/EN) that Psiphon needs
  Psiphon Inc. permission we have not received, with a button to the
  official Psiphon app. Draft sponsor email exists in the spike; not sent.
- **MS-SSTP: not done** (next). OpenVPN route first; SSTP on VPN Gate
  (Open SSTP Client, MIT) remains the follow-up.

## Architecture / decisions

- **Auto ladder** (Auto location + Auto mode): MASQUE h3/h2, WireGuard,
  OpenVPN (VPN Gate), Tor last. Manual WARP mode still restricts to WARP.
  Explicit VPN Gate / Tor locations ignore WARP mode and ByeDPI light mode.
- **Probing gate (documented choice):** in auto mode OpenVPN/Tor are only
  probed when no faster route connected, or they are the learned fastest
  on this network. In ask-after-test mode every method is tested.
  Rationale: an OpenVPN probe is a real connect that establishes a TUN —
  probing it on every connect would churn the TUN and add up to 45 s;
  Tor is slow by design. Memory/smart integration is unchanged: success
  and failure of both routes are recorded and ranked like the others.
- **OpenVPN probe semantics:** probe = real connect + HTTPS proof through
  the tunnel, then disconnect (TUN released) unless it is the winner;
  the winner reconnects (bounded 45 s, server failover) — same
  stop/restart pattern as Aether. The app is *not* excluded from the
  OpenVPN TUN (protect() guards the transport socket, the OpenVPN
  Connect pattern), which is what makes through-tunnel ping/exit probing
  and monitoring possible. Side effect: app traffic (feed refresh) also
  rides the volunteer server while connected. Stats from core TUN byte
  counters. **Smart Iran routing does not apply** on this route (core
  owns the TUN, no per-flow hook) — the Locations screen says so.
- **Tor TUN:** our TUN → Tun2Socks Tor mode → Tor SOCKS5 127.0.0.1:19050.
  TCP-only: non-DNS UDP dropped (apps fall back to TCP; calls/games/UDP
  do not work — UI says so), DNS via Tor DNSPort 127.0.0.1:19053,
  placeholder resolver 10.192.0.1, no Iran direct-bypass. TUN established
  only after bootstrap 100% + HTTPS proof through Tor SOCKS. Bootstrap %
  shown plainly on Home. Tor stays running between probe and winner
  (no TUN held, restart is expensive). Transports tried in preference
  order webtunnel > obfs4 > snowflake > dnstt (max 3, budget-split);
  cached bridges failing everywhere trigger one Moat refetch + retry
  when budget remains. TorService vendored with one adaptation: defaults
  torrc pins SOCKS 19050, no HTTP tunnel, DisableNetwork 1 until the
  engine attaches control listeners and sets exit country.
- **Monitor/failover:** ping = HTTPS through the active tunnel for every
  route. Aether keeps in-place failover (Aether rotation only; if all
  Aether fails and the ladder has OpenVPN/Tor, full reconnect takes
  over). OpenVPN/Tor death or degradation → record failure + full
  reconnect through the memory-ranked ladder (explicit locations
  reconnect the same route: next servers / fresh bridges). Tor ping
  thresholds are Tor-realistic (only >3 s counts as bad).
- **Diagnostics:** new OpenVPN step (core present) and Tor step (core,
  PT start, real bounded Moat bridge fetch / cache, bootstrap/exit when
  connected). Tunnel step probes the actually-connected route.
- **APK size / ABIs:** libtor + IPtProxy libgojni are arm64-only in this
  build (Aether already is). armv7/x86_64 Tor would add roughly
  13 MB compressed per extra ABI (libtor ~3.2 MB + libgojni ~9.6–10 MB);
  revisit with per-ABI splits. OpenVPN .so ships all three ABIs
  (~2.5/1.7/2.6 MB raw). GeoIP (exit country) is `res/raw/geoip`
  (~2.8 MB compressed in APK; geoip6 skipped, IPv6 is not routed).

## Verified locally

- APK builds (`gradle-inprocess.sh -I local-maven-init.gradle.kts
  assembleDebug`), badging `app.wallweb.vpn` v0.3.0 code 6, minSdk 29,
  targetSdk 35, debug-signed.
- Native libs inside APK: arm64 libaether + libbyedpi + libtor +
  libgojni (IPtProxy) + libwallwebovpn; armeabi-v7a/x86_64 libbyedpi +
  libwallwebovpn (Tor stack arm64-only by design, libgojni excluded for
  other ABIs in packaging). `res/raw/geoip`, openvpn/tor license assets,
  TorService in merged manifest (exported=false).
- Size 37,935,177 B (~38 MB, up from 19 MB: libgojni ~9 MB compressed,
  libtor ~3 MB, GeoIP ~3 MB, OpenVPN 3 ABIs ~3 MB). MD5
  `0ee38642c82c315df99d7468087ee7e0`.

## Honest unverified-on-device list

Nothing in phase 3 has run on a phone yet. First real test is Farham's:

- OpenVPN live handshake to a VPN Gate server from Iran (UDP and TCP),
  TUN handover/reconnect rebuild, pushed DNS, exit IP, speed.
- Whether DPI in Iran kills OpenVPN (UDP fingerprint / TCP) on his network.
- VPN Gate feed HTTPS fetch from Iran (VM could only fetch HTTP).
- Tor bootstrap in Iran: meek_lite-fronted Moat fetch, whether
  circumvention settings for `ir` returns webtunnel bridges, PT
  bootstrap per transport, exit-country accuracy with StrictNodes.
- Java SOCKS-auth fronting config through HttpURLConnection on Android
  (Orbot-proven with OkHttp; same stack, still unproven here).
- Tor in-process restart (stop → connect again, route switching),
  battery/heat on long Tor sessions, app behavior with UDP dropped.
- OpenVPN stats direction (tun in=up/out=down assumed), monitor
  reconnect on server drop, feed refresh while riding the tunnel.
- Ask-after-test with all methods: total time (Tor may be time-boxed by
  the 180 s overall budget when Aether+OpenVPN probing eats it first).

## Farham phone test steps

1. Install `WallWeb.apk` over the old version.
2. Locations → VPN Gate: pick a country (e.g. Japan) → Home → Connect.
   Expect: trying OpenVPN, connected, method "OpenVPN (VPN Gate)",
   ping + exit country; check IP location in a browser.
3. Disconnect. Locations → Tor exit country: leave Auto (or pick
   Germany) → Home → Connect. Expect: fetching bridges → connecting %
   → connected (slow is normal); check IP location; try a normal site.
   Calls/games/UDP will not work on Tor — that is expected.
4. Locations → Psiphon: tap it — should explain permission is needed,
   with a button to the official app. It must not connect.
5. Home → Auto → Connect: should connect via the fastest route as
   before (OpenVPN/Tor only if WARP routes fail). Settings →
   ask-after-test ON → Connect: all methods tested with pings, pick one.
6. Settings → Troubleshooting → run: new OpenVPN and Tor steps should
   pass (Tor step fetches bridges for real).
7. Report: per route connected or not, method + ping + exit shown, any
   error text, phone model/Android version. If Tor/OpenVPN fails,
   share the diagnostics report.

## v0.3.3 — field-log fixes (Farham, 2026-12-11 21:25–21:34)

Log facts: Tor Moat bridges fetched, webtunnel bootstrap stuck 50%,
obfs4 45%, `tor geoip copy failed — NotFoundException res/raw/geoip`;
auto masque_h3 connected ~25 s (ping shown 3758 ms, core: 497 ms to
Cloudflare), ask-mode h3 failed full 75 s while h2/wg connected in
seconds; VPN Gate feed DNS-filtered to 10.10.34.35, zero servers.

Fixes:
- **GeoIP**: moved `res/raw/geoip` → `assets/geoip`. Root cause:
  `openRawResourceFd()` throws NotFoundException on compressed raw
  resources, so the copy never ran and `ExitNodes {se}`+`StrictNodes 1`
  had no country data — bootstrap stall at ~50%. Copy now streams from
  assets (size-checked); if GeoIP is ever missing, exit country is
  dropped to Auto instead of blocking bootstrap. Verified
  `assets/geoip` (9,955,331 B) inside the APK.
- **VPN Gate feed**: DoH-resolved public IPs first (ResolverRacer
  `resolveA`, private/filter-sink answers dropped), HTTPS by IP with
  SNI/Host/cert pinned to www.vpngate.net, then plain HTTPS, then HTTP
  fallbacks. Persistent cache + stale-while-revalidate (Locations shows
  saved list + age; connect refreshes cache older than 12 h, falls back
  to saved list). Diagnostics step uses the real fetch path.
- **Tor bootstrap**: budget 150 s → 300 s (totals 600/750 s), stall
  abort after 45 s flat progress so the next transport/refetch gets a
  chance, Moat settings+defaults+builtin merged/deduped (up to 6
  bridges per transport instead of 2).
- **Ping**: real tunnel RTT (TCP connect through SOCKS / direct for
  OpenVPN, best of 2) instead of full HTTPS trace duration; method
  comparison and failover thresholds now use real latency.
- **MASQUE h3**: one in-route retry inside its budget (3/5 + rest,
  fresh core start reuses endpoint cache) before declaring failure.

APK: `dist/WallWeb.apk` = `dist/wallweb-v0.3.3-debug.apk`, v0.3.3
code 9, minSdk 29, targetSdk 35, debug-signed, 38,433,580 B,
MD5 `dcd6304083903a29c8f0506b8c5eddcc`. Badging + native libs +
assets/geoip verified in APK. Not yet device-verified: Tor bootstrap
with GeoIP + SE exit, DoH feed fetch from Iran, real-ping values.
