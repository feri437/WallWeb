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

## v0.3.4 — full audit + fix pass (Farham, 2026-12-11 22:00)

Field facts (v0.3.3): Tor obfs4 connected (100%, ping 448 ms), MASQUE
h2 151 ms, WireGuard 142 ms selected, TUN established, ping 145–186 ms
shown — but «هیچی کار نکرد روش تلگرام و اینا»: no app traffic through
the tunnel. VPN Gate feed `dohIps=0` every fetch, HTTPS to filtered
10.10.34.35 timed out, HTTP fallback died on cleartext policy. MASQUE
h3 turbo scan failed 45 s + 30 s while h2 connected in ~9 s.

### Root causes + fixes

1. **Connected but no traffic** (compounding forwarder weaknesses):
   - Executor `core=8, max=64, queue=256` only ever ran 8 tasks;
     post-TUN SYN/DNS flood starved apps. Now separate SynchronousQueue
     pools (TCP-connect 96, DNS 48, UDP-open 32), rejection removes the
     flow + RST, connect timeout 20 s → 10 s.
   - App DNS was DNS-over-TCP to resolver:53 through WARP SOCKS —
     unreliable; dead DNS = every app offline while probes pass. Now:
     cache (TTL-clamped, ID rewritten) → DoH through the tunnel to the
     chosen service → DNS-over-TCP → UDP ASSOCIATE. Oversize DNS
     answers truncated with TC bit instead of vanishing past MTU.
   - No IPv6 in TUN: apps tried IPv6 outside the VPN first. TUN now
     routes `::/0` (fd00::2) and Tun2Socks rejects fast (TCP RST /
     ICMPv6 port-unreachable) so apps fall back to IPv4 immediately.
   - UDP payloads dropped while ASSOCIATE was opening; now queued
     (32/flow) and flushed. TCP flow control: client window tracked
     (window-scale parsed/offered), unacked segments kept, dup-ACK
     retransmit — bursts no longer stall permanently.
   - **ForwarderSelfTest**: after connect + in diagnostics, synthetic
     DNS + TCP/HTTP raw IP packets through a throwaway Tun2Socks on a
     socketpair against the real core — proof apps can browse, not
     just SOCKS. Failure after one retry shows a plain error notice.
2. **VPN Gate feed `dohIps=0`**: ResolverRacer accepted Iran's instant
   plain-UDP DNS injection (10.10.34.35), then filtered it as
   non-public and returned empty before DoH could win. Race now only
   accepts responses with a public A record; filtered answers logged
   and racing continues; more DoH endpoints; per-transport DiagLog.
   Feed ladder adds HTTPS via running-tunnel SOCKS (Aether/Tor/ByeDPI),
   bare-domain attempts, cleartext HTTP allowed only for vpngate.net
   (networkSecurityConfig), fetch lock + 50 s deadline + atomic cache,
   and a bundled seed snapshot (top 60 servers, 2026-12-11) so the
   list + OpenVPN work on first run even if every fetch fails.
3. **h3 kept failing first**: probe successes for h2/WG were never
   recorded for learning, failure penalty 160 was trivial, untried
   scored 10000. Now every probe success is recorded, penalty 500
   decaying, unknown = 600, ping capped. h3 first attempt gets 4/5 of
   budget (≥60 s, past the scan's own 45 s deadline); retry only on
   fast failure, with lastconn gateway cache invalidated.
4. **Audit fixes**: ByeDPI now monitored + failover (was "connected
   forever"); OpenVPN session generation token (stale thread/events
   can't corrupt a new session); config decode cached (sort comparator
   no longer re-decodes); Aether/ByeDPI stop waits for exit (port
   rebind); teardown core stops off main thread, capture-safe vs
   reconnect; Tor stall-abort includes 0% (2× window), bridge lines
   validated against torrc injection, GeoIP exact-size check;
   DNS-only mode forwards via DoH first with response validation
   (plain UDP to 1.1.1.1 is the filtered path) + pool fix.

### Verification

- `tools/sim_test.py` ALL PASS: seed CSV parse/configs/remote-IP,
  public-IP filter, Iran prefixes sorted/non-overlapping + samples,
  DNS A parse, IPv6 checksum, FA/EN string + placeholder parity.
- Build + APK badging/native libs/assets verified (below).
- Phone-only (Farham): real TUN traffic (Telegram/site/Iranian site),
  VPN Gate list + OpenVPN connect from Iran, Tor still connects,
  h3/h2/WG order after learning, diagnostics forwarder step PASS.

APK: `dist/WallWeb.apk` = `dist/wallweb-v0.3.4-debug.apk`, v0.3.4
code 10, minSdk 29, targetSdk 35, debug-signed, 38,980,753 B,
MD5 `5f4112e140577e13dedc3187193081e8`. Badging + native libs
(arm64 aether/byedpi/tor/gojni/wallwebovpn; armv7/x86_64
byedpi/wallwebovpn) + assets/geoip + assets/vpngate-seed.csv verified
in APK; sim_test ALL PASS. Known open items: per-SSID learning needs
a Wi-Fi/location permission decision (SSID redacted on Android 10+
without it — Wi-Fi networks currently share one learning bucket);
update checker still points at placeholder repo `farham4371/wallweb`
until Farham approves creating it; Psiphon still blocked on sponsor
permission; MS-SSTP not done.

## v0.3.5 — field-log fixes + reliability + user-eye pass (2026-12-11)

Farham's v0.3.4 log (22:28–22:39): MASQUE h2 TUN traffic real
(self-test ok, 280 TCP flows, 11 MB down, 0 fail), Tor obfs4
connected, VPN Gate feed eventually fetched (98 servers), seed list
works. Fixes:

1. **OpenVPN instability — root cause found**: the per-server probe
   budget (~14 s) was passed to the core as `connTimeout`; the core
   fired RECONNECTING ~14 s after connect START even though
   CONNECTED arrived at 2 s, re-authenticated against SoftEther,
   hit AUTH_FAILED and died. Now `connTimeoutSec = 0` (core
   default); our latch bounds probes and stop() is explicit.
   Plus: monitor gives internal renegotiation a 90 s grace window
   (probe failures don't accumulate); a died session tries the NEXT
   VPN Gate servers in place (UI stays CONNECTED, dead host
   excluded) before any full-ladder reconnect; winner restart tries
   the just-proven server first instead of re-probing KR/RU before
   JP; HTTPS proof only counts while core reports CONNECTED and
   exit ≠ IR for a foreign server (log showed exit=IR for JP —
   probe ran during RECONNECTING with TUN down); exit country falls
   back to the server's country, never a stray IR reading.
2. **Tor ping 11881 ms** was cold-circuit stream setup, not RTT.
   Latency now discards the first (circuit-warming) connect and
   takes best of the warm ones (probe + monitor). Tor self-test
   timeout 20 s → 45 s and a failed synthetic test no longer
   brands the tunnel broken when real traffic counters flow
   (field: 33 TCP flows ok while self-test failed).
3. **VPN Gate feed spam**: fetch is throttled + single-flight with
   shared result — fresh cache (<12 h) returns quietly, failure
   backoff 3 min / success interval 10 min when a usable list
   exists; manual refresh + diagnostics force. Seed-list log once.
4. **h3 ranking**: failure penalty 500 → 900; learned order +
   per-method scores now logged every ladder (ask mode included)
   so ordering is verifiable from logs. (22:33 log already showed
   order=[masque_h2, masque_h3] after h2 successes.)
5. **Reliability/speed** (Farham: «کلا رو سرورا و وصل شدن برنامه
   کار کن»): per-server VPN Gate memory (proven first,
   recently-failed sink, ≥2 recent UDP failures → TCP/443
   preferred over UDP); parallel 2.5 s TCP reachability pre-check
   of top-8 TCP candidates; OpenVPN attempts 3 → 4 servers × 15 s;
   Aether readiness detection 8 s/1.5 s → 4 s/0.4 s probe cadence;
   gateway cache hit/miss logged; per-route connectMs logged.
   Log numbers to beat: h2 connect ~6–33 s ping 151–159 ms, WG
   ~14–23 s ping 142–284 ms, Tor obfs4 bootstrap ~13 s,
   OpenVPN JP CONNECTED in ~2 s once reached.
6. **User-eye pass** (Farham: «خودت بعنوان یک کاربر نگاه کن»):
   removed dead "coming soon" Settings card (per-app + stale
   ByeDPI text duplicated the real ByeDPI switch); footer/about
   no longer claim Aether/WARP-only; WARP location + connection
   mode descriptions in plain words (Auto = app finds fastest,
   leave it); FA informal consistency (Psiphon body شما → تو).
   Kept: one-tap hero button, cancel via Disconnect while
   connecting, stage text with attempt x/y, plain actionable
   errors, diagnostics with shareable report.

APK: `dist/WallWeb.apk` = `dist/wallweb-v0.3.5-debug.apk`, v0.3.5
code 11, minSdk 29, targetSdk 35, debug-signed (apksigner OK),
39,826,957 B, MD5 `b7154a12d2b144056759f057212bd75a`. Native libs +
assets/geoip + assets/vpngate-seed.csv verified in APK;
sim_test ALL PASS. Phone-only: OpenVPN stays connected ≥2 min
with correct exit country, Tor ping in hundreds of ms, Auto
connect + Telegram, feed fetch count in log.

## v0.3.6 — connection-reliability release (2026-12-11 late)

Farham: «حس میکنم درست حسابی وصل نمیشه یا قطع خودکار و وصل شدن به
پروتکل دیگه ای نداره» + «رو همه پروتکلا کار کن». Field evidence:
v0.3.5 log — OpenVPN TCP servers AUTH_FAILED in ~2 s (opengw RO,
vpn551324053 JP), UDP US timeouts, only 4 attempts then dead end;
h3 turbo scan never finds a candidate on SamanTel while h2 connects
in 6–33 s; webtunnel stalls at bootstrap 50/73%, obfs4 100% twice.

1. **Auto-failover/reconnect that finishes the job**: monitor
   20 s → 10 s (battery 30 s), switch cooldown 180 s → 60 s;
   scheduleReconnect now retries the full memory-ranked ladder with
   backoff 0.4/5/15/30/60/120 s (state stays CONNECTING, notice
   visible, user Disconnect cancels via userStopped flag) instead of
   one attempt then disconnected. Switch success notice names the
   method: «روش رو خودکار عوض کردم: وایرگارد» (notice_switched_to).
   Auto ladders never dead-end at WARP: WARP/Auto locations include
   OpenVPN → Tor (gated); Foreign fallback = WARP → OpenVPN → Tor.
2. **OpenVPN AUTH_FAILED**: prepareConfig normalized — every
   commented/active auth-user-pass stripped, exactly one active
   directive inserted before <ca>, CRLF→LF (creds vpn/vpn already
   passed to core; seed/feed configs structurally identical TCP/UDP,
   so remaining AUTH_FAILED is server-side rejection). Attempts
   4 → 8 servers, route budget 45 s → 90 s, per-server budget no
   longer divided by attempts left, AUTH_FAILED fast-skip (~2 s)
   and host remembered bad for 7 days (rank +20000), proven servers
   rank stronger (−3000), UDP cap 12 s. Feed: seed/cache primary —
   connect never blocks on fetch (background refresh), ladder
   deadline 50 s → 25 s, https-ip attempts 3 → 1.
3. **Per-protocol**: MASQUE h3 `--ech auto` + budget 75 s → 50 s
   (QUIC path weak on his network; learning already demotes it);
   gool-classic (WG-in-WG) added as third foreign-exit route,
   foreign primary window 250 s → 380 s; Tor transport order
   obfs4 first (webtunnel stalls in logs); WireGuard/ByeDPI/DNS
   unchanged (WG ping 142–284 ms proven; ByeDPI 10 strategies;
   Iranian DNS services still not hardcoded — unverified addresses).
4. Sim tests extended (prepareConfig, reconnect loop, ladders,
   obfs4-first): ALL PASS.

APK: `dist/WallWeb.apk` = `dist/wallweb-v0.3.6-debug.apk`, v0.3.6
code 12, minSdk 29, targetSdk 35, debug-signed, 38,719,434 B,
MD5 `c27cb4d87da0e9605b61f0bb6b839b75`. Badging + native libs +
assets verified. Phone-only: failover/reconnect behavior, OpenVPN
AUTH_FAILED rate across 8 servers, gool-classic foreign exit.

## v0.3.7 — foreign exit first (2026-12-11 late)

Farham: «سرور خارجی نیاز دارم ایرانی خوب وصل میشه خارجی نه» +
«ظاهرشو کامل چک بکن» + «تو ناتیفیکشن سرعتو نشون بده مث v2rayng».
Field v0.3.6: MASQUE h2 2.9 s/142 ms, Tor obfs4 277 ms, WG 9.5 s —
all Iranian-exit or Tor; gool verified scan 2072 candidates failed;
OpenVPN CONNECTED then RECONNECTING, proof exit=IR; learning scores
all "new" (carrier key "SAMANTEL" vs "SamanTel" orphaned history).

1. **Foreign ladder rebuilt.** gool/mim defaulted to an h3/QUIC outer
   hop — the carrier that never finds a gateway on SamanTel. Both now
   `--h2 --fragment` (proven TCP carrier). New `masque_foreign`:
   plain MASQUE h2 + foreign-exit allowlist, core reconnects gateways
   until exit is foreign. Foreign primary ladder = mim-h2, gool-h2,
   masque_foreign, gool-classic, OpenVPN (VPN Gate abroad), Tor;
   nearest WARP only as fallback with plain notice. Budgets 75 s
   nested, primary window 660 s, learning ranks proven route first.
2. **OpenVPN routing root cause**: SoftEther profile has no
   redirect-gateway/route/ping and server pushes none — TUN had an
   address but no routes, traffic never entered it (proof exit=IR),
   plus persist-tun fighting builder rebuild (RECONNECTING loop).
   prepareConfig now inserts redirect-gateway def1, ping 10,
   ping-restart 60, tun-mtu 1380, mssfix 1340; strips persist-*.
   Host guarantees default route + v6 blackhole, logs TUN routes/DNS;
   core log reason lines reach DiagLog; stability gate (3 s
   continuous CONNECTED) + TUN byte counters in proof log; monitor
   treats exit=IR on a foreign server as failure (failover).
3. **Learning persistence**: carrier key normalized lowercase,
   sameNetwork case-insensitive (old records match), history commit()
   not apply(). Default ladder h2 → WG → h3 (h3 no longer burns 40 s
   first on a fresh network).
4. **Tor exit country real**: trace loc=T1 replaced via SOCKS lookup
   (ipapi.co), fallback to picked country; monitor never overwrites
   with T1. SE exit now displays SE.
5. **Feed noise**: throttle persisted across restarts (30 min fail
   backoff / 12 h success, seed counts usable), dead SOCKS ports
   skipped silently, one summary failure line.
6. **Notification speed (v2rayNG-style)**: ongoing notification shows
   ↓/↑ live speed + total traffic, title method + exit country,
   Persian digits in FA, tap opens app, Disconnect action, updates
   on the existing 1 s stats loop (3 s battery-constrained).
7. **Visual pass** (all screens, both themes, FA/EN RTL — code/layout
   audit, no device render): no hardcoded colors, start/end RTL
   throughout, touch targets ≥48 dp; fixes: 11sp→12sp small labels
   (Home stats, Diagnostics, Settings/Diag dynamic rows), light-theme
   orange #E65100→#C24E00 (contrast 3.79→~4.8), light green darkened,
   Home speed Persian digits in FA.
8. **New protocol evaluated, none added**: MS-SSTP = same VPN Gate
   volunteer servers, needs a from-scratch SSTP client; AmneziaWG
   WARP exit is anycast-nearest (still IR); Shadowsocks free relays =
   aggregators/ready configs (his rule: no); Aether Tor-over-WARP
   needs tor-feature rebuild and duplicates proven direct Tor.
   Foreign routes now: nested WARP h2, foreign-gateway hunt,
   gool-classic, VPN Gate OpenVPN, Tor.

APK: `dist/WallWeb.apk` = `dist/wallweb-v0.3.7-debug.apk`, v0.3.7
code 13, minSdk 29, targetSdk 35, debug-signed, 39,857,485 B,
MD5 `52b787e01b5bdabced03f98fb6bbf98b`. Badging + native libs +
assets verified; sim_test ALL PASS (extended). Phone-only: foreign
ladder on SamanTel (which route lands + exit country), OpenVPN
traffic through TUN, notification speed, visual check both themes.

## v0.3.8 — method-by-method audit + notification + design (2026-12-12)

Farham: «همه روشا رو تک به تک تست بزن» + «ظاهرشو بهتر و شیک تر کن» +
«رو ناتیفیکشن کار کن» + «روش جدیدی میتونی اضافه کنی یا نه».
Three read-only audits (routes, UI/notification, new-method research)
against field logs + code; fixes below. No new method shipped:
research verdict = MS-SSTP to the same VPN Gate servers is the only
clean addable method (MIT Kotlin client exists, TLS/443, foreign
exit, already-approved exception) but it is a 3–5 day vendor job
with a cert-verification policy to design — scoped as v0.4.0, not
rushed. Lantern/Geph/Riseup/Psiphon = permission-first (drafts only,
nothing sent); Aether Tor-over-WARP duplicates proven direct Tor;
DoQ gives no exit and needs a vetted QUIC library.

Route fixes: ByeDPI no longer hijacks Foreign/WARP locations (Auto
only; it never changes IP) + 60 s probe budget/cancel + remote
strategy sanitize (cap 24, no -i/-p LAN exposure) + remember only
after trace proof. Foreign proof strict: warp=on required, exit
non-null/non-IR, masque_foreign inside allowlist; monitor treats
foreign exit drifting to IR as failure; failover keeps exit class
by foreignExit flag (masque_foreign was silently downgradable).
Tor exit never fabricated (lookup fail = unknown, mismatch = fail),
GeoIP-ready gating in torrc. OpenVPN proof requires TUN counters
moving + non-null exit, AUTH_FAILED latched, v6 default-route
blackhole. Budgets vs core timelines: mim/gool/gool-classic 120 s,
masque_foreign 150 s, WG 90 s, h3 75 s; h3 drops fail-closed
--ech auto (UDP ECH lookup filtered = core refuses to start) for
--fragment + ECH GREASE; --fragment added to WG/gool-classic.
Lastconn cache fixed to real core files (aether-masque-lastconn.toml
vs aether-lastconn.toml; mim/gool-classic none; invalidate only
current carrier). Learning per-location (Tor success no longer
reorders Foreign), failure penalty 900→450, winner recorded once
after TUN up. DNS: no Cloudflare DoH substitution for OpenDNS;
LAN/private direct bypass. VpnState updates atomic.

Notification (v2rayNG-style, original wording): title app • connected
• flag + localized exit country; collapsed ↓/↑ speed + ping;
expanded separate download/upload totals + method/exit/ping;
chronometer duration; subText state; reconnecting/failover updates
with attempt x of y + indeterminate progress (never frozen speeds);
Open + Disconnect actions, hardened intents; silent/low/category/
color/immediate FGS; EMA-smoothed speeds, notify only on change,
session totals survive route switches; FA digits incl. ٫ decimal,
bidi isolates. Permission sequenced before VPN consent (launcher,
check-first), no dialog race.

Design: gradient hero connect button (readable pressed state),
radial hero backdrop card, reserved status slots (no layout jump),
probe-results flicker guard, ring REVERSE pulse, Cancel label while
connecting, full Material3 tonal colors both themes (no baseline
purple leak), edge-to-edge insets (Android 15), splash background,
theme-aware ripple/ring colors, error shown once (no toast dup).

APK: `dist/WallWeb.apk` = `dist/wallweb-v0.3.8-debug.apk`, v0.3.8
code 14, minSdk 29, targetSdk 35, debug-signed (apksigner OK),
38,753,628 B, MD5 `17e147ba905613b9a7eed84464cb40ce`. Badging/native
libs/assets verified; sim_test ALL PASS (extended). Phone-only:
every method connect + exit honesty, notification speed/ping/
reconnect state, visual both themes FA/EN.

## v0.4.0 — MS-SSTP + tile + always-on guidance + Iranian DNS (2026-12-12)

Farham: «خوبه اگه چیز جدیدی هس اضافه کن». New-method research verdict:
no new clean exit protocol beyond SSTP (permission-first services,
aggregators, paid/decentralized, Conjure/I2P not ready, L2TP dead on
modern Android). Wins shipped: SSTP + features below. Per-app split
tunneling and Snowflake Kindness mode need Farham decisions
(QUERY_ALL_PACKAGES; diaspora-only value) — not shipped.

- **MS-SSTP route** (`sstp/SstpRoute.kt`, compact in-app client;
  protocol/MS-CHAPv2/MD4/HLAK/crypto-binding adapted from Open SSTP
  Client by KOBAYASHI Ittoku, MIT, license in assets/licenses/sstp +
  Settings). TLS/443 to VPN Gate server IP (feed has no SSTP port;
  SoftEther HTTPS listener default), SNI = opengw hostname, HTTP
  duplex POST, Call Connect/Ack (server nonce + hash bitmask),
  PPP LCP + MS-CHAPv2 (PAP fallback) + Call Connected crypto binding
  + IPCP (IP/DNS), own TUN (MTU 1400, IPv6 routed+dropped), app not
  excluded + TLS socket protect()ed (direct proof/monitor like
  OpenVPN; smart Iran routing n/a). Cert policy: volunteers are
  self-signed — accept + crypto-bind + TOFU SHA-256 pin per host;
  changed pin fails that server; clear-memory clears pins.
  Ladders: Foreign (after OpenVPN, before Tor), VPN Gate location
  (OpenVPN → SSTP same country), Auto (gated like OpenVPN/Tor).
  Proof = HTTPS through tunnel + TUN counters moving + non-IR exit;
  8 servers × 15 s, AUTH_FAILED sink 7 d, in-place next-server
  recovery, learning/notification/stats/diagnostics integrated.
  Method name FA «SSTP — سرور خارجی».
- **Quick Settings tile**: one-tap connect/disconnect, state +
  subtitle; opens app if VPN consent not granted yet.
- **Always-on/kill-switch guidance** in Settings (deep-link to
  system VPN settings, honest offline-under-lockdown warning).
  App cannot enable it programmatically.
- **Iranian DNS**: Electro (official addresses/DoH) + Shecan free
  (convergent sources) as `iranOnly` services — DNS-only/direct
  only, never in-tunnel resolver (foreign-exit fallback Cloudflare),
  never auto-picked. Radar/403 (private 10.202.x.x) + Begzar not
  shipped. Reachability varies by ISP — phone-test needed.

APK: `dist/WallWeb.apk` = `dist/wallweb-v0.4.0-debug.apk`, v0.4.0
code 15, minSdk 29, targetSdk 35, debug-signed, 39,201,950 B,
MD5 `c57fc61c800ad3a8eea95dfd0bcdf673`. Badging/native libs/assets
(geoip, seed, sstp license) verified; sim_test ALL PASS (extended).
Phone-only: SSTP handshake vs real SoftEther volunteers from Iran
(cert pin, MS-CHAPv2, IPCP, traffic, exit country, ≥2 min stay),
tile, always-on flow, Electro/Shecan on his operator.

## v0.4.1 (2026-12-12, from Farham's v0.3.8 log 00:22-00:28)

Log verdict: learning order correct (h2 first, scores persist),
h2 9.8 s/191 ms, WG 26 s/606 ms, h3 still fails, OpenVPN
AUTH_FAILED x2 + UDP timeouts x3 + JP TCP CONNECTED then
DECRYPT_ERROR reconnect loop (tunIn/Out=0), Tor obfs4 ping
1041 ms exit=null, ask-mode full probe ~4.5 min, feed fetch
failing (https-ip read timeout, plain https to filtered
10.10.34.35).

- **OpenVPN DECRYPT_ERROR**: SoftEther does no NCP negotiation; it
  speaks exactly the generated profile cipher/auth
  (AES-128-CBC/SHA1). `prepareConfig` now reads the generated
  cipher/auth, strips every cipher/data-ciphers/auth/compression
  directive, and re-emits exactly one pinned set incl.
  `data-ciphers-fallback` (stray comp-lzo stub also surfaces as
  DECRYPT_ERROR). Core-log DECRYPT_ERROR is latched in
  `OpenVpnRoute.decryptFailed`; service breaks stability/proof
  loops fast, sinks the host 7 d like AUTH_FAILED, next server.
- **Tor exit null**: single provider ipapi.co (blocks/rate-limits
  Tor exits) replaced by api.country.is -> ipwho.is -> ipapi.co,
  8 s each, failures logged, never fabricated.
- **Ask-mode time**: per-kind ask caps (h3 45 s, OpenVPN/SSTP
  60 s, Tor 180 s; auto/explicit keep full budgets) + skip
  known-failing methods (>=3 fails, 0 wins, 24 h, this
  network+location) with honest FA/EN label
  `probe_fail_known_bad`; explicit single-route locations and
  learned best never skipped; auto mode still tries them last.
- **Feed**: tunnel-SOCKS attempts first (proven path in logs),
  up to 3 DoH IPs (was 1), per-attempt failure reason logged,
  direct timeouts 6/10 s so the ladder fits its deadline.
  Seed snapshot unchanged (VM egress cannot fetch fresh feed).

APK: `dist/WallWeb.apk` = `dist/wallweb-v0.4.1-debug.apk`, v0.4.1
code 16, minSdk 29, targetSdk 35, debug-signed (apksigner OK),
38,825,439 B, MD5 `22a476ad15ccc5392ad947d6112b7d8d`. Badging/
native libs/assets verified; sim_test ALL PASS (extended).
Phone-only: OpenVPN server actually carrying traffic post
cipher pin, Tor exit country display, ask-mode total time.

## v0.4.2 (2026-12-12, from Farham's v0.4.1 log 00:40-00:45)

Wins in log: masque_h3 connected first time (150 ms, 21 s), Tor
exit NL displayed (308 ms), h2 8 s/143 ms, WG 21 s/516 ms.
Broken: SSTP 16/16 servers timeout/refused on :443 (60 s x2
burned); OpenVPN public-vpn-* JP (219.100.37.0/24) accept TCP
(reachability 8/8) then poll-timeout — payload-filtered range
ranked first by feed ping; ask-mode total still ~3.5 min.

- **SSTP reachability + alternate ports**: parallel TCP pre-check
  of top-12 ranked servers before any attempt; candidate ports
  443 + forwarded OpenVPN TCP port + 992 (SoftEther multiplexes
  SSTP on every listener — 34/48 seed TCP servers forward a
  non-443 port). Only reachable host:port attempted; none
  reachable = fail in ~3 s. `SstpRoute.connect(port=)`, TCP
  connect cap 8 s -> 5 s, TLS read cap 10 s -> 6 s. Pre-check
  sockets protect()ed (in-place recovery must not probe via a
  dying TUN).
- **Dead-host + dead-/24 memory** (`Prefs.lastDeadMs` + stored
  IP): unreachable/poll-timeout/TLS-dead hosts sink 24 h;
  >=2 dead hosts in a /24 sinks the whole range for unproven
  neighbours. Shared `rankedVpnGatePool` for OpenVPN+SSTP with
  attempt diversification (max 2 per /24 first pass — seed has
  12 hosts in 219.100.37.0/24).
- **OpenVPN silent-server fast abort**: no CONNECTING within
  6 s (TCP, pre-checked) / 9 s (UDP) aborts the wait instead of
  core poll-timeout 10 s + full 15 s budget; host recorded dead.
  Reachability head 8 -> 16, unreachable TCP dropped from the
  probe when anything else is usable, unreachable recorded dead.
- **Ask-mode trim**: caps every kind — h3 35 s, h2/WG 50 s,
  foreign Aether 75 s, OpenVPN/SSTP 45 s, Tor 120 s (was
  45/uncapped/uncapped/60/180). Auto/explicit keep full budgets.
- **Tor exit lookup**: ipapi first (country.is answered "T1"
  after 15 s for a Tor exit; ipapi answered NL), timeouts
  8 s -> 5 s per provider.

APK: `dist/WallWeb.apk` = `dist/wallweb-v0.4.2-debug.apk`, v0.4.2
code 17, minSdk 29, targetSdk 35, debug-signed (apksigner OK),
39,229,082 B, MD5 `12bc8110ebf3911dd369592301f4c5de`. Badging/
native libs/assets verified; sim_test ALL PASS (extended).
Phone-only: SSTP reachable-port connect + traffic/exit, OpenVPN
non-public-vpn server carrying traffic, ask-mode total time.

## v0.5.0 (2026-12-12, Farham's config-section order 00:52 + full diagnostics)

Farham explicitly ordered a V2Ray config section («یه بخش اضافه کن
واسه کانفیگ v2ray که از سایت‌های مختلف بگیره… بر اساس کشور دسته‌بندی
کنه پینگ بگیره… تمیز بودنشونو از ipin.io چک کنه») — the ONE
exception to the earlier no-ready-configs rule, for this section only.
Plus «عیب یابی کامل بزن برای اتصالات لینکا رو هم چک کن».
Research: research-v050-configs.md (live-verified sources/APIs).

- **Sources (runtime fetch, never bundled):** 0xRadikal top100
  (MIT, ~15-min updates), Alirewa sub1 (REALITY/TLS-ranked),
  lagzian SS-Collector (MIT, TCP-tested). Fetch chain per source:
  raw.githubusercontent → jsDelivr cdn/fastly/gcore mirrors →
  tunnel SOCKS → DoH-IP HTTPS with SNI. Merge+dedupe (protocol/
  server/port/credential/transport), REALITY/TLS ranked first,
  cap 300, last-good cache on device. Honest source labels +
  public-server/unknown-operator warning FA/EN.
- **Link check («لینکا رو هم چک کن»):** every link parsed
  (vless/vmess legacy+AEAD/trojan/ss SIP002+legacy), resolved via
  DoH, TCP-pinged in parallel (24 workers, 4 s timeout); dead links
  marked «مرده»/hidden by default, alive/dead/country counts shown.
  Real delay on demand: throwaway Xray instance + HTTPS through
  its SOCKS5. Grouped by country (flag headers, best ping first),
  country filter chips, show-dead toggle.
- **ipin.io-style IP card:** ipin.io has NO usable public API
  (obfuscated HMAC-signed loader, Terms forbid scraping/bypass) —
  not called. Fields replicated keylessly: ip2location.io
  (country/region/city/ASN, attribution shown), RIPEstat
  network-info (network range CIDR — reproduces screenshot
  13.51.0.0/16), ip-api.com batch+single (hosting/proxy/mobile →
  Data Center/Residential/Mobile badge; HTTP-only free tier,
  cleartext exception for ip-api.com only). Risk Score 0-100 =
  transparent local estimate (proxy +35, hosting +25, open proxy
  +10, known hosting/VPN org +15, residential clean −20), Low
  <34 / Medium 34-66 / High >66 with bar; «Likely Native» per
  ipin.io's published rule. Cached per IP 7 days; batch country
  lookup for grouping, full card on tap.
- **Xray core:** Xray-core v26.11.9 (MPL-2.0) cross-compiled
  android/arm64 as separate exec process `libxray.so` (36.7 MB,
  tools-build-xray.sh pinned tag+Go 1.27.5) — AAR route rejected:
  libXray/AndroidLibXrayLite libgojni.so clashes with in-process
  IPtProxy gomobile runtime. Own share-link parser + JSON builder
  (socks inbound 127.0.0.1:10808 → Tun2Socks, existing pattern;
  fp=chrome on empty-fingerprint WS TLS). Linux build validated
  vless/vmess/trojan/ss JSON via `xray run -test`. Connect proof =
  HTTPS through SOCKS + exit before TUN; monitor probes Xray
  port; dead/degraded/network-change reconnects the SAME config
  with backoff (never ladder); notification/stats/self-test work.
- **Full diagnostics:** methods one by one (MASQUE h2/WireGuard/
  MASQUE h3 real bounded connect+proof+exit+ping when
  disconnected; OpenVPN/SSTP/Tor/ByeDPI own steps), Xray core
  present, config sources fetched + every link checked with
  alive/dead counts, IP-risk providers reachable — plain FA
  verdicts + fix hints, all in shareable report.

APK: `dist/WallWeb.apk` = `dist/wallweb-v0.5.0-debug.apk`, v0.5.0
code 18, minSdk 29, targetSdk 35, debug-signed (apksigner OK),
53,187,212 B, MD5 `d20c59910664b8bb814130ebe09d5b6a`. Badging/
native libs (libxray arm64) + assets/licenses/xray verified;
sim_test ALL PASS (extended: parser/risk mirrors, wiring).
Phone-only: source fetch from Iran (raw vs jsDelivr), link-check
counts, country grouping, IP card fields, config connect +
traffic + exit, real-delay, diagnostics full run.

## v0.6.0 (2026-12-12, code 19)
From Farham's v0.5.0 log + orders 01:28.
- Config connect/ping reliability: Xray outbound uses DoH-resolved
  server IP (SNI/Host unchanged), Xray dns section (DoH+1.1.1.1),
  real-delay 15s + resolved IP, distinct hosts resolved once.
- Tunnel proof probe: https://1.1.1.1/cdn-cgi/trace (no local DNS
  dependency; hostname version failed proofs on working tunnels).
- ResolverRacer cache (pos 10m / neg 60s) + single-flight + quiet
  success logging (log spam fix).
- IpInfo fetch via DoH-resolved IP + Host/SNI (ip-api UnknownHost fix).
- Configs tab: auto-load only first entry; refresh button only after.
- Proxy chain toggle «چین با اتر»: Aether MASQUE h2 -> WG fallback,
  then Xray config outbound via Aether SOCKS (proxySettings);
  exit = config location.
- OpenVPN DECRYPT_ERROR: CBC pin removed; advertise
  CHACHA20-POLY1305:AES-256-GCM:AES-128-GCM:AES-128-CBC
  (SoftEther heuristic negotiation; data-ciphers-fallback was a
  no-op in OpenVPN3). Needs phone verification.
- SSTP IPCP: ack all server options (stall after Call Connected).
- Tor: first transport gets 2/3 of budget (was 1/2).
- Psiphon: BLOCKED on sponsor permission (Terms: published clients
  only; issued config required). Ready behind flag in
  psiphon/PsiphonRoute.kt; draft email docs/psiphon-sponsor-email-draft.md
  NOT sent — needs Farham approval + public repo.
- APK dist/WallWeb.apk 53,216,879 B MD5 32918b98d242345d57724447e24a4383.
