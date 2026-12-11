# Phase 2 — real connection (2026-12-11)

Version 0.2.0 (code 2), minSdk 29 (Aether Android builds need API 29+).
APK: `dist/WallWeb.apk` (= `dist/wallweb-v0.2.0-debug.apk`), debug-signed.
UI unchanged from Farham-approved phase 1; only real behavior wired + new
sections (DNS card, VPN Gate countries, smart-routing/ByeDPI switches).

## What connects how

- **Aether core v2.4.0** (AGPL-3.0, commit d58f9d5) cross-compiled for
  **arm64-v8a** → `jniLibs/arm64-v8a/libaether.so` (9.5 MB, 16 KB aligned,
  only libc/libm/libdl). Exec from nativeLibraryDir. Identity in
  `filesDir/aether/`, never wiped. License texts in `assets/licenses/aether/`.
  - armeabi-v7a + x86_64 Aether builds **fail** in boring-sys bindgen
    (`unresolved import _bindgen_ty_1`) with this toolchain — arm64 only for
    now (covers virtually all current phones). Retry with newer
    boring/bindgen or upstream release binaries in phase 3.
- **TUN**: own Kotlin TUN→SOCKS5 forwarder (`vpn/Tun2Socks.kt`, IPv4 TCP
  state machine + UDP associate + DNS-over-TCP, thread-per-flow capped).
  No hev-socks5-tunnel. App excluded via addDisallowedApplication.
- **Auto-best**: candidates MASQUE-h3/h2, WireGuard, gool/mim foreign,
  MASQUE+`--exit-loc '!IR'` for «خارج از ایران». Readiness = real HTTPS
  through SOCKS5 127.0.0.1:1819 (cloudflare trace + speed probe), latency +
  throughput scoring, per-network memory (SSID/carrier, 7-day expiry),
  failover on drop or >800 ms ×3, manual mode override in Settings.
  TUN is established only after tunnel proof.
- **Free DNS**: built-in public services (Cloudflare/Google/AdGuard/Quad9/
  OpenDNS) with real ping test + «خودکار» fastest pick; DNS-only mode
  (TUN routes only resolver /32s) + selected DNS inside full tunnel.
  Iranian gaming/anti-sanction services (Electro, Radar Game, Shecan,
  403.online, Begzar) NOT hardcoded yet — addresses must be verified from
  official sources first (phase 3).
- **Resolver racer** (`dns/ResolverRacer.kt`): DoH without SNI → DoH →
  plain DNS raced in parallel, first valid answer wins. DoQ/DoH3 slots are
  first in the transport order but need a QUIC stack — phase 3.
- **Smart Iran routing** (default ON, Settings switch): 1,750 Iranian IPv4
  prefixes bundled from RIPE delegated stats (`assets/iran-ipv4.txt`);
  domestic traffic direct, foreign via tunnel (TCP+UDP in Tun2Socks).
- **ByeDPI light mode** (Settings switch, honest «سبک/فرصت‌طلبانه» label):
  ciadpi 17.3 (MIT) built for arm64-v8a/armeabi-v7a/x86_64
  (`libbyedpi.so`, ~70 KB). 10 bundled strategies, remotely updatable list
  (`byedpi-strategies.json` in repo root, cached on disk), automatic prober
  (real HTTPS through local SOCKS5), per-network winner cache,
  fail-through to Aether when no strategy passes. IP does not change.
- **VPN Gate** (Farham-approved only ready-made-server exception): official
  CSV feed `https://www.vpngate.net/api/iphone/`, cached for offline use;
  Locations screen lists countries (flag + server count + best ping,
  sorted by ping), honest «سرور داوطلبانه — سرعت متغیر» label, best-server
  picker logic (prefer UDP → ping → speed) in `vpngate/VpnGateFeed.kt`.
  **OpenVPN3 core not embedded yet** — picking a country stores the choice
  and says the core arrives next version. Auto-best has the OpenVPN
  candidate registered as unavailable.

## Build recipes

- Aether: `tools-build-aether.sh` (cargo-ndk 4.1.2 + NDK r28c + Rust stable
  under `~/workspace/tools/`; see BUILD-AETHER.md). Plain-cargo CC wrappers
  break boring-sys/BoringSSL cmake (benchmark try_run); cargo-ndk env works.
  `LIBCLANG_PATH` must point at NDK libclang for bindgen.
  `CARGO_BUILD_JOBS=2` (VM RAM), libc++ statically bundled, 16 KB page flags.
- ByeDPI: `tools-build-byedpi.sh` (NDK clang + upstream Makefile).
- APK: `~/workspace/tools/gradle-inprocess.sh -I ~/workspace/tools/local-maven-init.gradle.kts assembleDebug`
  (Java networking blocked on VM; in-process Gradle + prefetched Maven).
- `third_party/` checkouts and `jniLibs/` binaries are gitignored; rebuild
  with the scripts above.

## Verified locally

- APK builds, badging `app.wallweb.vpn` v0.2.0 code 2, minSdk 29.
- Native libs inside APK: arm64 libaether.so + libbyedpi.so (3 ABIs),
  iran-ipv4.txt, license assets.
- Aether binary: ELF aarch64 PIE, interpreter /system/bin/linker64,
  NEEDED only system libs, LOAD segments 16 KB aligned. Not run (no
  arm64 device/qemu on VM) — first real run is Farham's phone test.
- NOT verified: actual WARP connection from Iran, TUN forwarding on device,
  ByeDPI strategy success on Iranian DPI, VPN Gate feed fetch on device.

## Phase 3 plan (exact)

1. **OpenVPN3 core** embed (AGPLv3/MPL-2.0): NDK build + JNI glue, TUN fd
   handover, connect to best VPN Gate server per country (config from feed,
   user/pass vpn/vpn), auto-best candidate activation, failover between
   servers. Then MS-SSTP on VPN Gate (Open SSTP Client, MIT) after.
2. **Iranian DNS entries** after official-source verification
   (Electro/Radar Game/Shecan/403.online/Begzar).
3. **DoQ + DoH3** in resolver racer (QUIC stack, e.g. quiche-based).
4. **Tor + WebTunnel/obfs4/Snowflake** via IPtProxy AAR (MIT), in-app Moat
   bridge fetch (never hardcoded bridges).
5. Psiphon (sponsor config — Farham approves sponsor email), release
   keystore + GitHub repo/Releases (update checker goes live), armv7/x86_64
   Aether retry, clean-IP/endpoint scanner UI.
6. NOT adding: config aggregators, Lantern/Geph/Riseup embedding, Amnezia
   Free (no owner permission; official contact emails are Farham's call).

## Farham phone test checklist

1. Install `WallWeb.apk` (allow unknown sources; Play Protect → more details → install).
2. Tap connect (Auto): should find best route and connect; Home shows method + ping.
3. Open a foreign site + check IP location; open an Iranian banking site (smart routing direct).
4. Settings → DNS: ping test, enable DNS-only, test a game/sanction-blocked service.
5. Settings → ByeDPI light mode ON, reconnect: note if it connects or falls through to Aether.
6. Locations → VPN Gate list loads with countries/pings (connect arrives next version).
7. Report: connected or not, method shown, ping, any error text, phone model/Android version.

## v0.2.1 — crash fix + diagnostics + visual polish (2026-12-11)

Farham's phone: app launched fine, crashed a few seconds after tapping
Connect («چن ثانیه بعد اینکه دکمه رو زدم کرش کرد»).

**Most likely cause:** Android 14+ (targetSdk 34+) requires the
foreground-service type to be passed at runtime in
`startForeground(id, notification, type)`; v0.2.0 declared
`foregroundServiceType="specialUse"` only in the manifest and called the
2-arg overload, which throws `MissingForegroundServiceTypeException`
right at connect. Timing (seconds after tap, during probing start)
also fits the ~5s `ForegroundServiceDidNotStartInTimeException` window,
so every `startForegroundService` path now goes foreground first.

Hardening shipped:
- `startForegroundSafe()`: 3-arg with
  `FOREGROUND_SERVICE_TYPE_SPECIAL_USE` on API 34+, 2-arg below, never
  throws; called first in `onStartCommand` for START and START_DNS
  (DNS-only previously went foreground only after TUN establish, and
  early-return guards could skip it entirely).
- Service coroutine scope has a `CoroutineExceptionHandler`; connect /
  monitor / stats / failover bodies are guarded — failures set a
  plain-language in-app error, never crash. `establishTun` and DNS-only
  establish/forwarder wrapped; `stopTunnel`/`onDestroy` step-guarded.
- Aether/ByeDPI exec catches `Throwable` (SELinux/noexec IOException or
  Error), logs binary size/exec/ABI + core log tail; missing arm64 core
  shows an honest error instead of probing dead candidates; no-network
  and all-routes-failed have their own plain FA/EN messages.
- Tun2Socks/DnsOnlyForwarder: bounded thread pools (unbounded cached
  pool + packet flood could exhaust native threads after TUN-up),
  every thread/task body catches `Throwable`, pool rejection drops the
  packet. Fragment collectors/service starts use safe context + guards.
- **Crash log** (`CrashLog.kt`): global uncaught-exception handler
  writes stack trace + device/app/ABI info to `filesDir/crash.log`
  (capped), then delegates. Settings → «گزارش خطا» viewer with
  copy/share/clear.
- **Diagnostics «عیب‌یابی»** (`diag/Diagnostics.kt` +
  `ui/DiagnosticsFragment.kt`, from Settings and from Home error state):
  live PASS/FAIL steps — internet reachable, DNS per resolver, Aether
  binary present/executable, Aether process + SOCKS5 up + HTTPS through
  tunnel + exit country + ping (probes running core when connected,
  throwaway core otherwise), ByeDPI binary + quick strategy probe,
  VPN Gate feed reachable. Plain result per step, technical detail
  behind one tap. Connection log (`DiagLog.kt`, timestamped stages
  during connect) with copy/share full report (device + connection log
  + error log).
- **Visual polish** (identity kept: orange/black dark, Vazirmatn,
  FA RTL + EN; original layout): light theme added (warm paper, deep
  orange, DayNight), status pill with state dot, connect button states
  (idle orange ring / connecting orange fill + progress ring + pulse /
  connected green ring), ping quality color, cards radius 20 + elevation
  + ripple, selected location card orange stroke, vector route icons
  (bolt/cloud/globe/waves/shield — no emoji icons; country flags stay),
  chevron/check/back vector icons, bottom-nav checked/unchecked tints,
  settings spacing rhythm. Layouts use wrap/minHeight for large font
  scales; no screenshots possible from VM — needs Farham's eyes.

APK: `dist/WallWeb.apk` (= `dist/wallweb-v0.2.1-debug.apk`), 18.7 MB,
versionCode 3, minSdk 29, targetSdk 35, debug-signed, MD5
`0c4fbfda73aad21211a0d38200d374ab`. Badging + native libs verified
(arm64 libaether.so + libbyedpi.so ×3 ABIs, extractNativeLibs=true).
NOT verified on device: connect path, diagnostics run, light theme —
Farham phone test is the proof. If it still fails: Settings →
«عیب‌یابی» → run tests → «اشتراک گزارش» and send the report; or
Settings → «گزارش خطا» → copy and send.

## v0.2.2 — Outside-Iran hang fix (2026-12-11)

Farham's phone (v0.2.1): no crash; Home stuck on «Finding the best
connection…» with Location = Outside Iran, stats all «—»; VPN Gate list
stuck on «Loading server list…». «اوتساید ایران وصل نمیشه برام کلا».

Root causes found in code:
- Foreign ladder was gool → mim → plain-MASQUE+`--exit-loc '!IR'`, each
  with a 90 s budget under a 300 s total: up to ~5 min of silent probing.
  The plain-MASQUE candidate can never pass from Iran (`--exit-loc` only
  filters the finished tunnel before SOCKS5 serves; nearest exit is IR,
  so Aether drops/retries internally and SOCKS never answers).
- After a success with ping >350 ms, auto-best stopped the working
  tunnel to probe other routes for score, then restarted the winner —
  extra delay and a chance to lose a working connection.
- Success path then spent up to ~30 s on a second sample + throughput.
- `awaitReady` probes could overshoot the route budget by ~10 s each.
- VPN Gate fetch had 20 s/30 s socket timeouts and no UI cap; cached
  list was not shown while fetching.
- Download/Upload showed cumulative bytes, «—» at zero even connected.

Fixes:
- Per-route hard budgets (nearest 40 s, nested foreign 60 s, remembered
  winner 30 s); overall connect deadline 180 s. Outside Iran: nested
  routes (`--gool` → `--mim`, exit verified non-IR) get a 120 s primary
  window, then automatic fallback to WARP nearest (same manual mode)
  with the reserved remainder; Home says plainly «خارج از ایران نشد، با
  نزدیک‌ترین خروجی وصل شدم» / EN equivalent, kept visible while
  connected. Fallback winner is not remembered as the foreign winner.
- First success wins immediately; no score probing, no restart, no
  throughput sample on the connect path. Probes never overshoot budget.
- Home shows visible stage progress while connecting: «در حال امتحان
  خروجی خارجی (۱ از ۵)…» / fallback wording with attempt x/y.
- Stats: Ping from probe + monitor; Download/Upload are live speeds
  (B/s, KB/s, MB/s, 0 shown) once connected, «—» only pre-connect.
  ByeDPI connect now measures ping/exit via its own SOCKS port.
- VPN Gate: cached list renders immediately; fresh fetch capped at
  15 s UI timeout (socket 8 s/12 s); failure keeps cached list with a
  note, or a clear error + Refresh retry when no cache exists.
- Aether flags unchanged (`--gool`/`--mim` + `--exit-loc '!IR'`,
  `--scan balanced --dual --quick-reconnect`, identity in
  `filesDir/aether/` never wiped); first connect stays patient
  (60 s/route for nested registration+scan) but bounded.

APK: `dist/WallWeb.apk` (= `dist/wallweb-v0.2.2-debug.apk`), 18 MB,
versionCode 4, versionName 0.2.2, minSdk 29, targetSdk 35, debug-signed,
MD5 `e7fb7734b6ccf4aa87904f205550a399`. Badging + native libs verified.
NOT verified on device: whether gool/mim actually produce a foreign
exit on Farham's network — if not, v0.2.2 must fall back to nearest
within ~2–3 min and say so. Farham test: Auto, WARP nearest, Outside
Iran (watch stage text + fallback notice), VPN Gate list, stats while
connected; if anything fails, Settings → «عیب‌یابی» → run → share report.

## v0.2.3 — connection memory, smarter app, pick-after-test (2026-12-11)

Farham: «یکاری کن برنامه بیاد داشته باشه کدوم روش سریع تر وصل شده همونو
تست بزنه اول کار یا پیشنهادش بده» + «برنامه رو هوشمند تر کن» + «وقتی چنتا
شبکه رو تست میکنه بهت چنتا رو نشون بده بگه مثلا اینا وصل شدن اینم
پینگشونه کدومو میخوای انتخاب کنی وصل شه یا انتخاب خودکار خودش وصل کنه
در اخر».

Connection memory / learning (`Prefs.kt`, `NetworkIdentity.kt`):
- Every successful connect recorded on-device: method/route, location
  choice, ping, connect duration, network identity (Wi-Fi SSID when
  Android exposes it, else Wi-Fi; mobile carrier), time-of-day bucket.
  History capped (200 records / 30 days); legacy v0.2.2 winner migrated.
- Route order learned per network + time of day: weighted ping + connect
  duration (recent + same-bucket records weigh more); remembered fastest
  is probed first (30 s budget). Failure memory: recent failures add a
  decaying penalty, so repeatedly-failing methods are deprioritized
  temporarily. Manual mode/location always restricts the ladder first.
- Home: one-tap suggestion chip («سریع‌ترین روش قبلی روی این شبکه: ماسک —
  پینگ ۸۰») when the remembered fastest would not already be tried first
  under the current selection; last-used method + ping when disconnected;
  quality label عالی/خوب/ضعیف + ping while connected.
- Settings «حافظه اتصال»: learned best per network (method, ping, connect
  seconds, success count) + clear-memory button.

Pick-after-test (Farham's exact request):
- Settings toggle «انتخاب روش بعد از تست» (default OFF = auto).
- Connect probes every candidate method/route in the ladder sequentially
  (parallel Aether instances would share one identity/config — not safe),
  publishing results live: connected methods with ping + exit country,
  failed greyed with a short reason (timeout / core / exit still Iran /
  skipped). Remembered-fastest probed first and marked «پیشنهادی».
- Ask mode: bottom sheet «با کدام روش وصل شوم؟» — tap a connected method
  to connect with it; cancel disconnects; no tap in 90 s connects the
  fastest automatically and says so.
- Auto mode: fastest ping connects by itself at the end; tested results
  stay on Home briefly (~25 s) with the winner marked «انتخاب‌شده».
- Bounds kept: probing + winner restart fit the v0.2.2 180 s budget
  (restart reserve 30 s; after first success remaining routes cap 30 s;
  Outside Iran probes nested routes in 100 s, fallback only if neither
  proves foreign). Winner restart failure falls to next-fastest tested.
- ByeDPI (when enabled) is one tested method in ask mode; auto mode keeps
  light-mode-first. ByeDPI ping is not compared against tunnel ping for
  auto/timeout picks.

Smarter behaviors (Settings toggles, default ON):
- Network-change awareness: physical (non-VPN) network watcher with
  2.5 s debounce; Wi-Fi↔mobile/SSID switch while connected reconnects
  with the new network's remembered fastest + plain notice; no usable
  network shows a waiting notice instead of endless probing. Toggle:
  «اتصال دوباره خودکار وقتی شبکه عوض شد».
- Quality monitor: hysteresis (ping >1200 counts double, >800 counts,
  <500 resets), auto-switch to next-best learned method with plain
  notices, 3-minute anti-flap cooldown for slow-but-alive tunnels (dead
  tunnel/core still switches immediately). Toggle: «تعویض خودکار وقتی
  کیفیت ضعیف شد» (off = warn only, except dead tunnel).
- Captive-portal / no-internet detection before probing (and on network
  change): plain guidance to finish Wi-Fi sign-in first.
- Battery-aware: monitor 20 s → 60 s and stats 1 s → 3 s on low battery
  (≤20%, not charging) or battery saver. Toggle in Settings.

APK: `dist/WallWeb.apk` (= `dist/wallweb-v0.2.3-debug.apk`), 19 MB,
versionCode 5, versionName 0.2.3, minSdk 29, targetSdk 35, debug-signed,
MD5 `f87b946f4f655f20ae0ec59a06bb1a6e`. Badging + native libs verified
(arm64 libaether.so + libbyedpi.so ×3 ABIs).
NOT verified on device: probe-all timing on Farham's network (auto connect
now tests all methods before connecting, so it is slower than v0.2.2's
first-success), choice sheet, network-switch reconnect, SSID visibility.
Farham test: Auto connect (results card + winner + quality), Settings →
«انتخاب روش بعد از تست» ON → connect → sheet pings → tap a method;
switch Wi-Fi/mobile while connected; Settings memory list; suggestion
chip after changing location/mode away from the learned fastest.
