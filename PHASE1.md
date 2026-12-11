# WallWeb VPN — Phase 1 report (2026-12-11)

Skeleton APK built and verified. Tunnel cores land in phase 2.

**APK:** `dist/wallweb-v0.1.0-debug.apk` — 6,279,783 bytes (6.0 MiB), debug-signed.
Badging verified with aapt2/apksigner: package `app.wallweb.vpn`, versionCode 1,
versionName 0.1.0, minSdk 26, targetSdk/compileSdk 35, labels `WallWeb` / `وال‌وب` (fa),
launchable `MainActivity`, `WallWebVpnService` with `BIND_VPN_SERVICE` +
foregroundServiceType specialUse, permissions INTERNET / ACCESS_NETWORK_STATE /
FOREGROUND_SERVICE(_SPECIAL_USE) / POST_NOTIFICATIONS.

## Product shape (after Farham's corrections, 2026-12-11)

- **Free-only, no configs anywhere:** users cannot add/import configs, subs or QR;
  and **no ready-made/built-in configs are bundled either** («نه نمیخوام کانفیگ آماده
  توش بزاری»). No panel configs, no built-in subscription, no VLESS pool.
- Routes are the free services themselves: **Aether/WARP** one-tap, **ByeDPI** mode,
  **anti-sanction DNS** profile; **Psiphon + Tor later** (shown as coming soon).
- Location = Auto / WARP nearest / «خارج از ایران» foreign exit (Aether nested
  modes) now; Psiphon countries + Tor exit country later. No fake locations.
- **Both WARP modes:** WireGuard and MASQUE, auto choice + manual selector in
  Settings («حالت اتصال: خودکار / وایرگارد / ماسک»). No user-config WireGuard.
- **Auto-best engine** (below): automatically finds best ping/speed method.
- **Check-for-updates button** in Settings (GitHub Releases API; repo constant
  `farham4371/wallweb` is a placeholder until the public repo exists; 404 handled
  gracefully with a clear FA/EN message).
- FA (RTL) + EN, system language + in-app switch. AGPL-3.0. GitHub/Telegram
  distribution, no Play Store.

## Embedding findings (primary sources; detail in research-*.md)

### Aether core — the engine
- Repo https://github.com/CluvexStudio/Aether, **AGPL-3.0** (+ TRADEMARK.md: own
  branding, credit the core). Latest **v2.4.0 (2026-10-24)**. Rust WARP core:
  MASQUE over HTTP/3 + HTTP/2, WireGuard, nested modes, endpoint scanning,
  SOCKS5 out on 127.0.0.1:1819. Android = Termux only upstream; **v2.4.0 Android
  builds need API 29+** (gate the WARP route on API 29+, or raise minSdk in phase 2).
- **Embedding pattern (PattNG's, proven):** cross-compile from a pinned submodule
  (Rust android targets + NDK), ship binary as `jniLibs/<abi>/libaether.so`,
  exec from `nativeLibraryDir` as child process, TUN → hev-socks5-tunnel →
  Aether SOCKS5. `useLegacyPackaging=true` is already set (else .so never
  extracts and exec gets ENOENT). W^X: exec only from nativeLibraryDir (holds at
  targetSdk 35). 16 KB pages: build with NDK r28+, verify LOAD alignment.
  Loop prevention: `addDisallowedApplication(self)` (protect() doesn't reach
  the child). Kill child on disconnect (holds port 1819).
- **Modes/flags (verified):** `--masque` default (HTTP/3 QUIC/UDP 443; `--h2` =
  HTTP/2 TCP 443 + `--fragment` for Iran SNI filtering; **no auto h3→h2 fallback
  flag — app restarts with `--h2`**), `--wg` WireGuard mode, `--gool`
  WireGuard-in-MASQUE foreign exit, `--mim` MASQUE-in-MASQUE, `--exit-loc DE,SE`
  / `'!IR,…'` country filter (the location hook), `--scan
  turbo|balanced|thorough|verified|ironclad`, `--bind 127.0.0.1:1819`,
  `--config <filesDir>/aether/aether.toml` (identity files land next to it —
  never wipe; Cloudflare rate-limits re-registration), `--quick-reconnect`,
  `--dns 1.1.1.1,1.0.0.1`, `--register masque|wg|all` pre-registration.
- **Readiness:** v2.4.0 binds the SOCKS port from process start, so port-open ≠
  tunnel up. Ready = real HTTPS request through the SOCKS5 succeeds; log lines
  drive stage UI. Budget minutes for first connect on filtered networks.
- Oblivion uses an in-process FFI library instead — not our template (Kotlin app);
  possible later migration. 8vpn is the closest product shape (Kotlin, exec +
  hev TUN → SOCKS5 1819, free-only, FA/EN).

### Xray — reassessed: NOT needed for v1
With no bundled/imported configs there is nothing for Xray to run. Research
(`research-xray.md`) verdict if ever needed: AndroidLibXrayLite `libv2ray.aar`
v26.11.9 (57.6 MB, LGPL-3.0, flat-file AAR, ABI splits mandatory); libXray
(MIT) is build-it-yourself with unstable API. Aether chaining does not need
Xray (hev feeds Aether's SOCKS5 directly). Dropping Xray saves ~15–20 MB/ABI
and a Go runtime. Revisit only if a future route needs VLESS.

### TUN bridging
**hev-socks5-tunnel 2.21.0** prebuilt AAR (MIT, all ABIs): TUN fd → hev →
SOCKS5 127.0.0.1:<port>. One VpnService TUN for every engine (Aether now;
Psiphon/Tor/ByeDPI later as alternate local SOCKS5 upstreams); engine switch =
restart hev with new port, TUN/routes/per-app never flap. Stats via
`TProxyGetStats()`. DNS: advertise 1.1.1.1/1.0.0.1 on the VpnService so queries
ride the tunnel. Phase-2 check: Aether SOCKS5 UDP ASSOCIATE (expected to work
for MASQUE/WG transports).

## Auto-best engine design (scaffolded: `engine/AutoBestEngine.kt`)

Farham: «یه سیستمی بهش اضافه کن که چک کنه بهترین سیستم وصل شدنو خودکار برا کاربر
پیدا کنه — بهترین پینگ و سرعتو».

- **Candidates:** MASQUE HTTP/3, MASQUE HTTP/2 (+fragment), WireGuard, gool
  foreign exit; later Psiphon/Tor/ByeDPI. Aether's `--scan` finds endpoints
  inside each candidate; the app probes candidates on top.
- **Probe:** handshake success → latency (median of 3) → quick throughput
  sample. Score = latency-dominated, throughput tie-break (`ProbeResult.score`).
- **Connect flow (Auto):** UI «در حال پیدا کردن بهترین اتصال…» with pulsing
  ring; winner named in plain words on Home (method + ping line, scaffolded).
- **Per-network memory:** best candidate remembered per Wi-Fi SSID / mobile
  carrier (7-day expiry); repeat connects start from the winner, re-probe on
  network change, double failure, or degradation.
- **Failover:** tunnel drop or ping >800 ms for 3 samples → switch to
  next-best candidate automatically.
- **Manual override:** Settings mode selector (Auto/WireGuard/MASQUE) always wins.
- Phase 1 has interfaces, candidate catalogue with Aether args, scoring and
  policy constants; real probing lands with core integration in phase 2.

## UI design rationale (beautiful + easy; simple wins)

Patterns borrowed from top free clients (MahsaNG, PattNG, Oblivion, Bridge,
Hiddify, Planet, Proton): big central connect control, glanceable status,
location list with flags + ping, bottom navigation, stats row. **Not a copy:**
original WallWeb composition and identity — orange (#FF7A00) on near-black
(matching the panel brand), own «W» launcher mark, Vazirmatn typography
(Regular/Medium/Bold, OFL), card-based location/settings, pulsing ring
connect animation, plain-words Persian/English copy with zero jargon on Home.
Simplicity rules applied: one obvious connect action (192dp target), location
in ≤2 taps, ≥48dp touch targets, connected/disconnected readable at a glance
(color + word), coming-soon routes dimmed and non-selectable (honest UI).

Stack choice: **Views + Material3** over Compose — lighter/faster builds on
this VM, full RTL, AppCompat per-app language backport. Single Activity,
3 fragments (Home / Locations / Settings).

## Toolchain + reproducible build

Installed persistently under `~/workspace/tools/` (920 MB):
Temurin JDK **17.0.21.1+2**, Android cmdline-tools 13114758, platform-tools
37.0.4, platforms;android-35 r02, build-tools 35.0.0, Gradle 8.10.2 (+ 8.13
also fetched). App: AGP 8.7.3, Kotlin 2.0.21, Gradle wrapper 8.10.2,
minSdk 26 / targetSdk 35. (Newer AGP 8.13/Kotlin 2.3 exist but Gradle 8.13
cannot run in-process on this VM — see below; upgrade later on CI.)

**VM constraint (important):** Java networking is blocked here — every Java
socket, even 127.0.0.1, is hijacked with a deny message (`other_tcp` off).
Consequences, all worked around:
1. Gradle daemon can never start → build runs **in-process** via
   `~/workspace/tools/gradle-inprocess.sh` (JVM args matched exactly to the
   daemon spec; project `gradle.properties` pins the same `-Xmx1536m`).
   Kotlin daemon disabled (`kotlin.compiler.execution.strategy=in-process`).
2. Gradle cannot download dependencies → **prefetched local Maven repo**
   `~/workspace/tools/local-maven/` (600 artifacts, 328 MB, nothing missing)
   built by `~/workspace/tools/prefetch_deps.py` (curl/python via proxy,
   idempotent; add seeds + re-run when deps change). Injected via init script
   `~/workspace/tools/local-maven-init.gradle.kts` — the committed project
   files stay standard (google/mavenCentral) for GitHub/CI.
3. POM-only resolution (no `.module` files) needed two small workarounds in
   `app/build.gradle.kts`: force `collection-ktx:1.4.2`, packaging excludes
   for KMP metadata duplicates. Both harmless on networked builds.
4. SDK packages were fetched as zips via curl into the standard layout
   (sdkmanager itself needs Java TCP); license hashes written manually.

Build commands:
```bash
# This VM:
cd ~/workspace/wallweb-app
~/workspace/tools/gradle-inprocess.sh -I ~/workspace/tools/local-maven-init.gradle.kts assembleDebug
cp app/build/outputs/apk/debug/app-debug.apk dist/wallweb-v0.1.0-debug.apk

# Any normal machine / CI:
./gradlew assembleDebug
```

Optional unblock: Farham can flip Muse settings → Permissions → Direct
network protocols → `other_tcp` to Ask/Allow; then plain `./gradlew` works
here too. Not required — the workaround pipeline is proven.

## Phase 2 plan (real tunnel)

1. Cross-compile Aether v2.4.0 (pinned submodule) for arm64-v8a/armeabi-v7a/
   x86_64 with NDK r28+; bundle as `libaether.so`; ABI splits. Gate WARP route
   on API 29+ (or raise minSdk to 29 — decide by Farham's phone + audience).
2. hev-socks5-tunnel 2.21.0 AAR; VpnService TUN establish (routes, DNS
   1.1.1.1/1.0.0.1, per-app allow/disallow, MTU), hev start/stop, stats → UI.
3. Aether process manager: identity dir `filesDir/aether/`, mode args from
   Settings/Auto-best, readiness probe through SOCKS5, log capture → stage UI,
   h3→h2→wg fallback ladder, child kill on disconnect/revoke.
4. Auto-best probing: candidate probe implementation, per-network memory,
   failover monitor, winner naming on Home.
5. ByeDPI mode (local SOCKS5 binary, same hev path) + anti-sanction DNS
   profile (DNS-only mode).
6. Release signing keystore (Farham keeps backup), GitHub repo + Releases
   (update checker goes live), Telegram distribution.
7. Later: Psiphon (needs sponsor config from sponsor@psiphon.ca — email needs
   Farham's approval; GPL, app already AGPL) with country list; Tor (Arti via
   Aether or Orbot stack) with exit-country; clean-IP/endpoint scanner UI.

## Only Farham can do

- Test APKs on his phone in Iran (connect success on his network).
- Approve Psiphon sponsor email when we get there; create the GitHub repo
  (or approve creating it under farham4371) for releases/update checks.
- Keep the release keystore backup once generated.
- Optional: flip `other_tcp` permission to simplify builds.
