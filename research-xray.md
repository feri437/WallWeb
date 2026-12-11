# WallWeb — Xray-on-Android / TUN / toolchain research

Date: 2026-12-11. Web research only (primary repos/docs); no binaries downloaded, nothing installed/tested.
Scope note: app is FREE-ONLY — no user config/sub/QR import. Xray only connects to built-in
VLESS configs fetched from our own panel subscription (open/visible link). Aether = native
binary exposing local SOCKS5. AGPL-3.0, Kotlin, minSdk 26, targetSdk 35.

## TL;DR recommendation

- **Xray AAR: `2dust/AndroidLibXrayLite` `libv2ray.aar` v26.11.9** (prebuilt GitHub Release asset,
  flat-file dependency — there is NO official Maven/JitPack coordinate for either candidate).
  Proven in v2rayNG and PattNG (PattNG = exactly our Xray+Aether+hev pattern).
- **TUN: one `VpnService` + hev-socks5-tunnel (prebuilt AAR, 2.21.0) always in the path.**
  Both engines present as a plain loopback SOCKS5: Xray via a `socks` inbound
  (`StartLoop(json, tunFd = 0)`), Aether via its own SOCKS5. Switching engine = restart hev
  with a different upstream port on the same TUN fd. Do NOT use Xray's native `tun` inbound
  for Xray mode only — that creates two data paths with different fd-ownership/DNS/protect
  semantics, and Aether still needs hev anyway.
- **Toolchain (JDK 17 + compileSdk 35): Gradle 8.13, AGP 8.13.2, Kotlin 2.3.20
  (+ `org.jetbrains.kotlin.plugin.compose` 2.3.20), Compose BOM 2025.06.01,
  build-tools 35.0.0.** Not AGP 9.x / Kotlin 2.4–2.5 / Compose BOM 2026.12.00 — those pull
  compileSdk 37.x and the AGP 9 DSL migration; revisit as one deliberate upgrade later.

---

## 1. Xray on Android: AAR options

### 1a. AndroidLibXrayLite (2dust) — RECOMMENDED for v1

- Repo: https://github.com/2dust/AndroidLibXrayLite · Releases: https://github.com/2dust/AndroidLibXrayLite/releases
- **Latest release: `v26.11.9`** (2026-11-10, tracks Xray-core CalVer). Asset `libv2ray.aar`,
  **57.6 MB**, sha256 `cdfef146218233a31a8b52c8b1016557730d3b63fc121d4c84cacea50e669155`
  (from the release listing; re-verify at download time and pin it in the fetch script).
- **No Maven/JitPack coordinate.** Distribution is the GitHub Release AAR (v2rayNG's CI
  downloads it into `V2rayNG/app/libs/`; the F-Droid flavor instead builds it from the
  submodule with gomobile). Consume as flat file:
  ```kotlin
  dependencies { implementation(files("libs/libv2ray.aar")) }
  ```
  Fetch in CI/setup script with pinned version + SHA-256; do not commit the 57.6 MB blob.
- **ABIs:** gomobile default = all four: `arm64-v8a`, `armeabi-v7a`, `x86`, `x86_64`
  (gomobile `-target=android` builds arm/arm64/386/amd64 unless restricted —
  https://golang.org/x/mobile/cmd/gomobile). Size is mostly per-ABI `libgojni.so` plus
  bundled `geoip.dat`/`geosite.dat` assets (~28 MB reported by one consumer). **ABI splits
  are essential**; ship arm64-v8a primary (+ armeabi-v7a, x86_64 for emulator). If our
  routing never uses geoip/geosite rules, the `.dat` assets can be excluded from the APK
  via `androidResources` excludes — verify core still starts (asset fallback exists, below).
- **License:** LGPL-3.0 (wrapper) over Xray-core MPL-2.0. Fine inside AGPL-3.0 app;
  keep license notices.
- **API surface** (Java package `libv2ray`, gomobile-generated; https://pkg.go.dev/github.com/2dust/AndroidLibXrayLite):
  ```kotlin
  Libv2ray.initCoreEnv(filesDir.absolutePath, xudpBaseKey)   // asset/cert path + XUDP key; file reader falls back to AAR assets (geoip.dat etc.)
  val controller = Libv2ray.newCoreController(callback)      // CoreCallbackHandler: startup(): Long, shutdown(): Long, onEmitStatus(code, msg): Long
  controller.startLoop(xrayJsonConfig, tunFd)                // tunFd=0 => no native TUN (our hev pattern); >0 => sets xray.tun.fd for `tun` inbound
  controller.stopLoop()
  controller.isRunning
  controller.measureDelay(url): Long                         // latency through running core, 12 s timeout, ms
  Libv2ray.measureOutboundDelay(configJson, url): Long       // latency for a not-yet-running config (temp instance, inbounds stripped) — use for location ping/auto-pick
  controller.queryAllOutboundTrafficStats(): String          // "tag,direction,value;..." and RESETS counters; needs stats+policy in config
  controller.queryStats(tag, "uplink"|"downlink"): Long     // older per-tag variant, also resets
  Libv2ray.checkVersionX(): String
  ```
  Notes: current callback has **no `protect(fd)` hook** (older V2RayPoint API had one).
  Socket-loop avoidance is therefore by excluding our own package from the TUN
  (`Builder.addDisallowedApplication(ownPackage)`) — which also covers a child-process
  Aether binary running under our UID — and/or Xray's dialer-controller protect path
  internally. Verify on device in phase 2 (connect with TUN up, watch for loop).
  `measureOutboundDelay`/`pingBatch`-style probing must not run concurrently with a
  running core instance sharing process-global state — probe before connect or accept
  the library's locking behaviour; test.
- **How v2rayNG integrates it (current):** `VpnService` builds TUN via `Builder`
  (addresses/routes/DNS/per-app), then **two selectable data paths**:
  (i) hev mode (`SettingsManager.isUsingHevTun()`): Xray config has a loopback `socks`
  inbound; in-process `libhev-socks5-tunnel.so` via JNI `TProxyStartService(yamlPath, tunFd)`
  forwards TUN → SOCKS; (ii) native mode: `startCoreLoop(mInterface)` passes the TUN fd to
  `startLoop(config, tunFd)` and Xray's own `tun` inbound (gVisor) consumes it.
  hev is built from the `heiher/hev-socks5-tunnel` submodule with `compile-hevtun.sh`
  (ndk-build), shipped per-ABI as `libhev-socks5-tunnel.so` (+ `libhevsockstun.so`
  standalone binary for root mode). PattNG inherits this and adds Aether/Psiphon as
  `lib*.so` executables beside it.

### 1b. libXray (XTLS, official) — credible alternative, not v1

- Repo: https://github.com/XTLS/libXray · MIT wrapper, pins Xray-core **v26.11.9** in go.mod.
- **No official Maven coordinate either.** Intended path is building it yourself:
  `python3 build/main.py android` (needs Go + NDK + gomobile; min API 21 default,
  `LIBXRAY_ANDROID_API` to raise). Release AARs exist but are large (~83–90 MB per
  third-party consumers' pins; not verified from a primary listing here — the AAR carries
  no geo assets, size is the 4-ABI Go payload). A third-party fork publishes a Maven repo
  (`io.github.homa-games:libXray`) — do not depend on an unknown fork for a VPN core.
- **API:** single JSON-in/JSON-out entrypoint, `LibXray.invoke(requestJson)` with
  `{"apiVersion":3,"method":...,"payload":...}`. Methods: `runXray` / `stopXray` /
  `getXrayState` / `xrayVersion`, `testXray` (validate config), `pingBatch`
  (≤5 configs, concurrent, optional `warm`), `convertShareLinksToXrayJson` /
  `convertXrayJsonToShareLinks`, `decodeSubscriptionText` (age-decrypt only),
  `getFreePorts`, `countGeoData`, `resetConnections`. Stats are **not** an API call:
  enable Xray `metrics` + `stats` + `policy` in config and poll
  `http://127.0.0.1:<port>/debug/vars`. Android extras libv2ray lacks: explicit
  socket-protect controller, `LibXray.setDNS(controller, "8.8.8.8:53")` /
  `resetDNS()`, `registerProcessFinder(...)` for per-app routing. TUN fd is passed by
  writing `xray.tun.fd` into the config root `env` object before `runXray`
  (`SetTunFd` was removed).
- **Biggest plus for us:** `convertShareLinksToXrayJson` parses share links
  (VLESS/VMessAEAD/Trojan/SS/SOCKS/Hysteria2, base64 subscription wrappers, Xray JSON;
  **not** Clash YAML, **not** legacy `vmess://base64(json)`) into validated outbounds —
  that would delete our hand-written VLESS-link parser, the most bug-prone part of
  phase 2. Invalid nodes are skipped; order preserved.
- **Why not v1:** upstream explicitly says few maintainers, **API stability not
  guaranteed**, only compatible with latest Xray-core; and we must own a Go+NDK+gomobile
  build (or trust a big prebuilt) in CI from day one. AndroidLibXrayLite is a drop-in
  file with a stable, tiny API and is what v2rayNG/PattNG ship. **Revisit libXray if**
  link-parsing bugs bite or we want its DNS/protect/process-finder hooks; the TUN/hev
  architecture below is identical either way (Xray still just exposes a SOCKS inbound).

### 1c. Others

- `AndroidLibV2rayLite` (v2fly core) — same shape, wrong core (no REALITY/XHTTP parity). Skip.
- sing-box `libbox.aar` — full core + native TUN, but GPL-3.0-or-later and, decisively,
  **one Go runtime per process**: libbox and libv2ray/libXray cannot co-load in one
  process (libXray README warns explicitly; same gomobile constraint). Choosing sing-box
  means replacing Xray, not adding to it. Not needed: our protocols are Xray's home turf.
  (Same constraint later for Psiphon/Tor-Go: run as separate `lib*.so` child processes,
  as PattNG does, never as a second gomobile AAR.)

## 2. TUN bridging

| Option | What it is | Verdict |
|---|---|---|
| **hev-socks5-tunnel** (heiher) | C/lwIP tun2socks, MIT, actively released. **Prebuilt `hev-socks5-tunnel.aar` attached to tagged releases since 2.18.0 (2026-09-27); latest 2.21.0 (2026-12-08).** All 4 ABIs, self-contained binding `hev.htproxy.TProxyService` (`TProxyStartService(configPath, fd): Boolean`, `TProxyStopService()`, `TProxyIsRunning()`, `TProxyGetStats(): LongArray`), `proguard.txt` included. Dual-stack, TCP + UDP (fullcone NAT, UDP-in-UDP and UDP-in-TCP), optional mapped-DNS, ICMP echo reply. https://github.com/heiher/hev-socks5-tunnel | **Use this.** No NDK build needed anymore (v2rayNG still builds from submodule for its custom package name; we take the default AAR). |
| Xray native `tun` inbound | `{"protocol":"tun","settings":{mtu,gateway,dns,...}}`; on Android/iOS the fd must be supplied externally (`xray.tun.fd` env / `startLoop(config, tunFd)`), cannot run standalone. gVisor netstack. Now documented (https://xtls.github.io/en/config/inbounds/tun.html) and used by v2rayNG (optional mode) and flutter_v2ray_client (default since Xray 26.9.9). Maturity: real and improving, but younger than hev; fd is consumed/closed by the core on stop (dup the fd per start), DNS/protect behaviour differs from hev path. | Only helps Xray mode; Aether still needs hev. Two paths = double the DNS/UDP/protect testing. Skip for v1; possible later optimisation for Xray-only mode. |
| badvpn tun2socks | The historical tun2socks (shadowsocks-android/Psiphon forks). Upstream archived 2021-08-22; XTLS fork archived 2025-12-30. UDP only via udpgw hack, no SOCKS5 UDP ASSOCIATE. | Dead. Do not use. |
| sing-box / Hiddify pattern | libbox `tun` inbound; Android side implements `PlatformInterface.openTun(options)` → `VpnService.Builder` → returns fd to libbox; `autoDetectInterfaceControl(fd)` → `protect(fd)`. No tun2socks at all. | Elegant, but requires sing-box as THE core (see 1c). Not applicable. |

### Recommended pattern — one TUN, interchangeable SOCKS5 upstream

```
apps ──► VpnService TUN (Builder: addr/route/DNS/per-app, own pkg disallowed)
              │ fd
              ▼
        hev-socks5-tunnel (in-process, AAR)  ──SOCKS5──► 127.0.0.1:<port>
                                                              ├─ Xray mode:  Xray `socks` inbound (udp:true), startLoop(json, 0)
                                                              └─ WARP mode:  Aether binary (child process) SOCKS5
```

- Engine switch (location change / Auto failover): stop hev → stop old engine →
  start new engine, wait for its SOCKS port → write hev YAML with new
  `socks5.port` → start hev on the **same TUN fd** (pass a `dup()` of the fd each start;
  never let a consumer close the Builder's original). TUN, routes, per-app rules and the
  system VPN icon never flap.
- hev YAML essentials: `tunnel.mtu` matching Builder MTU (8500 is v2rayNG's choice;
  1500 is safer for weird paths — test), `socks5.address: 127.0.0.1`, `socks5.udp: 'udp'`,
  `misc.tcp-read-write-timeout` / `udp-read-write-timeout` (v2rayNG defaults 300 s / 60 s).
- **UDP caveat (phase-2 verification, important):** hev UDP-in-UDP needs SOCKS5 UDP
  ASSOCIATE on the upstream. Xray `socks` inbound with `"udp": true` supports it.
  Aether's SOCKS5 UDP support must be verified; if absent, `socks5.udp: 'tcp'`
  (UDP-in-TCP) is a hev-protocol extension the upstream must also speak — likely not
  Aether — so fallback is DNS forced to TCP/DoH inside the tunnel and UDP apps degrade.
  Decide after testing Aether, not on paper.
- **DNS:** pick one and test for leaks: (a) hev `mapdns` (fake-IP mapped DNS, answers
  resolved through upstream), or (b) Builder DNS = a resolver reached via TUN→SOCKS UDP,
  with Xray `dns` outbound / routing rule for port 53 in Xray mode. In WARP mode there is
  no Xray DNS, so (a) or plain remote resolver keeps both modes identical — prefer that.
- **Per-app:** `Builder.addAllowedApplication` / `addDisallowedApplication` at TUN build
  time (changing it requires re-establishing the TUN — acceptable, it's a settings change,
  not an engine switch). Always disallow our own package (loop avoidance, see 1a).
- **Stats for UI:** hev `TProxyGetStats()` (tx/rx packets+bytes at TUN level) works in
  BOTH modes — use it for the speed display; Xray `queryAllOutboundTrafficStats()` only
  as Xray-mode extra. One stats source, no mode-dependent UI.

## 3. Toolchain — known-good set for JDK 17 + compileSdk/targetSdk 35

| Component | Pin | Why / source |
|---|---|---|
| JDK | **17** (Temurin) | AGP 8.13 min/default JDK = 17 (developer.android.com AGP 8.13 notes). |
| Gradle wrapper | **8.13** | AGP 8.13 requires ≥8.13 and defaults to 8.13. Do not jump to Gradle 9.x with AGP 8.13 (AGP 8.13 calls a Gradle-internal API removed in Gradle 9.6; proven-pairing reports). |
| AGP | **8.13.2** (`com.android.application`) | Last 8.x line; supports compileSdk up to 36.1, build-tools 35.0.0 default, R8 8.13.19 supports Kotlin 2.3. AGP 9.x (9.0 Jan 2026 → 9.5 by late 2026) forces new DSL + built-in Kotlin + Gradle ≥9.1 — a separate migration, not phase 1. |
| Kotlin | **2.3.20** (`org.jetbrains.kotlin.android` + `org.jetbrains.kotlin.plugin.compose`, same version) | KGP 2.3.20 tested range: Gradle 7.6.3–9.3.0, AGP 8.2.2–9.0.0 → covers Gradle 8.13 + AGP 8.13.2. (Kotlin 2.2.x caps at AGP 8.11.1 tested; 2.4/2.5 exist but buy nothing here.) Compose compiler ships with Kotlin ≥2.0 — no `kotlinCompilerExtensionVersion`. |
| Compose BOM | **2025.06.01** (`androidx.compose:compose-bom`) + `activity-compose:1.10.1` | Verified in use with compileSdk/targetSdk 35. **Do not use BOM 2026.12.00** (Compose 1.13.1 / material3 1.5.0): requires compileSdk 37.1 + Kotlin ≥2.2. Newer 2025.09+ BOMs may raise minCompileSdk — bump only with a compileSdk bump, together. |
| SDK | compileSdk **35**, targetSdk **35**, minSdk **26**, build-tools **35.0.0** | Per brief. AGP 8.13 handles 35 fine (max 36.1). |
| NDK | not needed for app build | Both AARs are prebuilt. Only needed if we later build hev/libXray/Aether from source. Check 16 KB page-size alignment of the prebuilt `.so`s when packaging (Android 15+ devices). |

Proven-pairing evidence: AGP 8.13.2 + Gradle 8.13 + Kotlin 2.3.20 (+KSP 2.3.11 if ever
needed) is a CI-verified combination in multiple late-2026 projects; official tables
(AGP↔Gradle, KGP↔AGP/Gradle, API-level↔AGP) all agree. If Hilt is ever added, cap at
2.58 on AGP 8.13 (2.59+ requires AGP 9) — v1 needs no DI framework.

Version catalog sketch:
```toml
[versions]
agp = "8.13.2"
kotlin = "2.3.20"
composeBom = "2025.06.01"
activityCompose = "1.10.1"
[libraries]
androidx-compose-bom = { group = "androidx.compose", name = "compose-bom", version.ref = "composeBom" }
[plugins]
android-application = { id = "com.android.application", version.ref = "agp" }
kotlin-android = { id = "org.jetbrains.kotlin.android", version.ref = "kotlin" }
kotlin-compose = { id = "org.jetbrains.kotlin.plugin.compose", version.ref = "kotlin" }
```
`gradle-wrapper.properties`: `distributionUrl=https\://services.gradle.org/distributions/gradle-8.13-bin.zip`

## 4. Subscription parsing (only OUR panel sub — brief)

Context: no user import. We fetch our own panel subscription and need its VLESS links.
For reference, the ecosystem: v2rayNG reads base64 (standard + URL-safe, padding-optional)
or plain share-link lists, plus Xray JSON; Hiddify additionally reads sing-box JSON,
Clash/mihomo YAML, WireGuard/OpenVPN files and many more link schemes
(https://hiddify.com/app/URL-Scheme/). libXray's converter reads links/base64/Xray-JSON,
explicitly **not** Clash YAML. We need none of that breadth.

Our parser (phase 2), defensive but small:
1. GET sub URL (cache last good copy; never wipe working configs on a failed fetch).
2. Body: if it contains `://` treat as plain lines; else base64-decode (accept standard
   and URL-safe alphabets, missing padding, embedded newlines) then split lines.
   Ignore blank/`#`-comment lines; keep only `vless://` (tolerate other schemes by skipping).
3. Parse each link as URI: uuid, host, port, query (`type=ws`, `security=tls`,
   `host`, `path`, `sni`, `fp`, `alpn`, `encryption`, `flow`), `#remark` = display name /
   location label (panel naming carries country — group locations by it).
   **Default `fp=chrome` when fingerprint is empty** (standing rule for WS VLESS/VMess).
4. Emit Xray JSON: `socks` inbound (127.0.0.1, udp:true) + one `vless` outbound per
   selected config (+ `freedom` direct + `blackhole` block, routing, stats/policy if
   using queryStats). Auto mode: `measureOutboundDelay` per candidate (bounded
   concurrency, short timeout), pick fastest, cache result.
5. Optional headers if panel sends them: `Subscription-Userinfo`, `Profile-Update-Interval`,
   `Profile-Title` — display only, never required.

If hand-parsing proves flaky against real panel links, the escape hatch is libXray's
`convertShareLinksToXrayJson` (section 1b) — same architecture, different AAR.

## Open verifications for phase 2 (on device, not paper)

1. Aether SOCKS5: UDP ASSOCIATE support? Bind port/flags; child-process lifecycle.
2. Loop avoidance with own-package disallowed + hev + Xray socks inbound (no protect hook).
3. `measureOutboundDelay` while core running / concurrent probes — locking behaviour.
4. Excluding geoip/geosite `.dat` from APK: core start + routing without them.
5. 16 KB page alignment of `libgojni.so` / `libhev-socks5-tunnel.so`; ABI-split APK sizes.
6. DNS leak test in both modes with chosen DNS strategy; IPv6 route handling in Builder.
