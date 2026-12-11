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
