# WallWeb VPN app — build brief (approved by Farham 2026-12-11 17:33)

Farham's orders: «شروع کن، خودت همه تصمیما رو بگیر» (start, decide everything yourself)
+ «زبان انگلیسی و فارسی» (English and Persian). Zero-to-hundred by Muse; Farham only
tests APKs on his phone in Iran.

## Decisions (made by Muse under his blanket delegation)
- Name/brand: **WallWeb** (same brand as panel + Telegram channel @WallWeb).
- License: **AGPL-3.0**, open source (required by Aether core; Psiphon later also GPL).
- Platform: **Android only** for v1. Kotlin. Persian (RTL) + English UI, follow system
  language with in-app switch.
- Cores: **Aether** (WARP/MASQUE one-tap free) + ByeDPI + anti-sanction DNS.
  Psiphon + Tor in later versions. Xray dropped from v1 (no configs to run).
- Location selection comes from the free services themselves: Aether/WARP exit
  options now, Psiphon countries + Tor exit country later. NO panel countries.
- NO ready-made/built-in configs at all (Farham 2026-12-11: «نه نمیخوام کانفیگ
  آماده توش بزاری»): no panel configs, no built-in subscription (open or locked),
  no bundled VLESS/config pool. Routes are only the free services themselves:
  Aether/WARP one-tap, ByeDPI mode, anti-sanction DNS profile, later Psiphon+Tor.
  Xray core is therefore NOT needed for v1 (reassessed in PHASE1.md).
  v1 skeleton may use a placeholder endpoint constant).
- FREE-ONLY app (Farham 2026-12-11: «نمیخوام هی کانفیگ بشه زد توش» + «فقط چیزای رایگان»):
  NO config import, NO subscription import, NO QR import, NO add-server UI — users
  cannot enter configs at all, and no configs are bundled either. Free services
  only: Aether/WARP, ByeDPI, anti-sanction DNS; Psiphon/Tor later.
- User features v1 target: one-tap connect, location picker, per-app proxy,
  ByeDPI mode, anti-sanction DNS profile, clean-IP scanner (later).
- Distribution: GitHub releases + Telegram channel. No Play Store.

## Research (read first)
- ~/workspace/vpn-app-research/report.md (round 1: PattNG/MahsaNG, Aether, licenses)
- ~/workspace/vpn-app-research/report2-all-clients.md + round2-part1/2/3 (all clients, location)

## Phase 1 (this delegation): toolchain + building skeleton APK
1. Resolve embedding specifics from primary sources (repos/docs), verify — don't guess:
   - Aether core (CluvexStudio): Android arm64/armv7/x86_64 binaries or library?
     How do PattNG/Oblivion embed it (exec native binary + SOCKS5 + tun2socks)?
     CLI flags for endpoint scan, MASQUE HTTP/2 vs HTTP/3, --gool/--mim, --exit-loc.
   - Xray on Android: AndroidLibXrayLite / libXray AAR coordinates (Maven/JitPack),
     API surface for config run + stats.
   - TUN: VpnService + tun2socks pattern (hev-socks5-tunnel or xray tun inbound).
2. Install toolchain persistently under ~/workspace/tools/ (VM home persists;
   /usr/local does not): JDK 17, Android SDK command-line tools + platform 35 +
   build-tools, Gradle via wrapper. VM: 4 CPU, 8 GB RAM, 139 GB free disk.
   No java currently installed. Downloads via curl/wget are fine.
3. Scaffold the app in ~/workspace/wallweb-app/:
   - Kotlin, minSdk 26 (adjust if cores require), targetSdk 35.
   - UI: Jetpack Compose or Views — your call, justify briefly. FA (RTL) + EN strings,
     language switch, dark theme matching WallWeb orange/black brand.
   - Screens: Home (big connect button, status, location picker with the v1 menu),
     Locations (Auto/WARP + honest coming-soon Psiphon/Tor — NO import/add UI,
     no fake locations), Settings (language, per-app placeholder, update check).
   - VpnService skeleton declared correctly (BIND_VPN_SERVICE, foreground service type).
   - AGPL-3.0 LICENSE file, README (FA+EN), .gitignore. Init git repo, first commit.
4. Build a debug APK locally and verify: APK exists, size, apksigner/aapt badging
   (package name, version, permissions incl. VPN service). Copy APK to
   ~/workspace/wallweb-app/dist/wallweb-v0.1.0-debug.apk.
5. Write ~/workspace/wallweb-app/PHASE1.md: embedding findings (with repo URLs +
   versions), architecture choices, what phase 2 (real Xray connect) needs,
   exact build commands so the build is reproducible.

## Constraints
- No account creation, no signups, no posting anywhere. Downloading public
  toolchains/libraries from official sources is authorized.
- No secrets in repo. No Farham personal data in code/commits.
- If a core embedding path turns out impossible/blocked, document evidence and
  pick the next-best path — don't stall.
- Report back: APK path+size, embedding verdicts, architecture, phase-2 plan,
  anything only Farham can do.
