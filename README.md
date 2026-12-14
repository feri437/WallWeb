# WallWeb — وی‌پی‌ان رایگان | Free VPN

**فارسی:** وال‌وب یک وی‌پی‌ان رایگان و متن‌باز اندرویدی است. هیچ کانفیگی نه لازم
است وارد کنی نه داخل برنامه هست؛ مسیرها خودِ سرویس‌های رایگان‌اند: اتر/WARP،
سرورهای داوطلبانه VPN Gate با OpenVPN، تور (پل‌ها خودکار از Moat گرفته
می‌شوند)، ByeDPI و DNS تحریم‌شکن. سایفون فقط با اجازه شرکت سایفون اضافه
می‌شود و هنوز فعال نیست. یک دکمه، اتصال. فارسی و انگلیسی.

**English:** WallWeb is a free, open-source Android VPN. No configs to add,
import, or bundled — routes are the free services themselves: Aether/WARP,
VPN Gate volunteer servers via OpenVPN, Tor (bridges fetched automatically
from Moat), ByeDPI and anti-sanction DNS. Psiphon needs Psiphon Inc.
sponsor permission and is not available yet. One tap to connect.
Persian (RTL) and English UI.

## Status

Version 1.0 — official first release. Aether/WARP (MASQUE + WireGuard),
public configs grouped by country, VPN Gate (OpenVPN/SSTP/SoftEther),
Tor, ByeDPI, VPNBook and anti-sanction DNS. Releases:
https://github.com/feri437/WallWeb/releases

## Build

```bash
source ~/workspace/tools/env.sh   # JDK 17 + Android SDK
./gradlew assembleDebug
# APK: app/build/outputs/apk/debug/app-debug.apk

# Native cores (binaries in jniLibs are gitignored):
./tools-build-aether.sh     # libaether.so (arm64)
./tools-build-amneziawg.sh  # libamneziawg.so (all ABIs, stealth WARP)
./tools-build-byedpi.sh     # libbyedpi.so
./tools-build-openvpn.sh    # libwallwebovpn.so (OpenVPN3 core + JNI glue)
./tools-fetch-tor.sh        # libtor.so + geoip (tor-android AAR, pinned)
```

## Verify a release APK

Package: `app.wallweb.vpn`  
Signing certificate SHA-256: `c8240e906df61fc0ec91087f8b2841fa5c12f88d6948f44e447ce659446b5328`

Only trust a WallWeb APK signed with that certificate. A new sideloaded
build may show Play Protect's "App scan recommended" prompt until Google
has scanned that exact build; choosing **Scan app** is the legitimate way
to build reputation. Never disable Play Protect to install WallWeb.

Maintainers: verify every public APK before publishing (package,
certificate, permissions, whole-APK SHA-256 for the release notes):

```bash
python3 tools/release_verify.py dist/WallWeb.apk
```

## License

AGPL-3.0 — see [LICENSE](LICENSE). Bundled Vazirmatn font is SIL OFL 1.1
(see `licenses/Vazirmatn-OFL.txt`). Aether core © CluvexStudio (AGPL-3.0). AmneziaWG core: amneziawg-go (MIT).
OpenVPN3 core MPL-2.0; Tor BSD-3-Clause (tor-android/jtorctl, Guardian
Project); pluggable transports via IPtProxy (MIT) / Lyrebird (GPL-3.0) /
Snowflake (BSD-3-Clause). Full texts in `app/src/main/assets/licenses/`.
