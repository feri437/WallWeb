# WallWeb — وی‌پی‌ان رایگان | Free VPN

**فارسی:** وال‌وب یک وی‌پی‌ان رایگان و متن‌باز اندرویدی است. هیچ کانفیگی نه لازم
است وارد کنی نه داخل برنامه هست؛ مسیرها خودِ سرویس‌های رایگان‌اند: اتر/WARP،
ByeDPI و DNS تحریم‌شکن (سایفون و تور به‌زودی). یک دکمه، اتصال. فارسی و انگلیسی.

**English:** WallWeb is a free, open-source Android VPN. No configs to add,
import, or bundled — routes are the free services themselves: Aether/WARP,
ByeDPI and anti-sanction DNS (Psiphon/Tor later). One tap to connect.
Persian (RTL) and English UI.

## Status

Phase 1 skeleton (v0.1.0): UI, locations, settings, VPN service skeleton.
Tunnel core (Aether) lands in phase 2 — see `PHASE1.md`.

## Build

```bash
source ~/workspace/tools/env.sh   # JDK 17 + Android SDK
./gradlew assembleDebug
# APK: app/build/outputs/apk/debug/app-debug.apk
```

## License

AGPL-3.0 — see [LICENSE](LICENSE). Bundled Vazirmatn font is SIL OFL 1.1
(see `licenses/Vazirmatn-OFL.txt`). Aether core © CluvexStudio (AGPL-3.0).
