# ZedSecure ideas 2/3/7/8 — implementation (code 124, 2026-12-14)

Clean-room: ideas only from `docs/zedsecure-ideas-2026-12-14.md`, no code copied.

## 2. Iran geo rules — done (honest partials below)
- Toggle: existing Settings «Smart routing / مسیریابی هوشمند», **default ON**
  (unchanged). Session snapshot; applies next connect.
- Local rules only: embedded 1750 Iranian IPv4 prefixes
  (`assets/iran-ipv4.txt`), every `.ir` domain, and a short embedded list of
  Iranian services on other TLDs (digikala.com, aparat.com, filimo.com,
  telewebion.com, eitaa.com, bale.ai, …). Domain rules are applied by
  learning answer IPs from DNS replies in Tun2Socks — memory only,
  TTL ≤ 300 s, capped, cleared on disconnect, **never logged/persisted**
  (no visited-domain history).
- Now applies on **every Tun2Socks method**: MASQUE/WARP nearest + foreign,
  WireGuard/AmneziaWG, config direct, proxy chain, VPNBook Outline/WG,
  ByeDPI. Previously nearest-only, so bank/internal sites broke on a
  foreign exit; now they stay direct while the rest tunnels.
- Partial, by architecture: Tor (exit-country semantics, no direct bypass)
  and VPN Gate OpenVPN/SSTP/SoftEther + VPNBook OpenVPN (core owns its TUN,
  no forwarder to bypass in) route everything via tunnel. Settings text
  says so in FA/EN. IPv6 destinations are rejected in the TUN as before
  (apps fall back to IPv4), so no IPv6 geo rules. Per-app picks remain the
  existing split-tunnel setting; an Iranian app's domestic endpoints match
  the IP/domain rules without a hardcoded package list.

## 3. Network-switch stability — done
- On Wi-Fi/mobile/operator change while CONNECTED (2.5 s debounce anti-flap
  unchanged), the live tunnel is proof-probed first through its existing
  local SOCKS/TUN. Success = adopt the new network
  (`setUnderlyingNetworks`), keep method/TUN/cores, notice
  «Network changed — connection kept». Failure = the existing full
  reconnect ladder. MASQUE priority and smart-connection learning untouched.
- Ping/real-delay vs chain: catalog real-delay already used throwaway
  Xray cores on ephemeral ports (cannot kill the live core); now it also
  runs **gentle while CONNECTED** (single wave, half chunks, no download
  sample) so it cannot congest a live chain into a false quality switch.

## 7. Route log — done
- One `route` line per established connection / failover / kept network
  switch in DiagLog (diagnostics UI log), e.g.
  `Phone -> MASQUE (WARP) -> config -> exit DE + Iran direct (geo rules)`.
- Method/path + exit country only. **No visited domains, no history.**

## 8. Android x86_64 — done
- All cores present for x86_64: Aether (Rust build), Xray + DNSHelper
  (Go builds; scripts fixed — android/amd64 needs cgo + NDK clang),
  Tor (pinned tor-android AAR, fetch script updated), IPtProxy libgojni
  (AAR already carries x86_64), AmneziaWG/ByeDPI/OpenVPN (already staged).
- Gradle: `x86_64` in abiFilters + ABI splits (universal now includes it);
  `verifyReleaseInputs` gates all 7 cores × 3 ABIs, so no broken variant
  can ship. UpdateChecker already recognised x86_64 asset names.
- Build note: boring-sys 5.3.0's bindgen post-process assumes
  `ERR_LIB_SSL:` with no space; x86_64 bindings emit `ERR_LIB_SSL :`,
  so its ErrLib alias pointed at a nonexistent type. Local cargo-registry
  patch (trim + strip ':') fixes the build; upstream bug, not app code.
- Not published in this round (no APK/publish ordered); asset name will be
  `WallWebVPN-1.0-x86_64.apk`.

## Visual/full debug (Home)
- Height-budget mirror across fragment heights 560–780dp × states
  (disconnected, connected+methods, +target, error+diag, notice) ×
  fontScale 1.0/1.15/1.3: fits at ≥640dp; defect found at ≤600dp
  (tier 6 still clipped the tested-methods button) — fixed: emergency
  tier shrinks the map by exactly the overflow (floor 140dp), normal
  tiers keep the fixed 224dp frameless map.
- Contrast: text/bg 16.2 light, 17.6 dark; dim text ≥5.5 both themes.
- FA/EN string parity 675/675 keys; nav labels, connect, tested-methods
  checked both languages; home text sizes 10–24sp (10sp = badge only),
  styles 12–27sp; bottom nav labeled, surface bg both themes.
- Map: no background/card on GlobeView (frameless), exit flag pill drawn
  clamped inside, IR exit flag at home point.
