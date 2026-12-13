# Logical improvements — v1.0.12 (2026-12-13)

Farham: «با منطق خودت برنامه رو ببین پروتکل ها و همه چیشو ببین چی
بنظرت خوبه اضافه کنی بهش یا ویرایش بزنی توش». Three slices, chosen
from the v1.0.5 audit residuals + MSN/Narcic lessons. No
permission-gated service embedded; no fake IP-risk number (ipin.io
still honest-unknown until API permission).

## 1. Engine: MASQUE hunt + dead-tunnel failover
- Wrong-exit gateway negative cache (carrier + exact exit policy,
  30-min TTL): restored rings strip proved-wrong peers; a hunt
  re-pick aborts at peer-pick instead of after validation+proof and
  rolls fresh. Limit: Aether core has no gateway-exclusion CLI, so a
  repeat can still be picked — now it is cheap, not free.
- Monitor: long stable/screen-off waits chunked with liveness-only
  death poll (10s screen-on, 30s screen-off); screen-off real probe
  at least every 240s. Core/TUN-reader death fails over in seconds,
  not 60–120s. Anti-flap thresholds unchanged.

## 2. Config link fidelity (host Xray 26.11.9 load-tested)
- pqv= → REALITY mldsa65Verify (normalized, 1952-byte checked).
- Hysteria2 gecko obfs, hop-interval, brutal/congestion quicParams,
  ech/cs parity; fm= gecko downgrade bug fixed.
- Shadowsocks SIP003 plugins mapped natively (v2ray-plugin ws/tls/
  mux, simple-obfs http header).
- xhttp extra= whitelisted scalars; downloadSettings explicit-
  unsupported (would bypass country/RU-CN handling).
- tuic/shadowtls/anytls/ssconf counted with explicit reasons (core
  has no such config ids — needs a sing-box sidecar decision).
- Outline prefix= / ss uot= explicit-unsupported: Xray silently
  ignores them; dialing without the disguise was rejected. If merge
  logs show prefix= is common in sources, revisit keep-usable.

## 3. Pinned configs (★)
- Pin from config detail; collapsible Pinned section under Best,
  ★ badge in country group, survives refresh/restart (SHA-256 of
  dedupeKey in Prefs, cap 50, no credential copy). UI only —
  ranking/connect semantics untouched.
- Exit Details sheet deferred honestly: no exit IP in UI state and
  the app package bypasses the TUN, so a UI fetch would show the
  real IP. Needs service→VpnState exit-IP plumbing first.

## Phone test (Farham verdict counts)
MASQUE Foreign/picked-country hunt log + total time; kill tunnel
while stable (failover ~10s); screen-off >4 min battery/probe;
pin/unpin + refresh/restart + chip/search filtering, FA/EN themes;
real pqv/gecko/ss-plugin configs if sources carry them; merge-log
counts for tuic/prefix rejections.

## 4. Proposals round (speed/backup/widget/shortcut/alert/history/data/battery/leak/profile)
- Widget: live state/method/country/fresh ping, connect/disconnect/
  cancel, consent-safe, light/dark/AMOLED, no frequent polling.
- Shortcuts: Connect (only-if-disconnected), Disconnect, Configs.
- Alert: unexpected disconnect after a connected session (errorRes
  gate, 10-min throttle); user stop never alerts. Watcher armed at
  process start.
- Speed test: through-tunnel SOCKS download, bounded 10MB/15s,
  cancellable; own-TUN/DNS-only honest unavailable, never direct.
- Leak check: measured/unknown-labelled exit vs direct IP, DNS
  configured-only note, IPv6 unknown, ipin.io button on measured IP.
- Backup: 24-key allowlist export/import (clipboard/share), validated,
  confirm counts; no configs/keys/history/pins can leave.
- History/data: finished segments (method/country/ping/duration/
  bytes), cap 50, today+total; no IP/credential/link stored.
- Battery profile: monitor probe floors 30s/120s, screen-off cap
  600s, radar off; screen-on death poll stays 10s. Default off.
- Profiles: Fast/Battery/Ask presets over real Prefs keys; chip
  derived from live keys, manual change clears it honestly.
