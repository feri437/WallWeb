# Zero-to-hundred audit — 2026-12-12 (v0.7.19, assistant-tested; phone verdict pending)

Farham order: long complete check — links, texts, cores, locations,
grouping, everything designed. Method: live link fetches, static
code/layout/string audit scripts, sim suite, per-area docs from the
three workstreams. No emulator; visual + Iran-network items are
phone-only and marked as such.

## 1. Links / sources
- Config sources: all 12 live-fetched 2026-12-12 ~14:44, HTTP 200 +
  parseable (table in configs-locations-2026-12-12.md). 4 new:
  mahdibland, free18, 4n0nymou3, V2RayRoot. Rejected candidates with
  reasons in same doc. PASS.
- VPN Gate feed + mirrors (jsDelivr/Fastly/raw): mirror CSV fetched
  live in v0.7.18 round (1.3MB, 97 rows); vpngate.net socket-closed
  on SamanTel is phone evidence. PASS (mirror), phone-verify route.
- IP/country providers live-checked 2026-12-12: api.country.is 200,
  RIPEstat geoloc 200, ipwho.is 200, freeipapi 307 (redirect, client
  follows), 1.1.1.1/cdn-cgi/trace 200. PASS.
- DoH endpoints: cloudflare-dns.com 200 dns-json; dns.google /
  dns.adguard-dns.com 400 on dns-json GET (app uses wire format —
  expected, not a failure). Shecan/Electro unreachable from VM
  (Iran-only services) — phone-only check.
- VPNBook page 200, Psiphon download page 200. PASS.
- Update checker repo farham4371/wallweb: GitHub API 404 — repo not
  created yet (approval pending); app honestly shows check failure.
  KNOWN GAP, not a code bug.
- Tor Moat bridges endpoints in code; fetch is runtime/phone. PASS
  (static), phone-verify.

## 2. Texts FA/EN
- 400/400 strings, zero missing either side, zero placeholder
  mismatches, zero empty. PASS (script).
- Hardcoded layout text: only "—" placeholders (3). PASS.
- No left/right attrs in layouts (RTL-safe start/end). PASS.
- Sources footer + licenses updated with 4 new sources FA/EN. PASS.
- Long FA labels wrap (maxLines 2 buttons, suggestion 3). Phone
  check: longest connect label, large font scale.

## 3. Cores
Per-core checklist in cores-battery-2026-12-12.md: Aether 2.4.0
(MASQUE h2/h3, WG), AmneziaWG v3.1.20261116, Xray v26.11.9,
OpenVPN3 3.11.8, SoftEther/SSTP own implementations, Tor 0.4.9.18
(latest stable, verified), ByeDPI commit 97bdf6b (untagged — GAP:
pin at next rebuild), dnshelper quic-go v0.66, Tun2Socks own.
Config shapes covered by sim regression set (every protocol/
transport shape the parser accepts, load-tested shapes from prior
rounds). Aether WG internal ~3s health probe (~310KB/h) is a core
change, flagged GAP. PASS with 2 noted gaps.

## 4. Locations / grouping
- Live-measured merge: cap 3000, 12 sources, fetch 3.42MB/manual
  refresh, kept 3000, hosts 2556, 71 hint countries,
  min 1 / median 6 / max 60 per country; JP 60, KR 52, SG 60,
  HK 60, TW 17, IN 20, US capped 60 (was 32 countries, median 3,
  JP 23/KR 1/SG 9 in cap1500 sim; phone old-cache JP 1).
- Flag hint ≠ real IP country; alive counts are phone verdict.
- Grouping UI phone-verified v0.7.17 (30 countries, 0 unknown);
  progressive publish + coalesced render retained. PASS.
- IpInfo fallback cap raised 1600→3200 for cap3000. FIXED.
- Load-once + manual refresh + one-time cache-version refresh
  retained (cache v3-cap3000-src12-tiermerge). PASS.

## 5. Screens / buttons / dialogs
Full inventory + per-control checklist in
design-system-2026-12-12.md. Shared styles/dimens, selectors for
pressed/disabled/selected/focused, touch ≥48dp (chips fixed
40→48dp in code this round), orange as accent, light/dark color
parity 23/23, 70 res XML parse clean, ids unchanged vs HEAD,
all @style/@drawable/@color/@dimen/@string refs resolve. PASS
(static); phone: rendered light/dark/RTL, dialog stacking,
connect-disc FA label, log overflow.

## 6. Methods / paths
12 protocol cards (Auto, WARP, chain, config, AmneziaWG, Foreign,
VPN Gate, VPNBook, Tor, Psiphon-disabled, ByeDPI, DNS-only).
Connect/proof/exit/reconnect/degraded/kill-switch/DNS per method
in cores doc checklist. Exit route display added on Home
(Phone → method → exit country, Narcic idea #4). Split-tunneling /
user import / vault NOT added (Farham pick pending). Psiphon still
permission-gated. PASS (static/sim); phone: each method once.

## 7. Data / battery
Idle estimates (screen on, stable): chain ~850→~285 KB/h,
MASQUE h2 ~425→~120, AmneziaWG ~415→~130, Tor ~700→~215,
DNS-only ~24→~12. Wakeups: Tun2Socks sweep 36k→3.6k/h, monitor
360→120/h, battery IPC 3600→120/h. Trade-off: healthy-tunnel dead
declaration ~90s worst case (was ~30s), failure resets cadence
instantly, kill-switch untouched. Estimates, phone log verifies.

## 8. Known gaps / phone-only
1. Update-checker GitHub repo not created (404) — needs Farham
   approval to create.
2. ByeDPI untagged commit pin.
3. Aether WG core-internal probe needs core change.
4. Shecan/Electro + VPN Gate direct + feed mirror route on
   SamanTel; JP/KR/SG/HK real alive counts; load time at cap3000.
5. Rendered UI light/dark/RTL/large-font; dialog stacking.
6. Debug-signed APK; release keystore decision pending.
