# Full zero-to-hundred audit round 2 — 2026-12-12 (v0.7.20, assistant-tested; phone verdict pending)

Farham order 14:55 Tehran: another real full check, everything.
Three parallel adversarial slices (sources/countries/endpoints,
texts/UI, cores/methods/security) + parent live fetches and fixes.
Sim: ALL PASS (611 checks incl. new round-80).

## Sources / locations / endpoints
- All 12 sources live, formats unchanged: 3.42MB fetch, 13,576
  parsed, 10,826 usable, merged exactly 3,000 (vless 1161, trojan
  923, ss 463, vmess 357, hysteria2 96). Hy2 yield 379→191 usable
  →96 merged; rejections mostly allowInsecure-without-pin.
- Flag hint: 61% no flag, 65 hint countries, median 7, 10 at cap
  60, 25 countries ≤3. Flag vs real IP country agreement 73%
  (sample 152) — grouping is by server IP; exit proof catches
  CDN-fronted mismatches at connect.
- FIXED: ip-api batch pacing 4.3s/chunk (15/min free limit vs
  ~24 chunks at cap3000); XX/EU/T1 country codes rejected;
  deadline collection keeps completed futures (isDone) instead of
  discarding 11 sources when one hangs; completeness tolerates
  ≤2 dead sources when merged ≥1000 (one dead source no longer
  refetches 3.4MB on every connect); mirror order raw→fastly→cdn
  (cdn branch cache up to 12h stale, live-proven).
- Endpoints live: DoH (Cloudflare/Google/AdGuard/AliDNS/doh.pub)
  200; IP providers all 200; VPNBook healthy (10 servers, 5
  countries); VPN Gate mirrors 93–97 rows but mutually stale,
  official feed unreachable from VM (Iran phone verdict).
- KNOWN GAP: update checker + ByeDPI strategies repo
  farham4371/wallweb is 404 (repo creation needs Farham approval);
  app honestly shows failure. Electro/Shecan inconclusive from VM.

## Texts / UI
- FA/EN 400/400, placeholders equal, 96/96 ids wired, no dead
  layout ids, touch targets ≥48dp, colors 23/23 light/dark.
- FIXED: licenses body truncated mid-word both languages
  (AmneziaWG MIT completed); country names use app locale not
  system locale (VPNBook/Tor/chain card) and VPN Gate names
  localized; diagnostics detail full-width below title + color
  reset + ripple/focus; country chips use designed
  bg_chip/bg_chip_selected with pressed/focused states + 8dp
  spacing; light-theme contrast darkened (ww_orange #A84300,
  gradient start #C85A00, on-disabled darker); FA translation
  fixes (foreign desc, private DNS, DNS-only labels, ask-after-
  test, dns-resolve, update term).
- Remaining noted: no plurals resources (EN "1 configs" etc. in
  some strings), picker search not reapplied on progressive
  render + single-language matching, sheets/dialogs scroll at
  large font, code-built rows ripple/TalkBack selected state,
  config row meta truncation. Phone render verdict pending.

## Cores / methods / security
- Versions current: Aether 2.4.0, Xray v26.11.9, Tor 0.4.9.18,
  OpenVPN3 3.11.8, AmneziaWG v3.1.20261116, ByeDPI 0.17.3+97bdf6b,
  quic-go v0.66. Psiphon correctly disabled, permission-gated.
- FIXED: SoftEther per-session random MAC (was identical for all
  WallWeb users per volunteer) + gateway MAC pinning (ARP poison
  ignored); ByeDPI validator rejects clustered short flags
  (-SD daemon smuggling) and non-numeric attached values; SSID
  hashed in network key, removed from label/log; DNS helper
  stopped on user disconnect (DoQ 15s keepalive no longer idles
  forever); trust warnings outrank fallback/timeout notices and
  VPN Gate volunteer now gets public-server notice; VPN Gate
  card text includes SoftEther + unknown operator; kill-switch
  description honest about first-connect/probe direct traffic
  vs Android Always-on lockdown.
- No UUID/password/private-key/raw-link found in log/UI paths.
- Remaining P1 noted for next round: kill-switch probe-TUN leak
  (OpenVPN/SSTP/SoftEther probe TUN replaces blocking TUN),
  initial-connect direct window, DNS plain fallback inside tunnel
  to app-chosen resolver, OpenVPN profile allowlist + collective
  exclude routes, SSTP/SoftEther cert TOFU, loopback SOCKS
  no-auth, sinkhole AAAA/private gaps, diagnostics PASS honesty
  (binary-exists vs live), share-report contents warning.
  Idle data/battery figures remain estimates until phone log.

## Phone-only list
Rendered light/dark/RTL/large-font UI; VPN Gate mirror route +
Electro/Shecan on SamanTel; real alive counts per country at
cap3000 + load time; each method once; idle session counter
10 min; JP/KR chain; diagnostics run.
