# yebekhe GitHub apps — protocols/methods, license, free-permanent ideas
Date: 2026-12-13. Sources: github.com/yebekhe, github.com/itsyebekhe profile/repos,
channel-featured apps from yebekhe-ideas-2026-12-13.md. Ideas only unless license noted.

## A. yebekhe's own GitHub (itsyebekhe org)
- **PSG** (MIT, 449★): collects configs from 80 Telegram channels, outputs
  Base64/Clash/Meta/Surfboard/sing-box/Nekobox, by protocol (VLESS/VMess/
  Trojan/SS/Reality/XHTTP), by country, CDN-domain subset, lite subset,
  channel_activity + discovered_sources + seen_fps fingerprint dedupe,
  6-hour auto-update. Idea for WallWeb: add PSG lite + Simorgh as extra
  config sources (MIT code reusable with notice; configs themselves are
  public third-party — same risk pipeline, cap 20/country, RU/CN out);
  fingerprint dedupe + channel-activity scoring (dead channels drop out);
  CDN-domain config subset as separate pool.
- **Simorgh** (MIT): hourly collect/test/sort, GeoIP naming, Cloudflare-IP
  detection, unique naming, high-speed (lowest ping) subset, protocols
  VLESS/VMess/Trojan/SS/Hy2/TUIC. Idea: high-speed subset source;
  CF-IP detection flag on config rows.
- **warp / Ultimate WARP Generator** (MIT): browser WARP config generator,
  saved identities, endpoint list IPv4/IPv6 with latency test auto-pick,
  DNS choice saved, Standard WG + AmneziaWG + sing-box (all endpoints,
  URL-test) + app URLs, dynamic subscription from all saved accounts.
  Idea: multi-identity WARP pool (several enrolled identities, rotate on
  failure), endpoint latency auto-pick persisted per operator, sing-box
  style all-endpoint URL-test race. Note: registration via third-party
  worker — WallWeb must keep direct-to-Cloudflare registration only.
- **MTProtoNexus** (MIT): Telegram MTProto proxy scanner/dashboard.
  Idea only if MTProto proxy method ever wanted; currently out of scope.
- **persianvpnhub / meta-rules-dat-sing** (MIT): hub bot / sing-box rules
  dat. Idea: versioned Iran ruleset dat with auto-migrate (already noted).
- **nahan / NahanMini / jasaz / nabz**: no license label on profile for
  nahan-family — do NOT copy code. jasaz = auto installer for Cloudflare
  Worker+D1 (idea: 1-click deploy UX for panel, already similar).
  nabz = market prices, unrelated.

## B. Channel-featured GitHub apps
- **MahsaNG** GFW-knocker/MahsaNG (GPL-3.0; auth/config-encryption parts
  closed, cannot build standalone): masque:// + wireguard:// links,
  IP scanner for MASQUE/WG/custom port, fragment(auto), UDP noises,
  TLS cipherSuites, finalmask for ALL protocols incl MASQUE/Hy2,
  chaining two configs with fragment/Hy2/MASQUE, rotating donated
  configs, fake Host, random subdomain, DoH. Free-permanent ideas:
  finalmask/fragment per-config auto profile for Cloudflare configs,
  UDP noise presets, masque:// link acceptance in catalog, scanner
  covering MASQUE endpoints. GPL code: ideas only (WallWeb AGPL could
  legally incorporate GPL-3.0 with source offer, but closed parts and
  donated-config server are permission/operator-gated — do not use).
- **PattNG** patterniha/PattNG (GPL-3.0, v2rayNG fork): Aether core
  built-in, cipherSuites + unsafe fingerprint in settings/share links,
  unencrypted public VLESS/Trojan support, anti-DPI finalmask recipe
  (two fragment masks tlshello lengths [0,104,1] then 1-1 [114,1],
  fingerprint unsafe, ALPN http/1.1, 13 cipher suites) for Cloudflare
  configs. Ideas: anti-DPI profile as named preset applied to CF
  configs when plain fails; cipherSuites field in config model.
  Note stock Xray cannot parse per-segment lengths — needs fork core
  or ByeDPI-style forwarder; test before adopting.
- **TunRay** Mahan-Imanian/tunray (PolyForm Shield 1.0.0 — NOT open
  source; competing-app use banned, code copy forbidden): real-request
  test 20 servers ~0.1s, ~15ms switch by starting new server on spare
  ports, proving, then moving to fixed ports; switch mid-test; live
  rules without reconnect; auto-reconnect fastest after sleep/network
  change; background retest 15/30/60m. Ideas only, clean-room:
  make-before-break switching (spare SOCKS port, proof, atomic swap)
  = direct fix for instant protocol/config switching complaint.
- **LML VPN** nukesamp-crypto/LML-VPN (GPL-3.0): Tor/Aether/SenPai/
  Psiphon engines, TheFeed Telegram config extraction. Ideas: TheFeed
  source (already noted). Psiphon embedding permission-gated — no.
- **CoreForge** (iOS, closed, no GitHub source found; free app, own
  servers only): VLESS/REALITY/Vision, VMess, Trojan, SS, WG/AWG,
  Hy2, TUIC, ShadowTLS, AnyTLS, SSH, Brook, SOCKS5/HTTP; DNSForge
  StormDNS tunnel + resolver auto-find; MASQUE Repair; Exit Details
  leak check; LAN sharing; config undo/dedupe. Ideas only (already
  listed). ShadowTLS/AnyTLS/SSH/Brook acceptance in catalog if Xray
  core supports — check; TUIC already.
- **Aether** CluvexStudio/Aether (AGPL-3.0, already integrated v2.5.0):
  MASQUE h3/h2, WG, gool/mim two-hop, endpoint discovery, obfuscation.
  Already in WallWeb; keep updating.
- **usque-app** GeorgeXie2333 (MIT, user-sent earlier): MASQUE system
  VPN/SOCKS/HTTP, chain proxy, routing rules, universal+arm64+armeabi
  APKs. Ideas: chain+rules UX; MIT code reusable with notice if a
  MASQUE engine gap appears vs Aether.

## Priority for WallWeb 1.0 (free + permanent)
1. Make-before-break instant switching (TunRay idea, clean-room).
2. Anti-DPI finalmask/fragment preset for Cloudflare configs
   (MahsaNG/PattNG idea; verify core support first).
3. PSG lite + Simorgh as extra config sources; fingerprint dedupe;
   channel-activity scoring; CF-IP flag; high-speed subset.
4. Multi-identity WARP pool + persisted endpoint auto-pick per operator.
5. MASQUE Repair button + Undo; Exit Details leak sheet; LAN sharing.
6. Catalog acceptance: masque://, ShadowTLS, AnyTLS if core supports.

## Rejected
TunRay code (PolyForm Shield noncompete), CoreForge code (closed),
MahsaNG donated-config server/auth (closed, operator), Psiphon/Lantern
embedding (permission), nahan code (no license), White DNS servers
(user: leave for now), paid yebekhe service.
