# Similar apps survey — 50 apps for WallWeb VPN 1.1 (2026-12-15)

Farham's order: look at at least 10, up to 50 similar Android/Windows apps and learn the good things.
Surveyed **50 unique apps/tools** below (cross-platform apps counted once). Sources are official sites/GitHub where possible; features were verified by web search on 2026-12-15, not assumed.

**Hard constraints applied to every idea:** only genuinely free/permanent methods; permission-gated services (Psiphon, Lantern, Geph, URnetwork, Amnezia, Riseup, Windscribe, Proton, Opera) are ideas/UX only — never embedded or their networks used without permission; SOCKS5 excluded; no user config/subscription import; no iOS; lightweight, low battery, FA/EN; MASQUE priority in plain Auto; ask-user never auto-picks; RU/CN exits excluded.

**WallWeb already has (not re-proposed):** country-grouped fetched configs, cap 20 best/country + chain reserve, real in-tunnel ping, chain MASQUE-first (exit = config country), Iran-direct routing, network-switch verify-first, notifications inbox + badge, route log, per-app split, Windows tray, ByeDPI, DNS options, Tor, VPN Gate, world map + exit flag, error codes WW-E…, gateway/config quarantine, ask-user mode, chosen-location all-method testing.

---

## A. Android / cross-platform proxy clients (12)

| # | App | Platform | Does well | Source |
|---|---|---|---|---|
| 1 | v2rayNG | Android | Xray core, VLESS-Reality/VMess/Trojan/SS, per-app proxy, geoip/geosite routing, signed releases | https://github.com/2dust/v2rayNG |
| 2 | NekoBox for Android | Android (archived) | sing-box GUI, very broad protocols (Hysteria2/TUIC/WireGuard/AnyTLS/ShadowTLS), detailed routing | https://github.com/MatsuriDayo/NekoBoxForAndroid |
| 3 | Hiddify | Android/Win/macOS/Linux/iOS | One-tap auto fastest, Iran/China/Russia ready rules, TLS fragment, WARP (WG/AmneziaWG/MASQUE) endpoint scanner + noise, LAN sharing, chain extra-security/unblocker layers | https://github.com/hiddify/hiddify-app |
| 4 | Streisand | iOS/macOS only | Light client, rule routing, custom DoH/DoT, VLESS-Reality/Hysteria2/WireGuard (reference only, no iOS for WallWeb) | https://apps.apple.com/tj/app/streisand/id6450534064?l=en-GB |
| 5 | FoXray | Apple only, removed from App Store 2025 | Near-full Xray routing/DNS rules, auto-sort outbounds by delay | https://hiddify.com/manager/client-software-on-ios/Tutorial-for-FoXray-app/ |
| 6 | sing-box for Android (SFA) | Android | Official client: rule-sets, fake-IP, URLTest groups, per-app selector, realtime speed in notification | https://github.com/SagerNet/sing-box-for-android |
| 7 | Clash Meta for Android | Android | mihomo rules (domain/GEOIP/process), fake-IP anti-pollution, url-test/fallback/load-balance groups, automation intents | https://github.com/MetaCubeX/ClashMetaForAndroid/ |
| 8 | FlClash | Android/Win/macOS/Linux | Material You UI, live connections/DNS/requests/logs views, Quick Settings tile, Android TV, WebDAV backup | https://github.com/concord-net/flclash |
| 9 | Shadowsocks | Android/Windows | Light single-protocol, SIP003 plugins (v2ray-plugin, simple-obfs, kcptun); Windows build stale (2022) — tray/PAC simplicity lesson only | https://github.com/shadowsocks/shadowsocks-android |
| 10 | Exclave | Android | 20+ protocols incl. MASQUE/Hysteria2/AnyTLS/mieru/Naive, groups+routing+chain, published signing-cert hash | https://f-droid.org/packages/com.github.dyhkwong.sagernet/ |
| 11 | Throne for Android | Android | Maintained NekoBox successor: same sing-box core/settings/backup as desktop, auto selector, WARP, widgets, TV | https://throneproj.github.io/android/ |
| 12 | MahsaNG | Android | Iran-focused v2rayNG fork: fragment, fake-SNI/host, rotating donated configs per subnet, DoH, MASQUE support; partly closed components — ideas only | https://play.google.com/store/apps/details?id=com.MahsaNet.MahsaNG&hl=en&gl=us |

## B. Windows proxy clients (8 more; Hiddify/FlClash above)

| # | App | Platform | Does well | Source |
|---|---|---|---|---|
| 13 | v2rayN | Windows/Linux/macOS | Multi-core GUI, batch latency/speed/UDP tests, domain/IP/process rules, TUN + system-proxy/PAC, tray, hotkeys, Iran/Russia presets | https://github.com/2dust/v2rayN |
| 14 | Nekoray | Windows/Linux (archived) | sing-box Qt GUI, system-proxy + TUN, broad protocols — unmaintained, do not model new work on it | https://github.com/MatsuriDayo/nekoray |
| 15 | Throne | Windows/Linux/macOS | Maintained Nekoray successor: sing-box + Xray, system-proxy/TUN, rule routing, multi-server chains, installer + portable | https://throneproj.github.io/get_started/ |
| 16 | Clash Verge Rev | Windows/macOS/Linux | Light Tauri GUI over mihomo, Rule/Global/Direct, visual rules, WebDAV backup, privileged helper so TUN needs no admin GUI | https://github.com/clash-verge-rev/clash-verge-rev |
| 17 | Mihomo Party | Windows/macOS/Linux | Visual mihomo GUI, TUN out of box, overrides, live connections/logs, batch latency, core stable/preview switch | https://clash-verge.org/windows-mac-linux/mihomo-party |
| 18 | sing-box for Desktop | Windows/Linux | Official client, correct TUN/DNS/route behaviour reference (JSON profiles, weak UX) | https://sing-box.sagernet.org/clients/desktop/ |
| 19 | Outline Client | Win/macOS/Linux/Android/iOS | Zero-decision UX benchmark: one access key, tap Connect, full tunnel | https://github.com/OutlineFoundation/outline-apps |
| 20 | AmneziaVPN | Win/macOS/Linux/Android/iOS | Self-host deploy over SSH, AmneziaWG/OpenVPN-over-Cloak/XRay, split tunnel by site and app (service permission-gated for WallWeb) | https://raw.githubusercontent.com/amnezia-vpn/amnezia-client/dev/README.md |

## C. Free VPN / circumvention (10)

| # | App | Platform | Does well | Source |
|---|---|---|---|---|
| 21 | Proton VPN | All | Unlimited free tier, no ads, open-source/audited, Quick Connect, kill switch, DNS-leak protection (permission-gated) | https://protonvpn.com/free-vpn/pc |
| 22 | Windscribe | All + browser | Honest free cap, firewall kill-switch, split tunnel, Stealth/WStunnel wrapping, DNS blocker R.O.B.E.R.T. (permission-gated) | https://windscribe.com/features/use-for-free |
| 23 | Psiphon | Android/iOS/Windows | Built for active censorship: many methods, rotating network, portable exe (permission-gated) | https://psiphon.ca/donate.html |
| 24 | Lantern | All | Nonprofit open-source, Smart Routing (only blocked sites via tunnel), per-region protocol selection, Iran lists (permission-gated) | https://lantern.io/ |
| 25 | Geph | Cross-platform | Two-hop bridge→exit, per-user rotating bridges, blind-signature auth, open-source (permission-gated) | https://geph.io/en |
| 26 | RiseupVPN | Linux/macOS/Win/Android | Zero account, zero config, no logs/tracking, donation-funded (permission-gated) | https://riseup.net/vpn |
| 27 | Orbot | Android/iOS | Per-app Tor via local VPN, bridges/PTs (Snowflake, obfs4, meek) | https://guardianproject.info/apps/org.torproject.android/ |
| 28 | Tor Browser | Win/macOS/Linux/Android | Connection Assist, unlisted bridges + PTs (obfs4, Snowflake, WebTunnel), bridges via app/email/Telegram bot | https://manual-f04e0b.pages.torproject.net/bridges/ |
| 29 | Cloudflare WARP / 1.1.1.1 | All | One-touch, no account, free unlimited, MASQUE/HTTP3 default with WireGuard fallback, nearest-edge exit | https://blog.cloudflare.com/masque-now-powers-1-1-1-1-and-warp-apps-dex-available-with-remote-captures |
| 30 | VPN Gate + SoftEther | Windows client; others via L2TP/OpenVPN/SSTP | Free volunteer pool, no account, public table country/ping/uptime; honest log disclosure (≥3 months) | https://www.vpngate.net/en/join.aspx |

## D. DPI-bypass / anti-censorship tools (10)

| # | Tool | Platform | Does well | Source |
|---|---|---|---|---|
| 31 | ByeDPI / ByeDPIAndroid | Android; core Linux/Win | Local desync: split/disorder/fake/OOB/TLS-record splitting, no server/root, IP unchanged | https://github.com/dovecoteescapee/ByeDPIAndroid |
| 32 | GoodbyeDPI | Windows, admin | WinDivert packet fragmentation/header tricks, passive+active DPI, blacklist-only mode; slow-moving | https://github.com/ValdikSS/GoodbyeDPI |
| 33 | Zapret / Zapret2 | Linux/OpenWrt/Win/BSD | Deepest desync: nfqws + tpws, hostlists/ipsets, UDP/QUIC desync, auto-TTL fakes; Zapret1 EOL → Zapret2 | https://github.com/bol-van/zapret |
| 34 | PowerTunnel | Windows/Android | Local proxy, DoH, SNI spoil/erase/fake-SNI; stale (2023) | https://github.com/krlvm/PowerTunnel |
| 35 | DPITunnel | Android (v2 root), Linux | Per-ISP desync profiles auto-switched on network change; fragmented maintenance | https://github.com/nomoresat/DPITunnel-android |
| 36 | Intra | Android | Dead-simple DoH-only VpnService, custom DoH URL, query latency view | https://support.getintra.org/s/article/About-Intra |
| 37 | Snowflake | Tor PT, all | WebRTC volunteer proxies disguised as video call, huge rotating pool; strong Iran track record | https://snowflake.torproject.org/ |
| 38 | Conjure | Tor PT experimental | Refraction networking phantom proxies; **not production** per Tor (Mar 2025) — watchlist only | https://github.com/refraction-networking/conjure |
| 39 | dnscrypt-proxy | Win/Linux/macOS/BSD | DNSCrypt/DoH/DoH3/ODoH, resolver ranking, cloaking, blocklists; very active | https://github.com/DNSCrypt/dnscrypt-proxy |
| 40 | Geneva | Linux research | Genetic algorithm evolves packet-manipulation strategies, found Iran censor bugs; research only | https://geneva.cs.umd.edu/ |

## E. Privacy VPN / mesh / protocol clients (10)

| # | App | Platform | Does well | Source |
|---|---|---|---|---|
| 41 | Mullvad VPN | All | Always-on kill switch, multihop, DAITA anti-traffic-analysis, account number only, open-source (paid) | https://mullvad.net/en/why-mullvad-vpn |
| 42 | IVPN | All | No-email accounts, firewall killswitch, multihop, V2Ray/obfs4 obfuscation (paid) | https://github.com/ivpn/ivpn.net/blob/HEAD/src/content/en/pages/home.md |
| 43 | AirVPN Eddie | Win/macOS/Linux/Android/TV | GPL client, Network Lock firewall, OpenVPN/WireGuard, Android AmneziaWG mimicry (paid) | https://airvpn.org/leaderboard/ |
| 44 | WireGuard official | All | Lean fast UDP tunnel, tiny auditable code; no built-in service | https://www.wireguard.com/ |
| 45 | OpenVPN Connect | All | Kill switch, IPv6/DNS leak protection, captive-portal detection, seamless reconnect; no service | https://play.google.com/store/apps/details?id=net.openvpn.openvpn |
| 46 | Tailscale | All | WireGuard mesh of your own devices; exit node only if you nominate your device | https://www.ukvpn.org/vpn/self-hosted/tailscale-exit-node/ |
| 47 | ZeroTier One | All | P2P virtual Ethernet by Network ID; full tunnel only via own exit node | https://www.ithub.directory/vpn-remote-access/zerotier |
| 48 | Yggdrasil | Win/Linux/macOS/Android/iOS | Self-arranging encrypted IPv6 overlay mesh; node-to-node, not general internet | https://github.com/yggdrasil-network/yggdrasil-go |
| 49 | Lokinet | Linux/Android/Win/macOS | Decentralized onion routing; clearnet only via scarce exits | https://gitmemories.com/oxen-io/lokinet |
| 50 | Brook | Android/Win/iOS/macOS/Linux | Programmable proxy, TUN GUI, TCP+UDP incl. HTTP/3; needs own server. (Hysteria2/TUIC = QUIC proxies, die where UDP blocked; NaiveProxy emulates Chrome HTTP/2) | https://github.com/txthinking/brook/tree/v20230601 |

---

## Ranked ideas for WallWeb

### (A) Implement now in 1.1 — low-risk, high value

1. **Per-network adaptive memory** (Lantern, DPITunnel, Hiddify scanner): remember which method/endpoint/SNI worked on this operator/Wi-Fi, try it first next time; re-test on network change. Directly cuts connect time. Effort M, risk low (local only, forget stale).
2. **Connection Assist on failure** (Tor Browser): plain FA/EN diagnosis + one-tap “try next method for your network” instead of silent long races/raw log. Effort S–M, risk low.
3. **Live failover while connected** (Clash url-test/fallback, v2rayN policy groups): if current exit dies, switch to next-best reserve config / MASQUE without dropping user; hysteresis to avoid flapping. Respect ask-user (ask) vs plain Auto (switch). Effort M, risk medium — needs phone test.
4. **Leak self-test button** (IVPN/Eddie/Mullvad): exit IP+country, DNS resolver inside tunnel, IPv6 leak — plain pass/fail, no fake numbers. Effort S, risk low.
5. **Honest limits page per method** (Windscribe/VPN Gate/Riseup): what logs, caps, “circumvention ≠ anonymity”, VPN Gate logging disclosure. Effort S, risk none.
6. **Verifiable downloads** (Exclave/v2rayNG/Tor/Psiphon): publish signing-cert SHA-256 + per-file SHA-256 in release notes, same key forever; alternate delivery note (Telegram). Effort S, risk none.
7. **Quick Settings tile + widget toggle** (FlClash/Throne Android): connect/disconnect without opening app. Effort S–M, risk low.
8. **Settings backup/restore to local file** (FlClash/Throne): settings only, explicitly not config import. Effort S, risk low.
9. **Mark weak/insecure configs + park non-top** (Hiddify): badge plain/no-TLS configs, keep testing only top set (extends cap-20+reserve). Effort S, risk low.
10. **One-click problem report bundle** (Hiddify): log + route + error code in one shareable file — fixes copy-log pain better than clipboard. Effort S–M, risk low (scrub domains/IPs as route log does).
11. **Hostlist-only desync** (GoodbyeDPI/Zapret): ByeDPI tricks only for non-Iran/blocked destinations; Iran-direct/banking untouched. Effort M, risk medium.
12. **DNS hardening** (Clash fake-IP, dnscrypt, Intra): resolver racing, drop poisoned answers, custom DoH field, visible DNS-leak check; honest “DNS alone ≠ bypass”. Effort M, risk medium.

### (B) Later — valuable, bigger or needs care

- **Snowflake/WebTunnel/obfs4 as Tor PT fallback** (Tor/Orbot): best Iran PT record; bundle size/battery check first. Conjure watchlist only.
- **Windows privileged helper + isolated core** (Clash Verge Rev/Hiddify/Mullvad): TUN without admin GUI, GUI survives core crash. Big Windows rework.
- **Windows system-proxy/PAC fallback + proxy guard** (v2rayN/Throne): when TUN/admin denied, degrade instead of total failure; restore settings on crash. Note: system proxy ≠ SOCKS5 method; keep Farham's SOCKS5 exclusion.
- **Live connections/DNS view** (FlClash/Mihomo Party): which app/domain via tunnel vs direct; cheap via sing-box API on Windows, harder Android.
- **LAN sharing** (Hiddify): share tunnel to TV/console on same Wi-Fi; security UX needed.
- **Strategy tester presets** (DPITunnel/Zapret blockcheck/Geneva offline): race small desync preset list vs blocked endpoints, cache per network, strict time cap.
- **QUIC/UDP desync, hostlist-gated** (Zapret): breaks calls/games if global.
- **Windows WinDivert no-server mode** (GoodbyeDPI/Zapret winws): admin + signed driver + AV friction, conflicts TUN — optional mutually-exclusive mode only.
- **DAITA-lite padding** (Mullvad): opt-in strong mode only, off by default (battery/data).
- **Multihop UX formalization** (Mullvad/IVPN/Hiddify chain layers): Never/When-needed/Always wording over existing chain; extra-security (config→WARP exit) as second chain direction.
- **Rotating unlisted entry points** (Geph/Tor bridges/MahsaNG rotating configs): small-batch distribution, replace burned entries fast; needs server-side design.
- **Volunteer sharing opt-in** (Psiphon Conduit/Lantern Unbounded): powerful, abuse/safety/consent design — long-term.
- **Android TV support** (FlClash/Throne/Shadowsocks): only if Farham wants TV scope.
- **Protocol coverage audit** (NekoBox/Exclave/Throne): verify fetched-config parser for Hysteria2/TUIC/AnyTLS/ShadowTLS/Naive/mieru/XHTTP; add only with free permanent source + size/battery budget.
- **Signed beta channel / separate core updates** (v2rayN/Hiddify): test builds without disturbing stable; public releases still only with Farham's approval.

### (C) Reject — and why

- **Embedding Psiphon/Lantern/Geph/Riseup/Windscribe/Proton/Amnezia/Opera networks** — permission-gated; emails sent, no permission yet. Hiddify/MahsaNG embedding Psiphon does not change WallWeb's rule.
- **User config/subscription import, YAML/rule editing for end users** — Farham: free-only, no import; keep rules internal.
- **SOCKS5 method/exposure** — explicitly excluded by Farham.
- **Mesh as a method** (Tailscale/ZeroTier/Yggdrasil) — needs user's own exit device/account, no public foreign exit.
- **Lokinet core** — scarce exits, latency/battery, Tor already covers niche.
- **Paid-service integration** (Mullvad/IVPN/AirVPN servers) — paid-only, no permission; UX lessons only.
- **MITM root-CA SNI rewrite** (PowerTunnel) — trust liability, breaks pinning.
- **Geneva training on user network** — trips censor repeatedly, detectable; offline presets only.
- **Conjure now** — Tor: not production-ready.
- **Archived/stale codebases as models** (Nekoray, NekoBox Android, Shadowsocks Windows, PowerTunnel, DPITunnel v2 root) — maintenance risk.
- **Fake IP-risk/health numbers** — dropped ipin pursuit; honest pass/fail only.
- **iOS anything** — dropped by Farham.

## Bottom line

Closest analogues: **Hiddify** (one-tap free WARP/MASQUE + Iran rules + scanner), **Throne/FlClash** (sing-box/mihomo groups, live views, tile), **Lantern/Tor** (smart routing, Connection Assist, PTs), **MahsaNG** (Iran rotating configs, fragment/fake-SNI). WallWeb's differentiators to protect: MASQUE-first plain Auto, ask-user never auto-pick, country-grouped fetched configs with reserve, chain exit = config country, FA/EN chic one-page home, no account, no import.
