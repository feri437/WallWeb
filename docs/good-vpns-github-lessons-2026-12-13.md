# Good VPNs on GitHub — how they work, lessons for WallWeb
Date: 2026-12-13. Scope: study only, clean-room ideas. Apply filter:
**genuinely free + permanent**; no paid server, no account/card, no
permission-gated network embedded without permission (Psiphon, Lantern,
Geph, Amnezia service, Riseup/LEAP, URnetwork, Opera, Proton service).
Code copy only where license allows and notice is kept; otherwise idea only.
WallWeb is AGPL-3.0, Android, Persian/English, lightweight, one-page home.

## 1. sing-box / Hiddify / NekoBox / v2rayNG — the selector model
How they work: one core owns TUN + DNS + routing rules; every server is an
"outbound"; `selector` = manual pick, `urltest` = periodic real-request
probe group that auto-picks lowest latency (with tolerance so noise does
not flap); `detour` chains one outbound through another; rules are
first-match ordered (sniff → DNS hijack → block → LAN/direct → per-app →
geo → default). Hiddify adds: one-tap auto server choice, region rules
(Iran/China/Russia), per-app routing, LAN sharing, subscription auto-update.
v2rayNG adds: per-app proxy, routing modes (bypass LAN/mainland), real
delay test through the proxy, own-package exclusion so app traffic never
loops into its own TUN.
Lessons for WallWeb:
- Keep ONE selector abstraction for all methods (config, MASQUE, Gate,
  Tor, ByeDPI) — already partly there; finish it so switching is a
  selector change, not a teardown (make-before-break, see TunRay note in
  yebekhe doc).
- urltest with tolerance + hysteresis: switch only if challenger beats
  current by a margin in 2 rounds; dead current switches immediately.
  Never flap on noise; never keep a dead node until interval ends.
- Rule order is product logic: write it down, test it, show it in log.
  DNS hijack before routing; Iranian sites direct only on nearest routes.
- App-own traffic (catalog fetch, IP-risk, presence) must never silently
  fall back direct while user thinks VPN is on; log route of every fetch.

## 2. Xray-core — REALITY / Vision / XHTTP / finalmask
How it works: VLESS+REALITY borrows a real site's TLS handshake, so active
probing sees a genuine site; Vision removes TLS-in-TLS size/timing shape;
XHTTP splits up/down streams, xmux + xPadding hide shape, works through
CDN; finalmask layers fragment/noise over the first bytes. TCP/443 first
in Iran; UDP/QUIC dies first under filtering.
Lessons: rank configs Reality+Vision TCP/443 `fp=chrome` first, XHTTP
second, Hysteria2/UDP last (already policy — keep); anti-DPI fragment
preset only for Cloudflare configs and only after plain proof fails;
verify core actually parses a mask before shipping it (stock Xray rejects
some PattNG per-segment lengths); burnt SNI/IP memory per operator.

## 3. Amnezia / AmneziaWG — obfuscate the fingerprint, keep crypto
How it works: client deploys own server (SSH → Docker containers);
protocols OpenVPN/WireGuard/IKEv2 + masking (Cloak, Shadowsocks wrap,
AmneziaWG, Xray); split tunnel by site/app; strict kill switch boots
blocked. AmneziaWG keeps WireGuard crypto, changes framing: dynamic
headers H1–H4, padding S1–S4, junk packets Jc/Jmin/Jmax, signature
packets I1–I5 mimicking QUIC/DNS/SIP; 3.1 adds header protection,
content padding, randomized timers/trailers. Mismatched params = silent
drop, no error.
Lessons: AmneziaWG must be 3.1 params, not 2.0 (already policy); junk
count small (3–7) on mobile or connect slows; when AWG fails, log
"silent drop = param mismatch or UDP blocked" instead of generic fail;
strict kill-switch state must survive reboot/process death.

## 4. Outline — simple key, prefix disguise, dynamic keys
How it works: Shadowsocks server + access key (ss://); no handshake
header to fingerprint; server never replies to undecryptable data
(active-probing defence) and drops replays; prefix = first salt bytes
imitate HTTP/TLS/SSH on matching port (≤16 bytes); dynamic key
(ssconf://) fetches config each connect so operator can rotate
IP/port/prefix without reissuing keys; SS-over-WebSocket behind TLS.
Lessons: accept ss:// + prefix in catalog; treat every public config as
bearer secret (never log it); rotation beats protocol cleverness —
catalog refresh + dead-node memory is the same idea; prefix/port must
match the imitated protocol or it fingerprints worse.

## 5. Hysteria2 — QUIC speed, Salamander, port hopping
How it works: QUIC/HTTP3 mimicry, aggressive congestion control for lossy
links, Salamander scrambles packets to random-looking UDP (password must
match both ends), Gecko fragments handshake; port hopping rotates UDP
ports in a range.
Lessons: Hy2 is a bonus when UDP lives, never the Auto backbone in Iran;
parse `mport`/port ranges and obfs-password correctly or config silently
times out; probe UDP first, skip Hy2 fast when UDP is dead, retest later.

## 6. Tor — pluggable transports, no permanent winner
How it works: WebTunnel wraps Tor in HTTPS/WebSocket-like traffic;
obfs4 = random bytes + active-probing resistance; Snowflake = ephemeral
WebRTC volunteer proxies via broker; meek = fronted HTTPS. Bridges are
unlisted entry points; transports get fingerprinted and must evolve.
Lessons (already in app, keep order): WebTunnel → fresh obfs4 →
Snowflake in calm only; fetch fresh bridges (Moat), cache with age,
never hardcode a bridge list as permanent; exit country proof accepts
Tor `loc=T1` with real IP; do not pin exit country (measurably slower).

## 7. Psiphon / Lantern / Geph — tactics, not embedding
How they work: Psiphon = SSH tunnel + obfuscation layers (random-looking,
protocol mimicry, traffic shaping, indirect intermediaries), many
concurrent attempts with different techniques, server lists out-of-band,
remote "tactics" retune client. Lantern = smart routing (only blocked/
unencrypted via tunnel, rest direct) + full-tunnel option. Geph5 =
broker/bridge/exit tiers, recursive obfuscated transport stacks,
blind-signature credentials, fast session restart instead of hot-swap.
Lessons (ideas only — embedding needs permission, pending):
- Concurrent diverse attempts, first proven wins (WallWeb proof race —
  extend from configs to methods).
- Remote tactics equivalent: signed, versioned strategy presets
  (SNI per operator, ByeDPI order, MASQUE endpoints) updatable without
  app release; verify signature, cache last-good, never brick offline.
- Smart routing honesty: if only some traffic is tunneled, UI must say
  so; never show "Connected" for a partial route.
- Fast restart > complex hot-swap when session breaks; but user-facing
  protocol switch must still be instant (make-before-break).

## 8. Mullvad / IVPN / Proton — privacy engineering (paid servers: lessons only)
How they work: WireGuard-first, multihop, obfuscation bridges
(Shadowsocks, UDP-over-TCP, QUIC, Stealth TLS wrap), DAITA padding vs
traffic analysis, encrypted DNS, granular kill switch, open-source
clients, audits, reproducible builds, no-email account numbers.
Lessons: padding/cover traffic is battery-expensive — offer only as
opt-in "stealth" on MASQUE/config, never default; multihop = chain
already in app (Aether first, config through it, exit = config country);
reproducible release + SHA-256 + signing fingerprint published (done
for 0.7.63 — keep every release); leak sheet (exit IP/country, DNS,
IPv6) in one tap; minimal permissions, no analytics.

## 9. ByeDPI / zapret / GoodbyeDPI — desync without a server
How it works: local proxy only, no remote server, exit IP unchanged;
split/disorder/fake/OOB/TTL tricks make DPI and server read first
packets differently; only connection start is touched, so battery cost
is tiny; strategy that works is operator-specific.
Lessons (in app): per-operator learned strategy + diversity learning
(Nova idea adopted); partial winner (YouTube ok, Telegram IP-blocked)
must be reported as partial, not success; ByeDPI never counts as
foreign exit; strategy picker tests many, shows %, saves winner.

## 10. WireGuard / OpenVPN — boring, auditable base
How they work: WireGuard = small codebase, Noise handshake, roaming,
silent when idle; OpenVPN = mature, TCP/443 fallback, cert auth.
Lessons: keep both as volunteer-server transports (VPN Gate/VPNBook);
cert hostname verification never disabled to "fix" connect; reconnect
loops capped with backoff or battery dies; protect() failure on some
OEMs must log and proceed, not abort (learned on Xiaomi).

## Apply list for WallWeb 1.0 (free + permanent, priority order)
1. Instant switching: make-before-break selector swap for protocol and
   config; proof on spare port, atomic swap, old session closed after.
   Acceptance: switch while connected, no TUN teardown, <1s perceived.
2. urltest discipline: tolerance + 2-round hysteresis + instant failover
   on dead current; lowest IP-risk wins in Choose-a-location (already
   ordered), ping only ties.
3. Signed strategy presets (tactics): per-operator MASQUE SNI, ByeDPI
   order, endpoint hints; offline last-good; version shown in log.
4. Catalog acceptance: ss:// prefix, masque://, ShadowTLS/AnyTLS if
   core supports; Hy2 mport/obfs parse; fingerprint dedupe; PSG/Simorgh
   sources (yebekhe doc). Cap 20/country, min 5 best-effort, RU/CN out.
5. Exit Details leak sheet: exit IP/country, IP risk + source, DNS
   resolver, IPv6 leak, operator; one real ping value everywhere.
6. MASQUE Repair: one button finds working endpoint+SNI, Undo restores.
7. LAN sharing toggle without dropping tunnel; per-app split tunnel on
   every TUN (already ordered — verify each method).
8. Release discipline: universal + arm64 + armeabi-v7a APKs, same
   signing key forever, SHA-256 + fingerprint in every GitHub release,
   Scan app once per public build. No Play Protect bypass.
9. Fetch-route honesty: every app-own request logs via-tunnel/direct;
   no silent direct fallback for catalog/risk/update while connected.

## Rejected / not free-permanent
Embedding Psiphon/Lantern/Geph/Amnezia-service/Riseup/URnetwork/Opera/
Proton without permission; paid Mullvad/IVPN/Proton/Nym servers;
TunRay code (PolyForm Shield noncompete); CoreForge/Mahsang closed
parts and donated-config servers; White DNS public servers (user: leave
for now); domain fronting on third-party CDNs without owner consent;
any "free" server list that is one operator's private infra.

Sources (checked 2026-12-13): github.com/hiddify/hiddify-app,
github.com/amnezia-vpn/amnezia-client, docs.amnezia.org AmneziaWG,
developer.getoutline.org prefixing, HyNetworks hysteria-website,
github.com/geph-official/geph5, byedpi.io, Tor pluggable transports
docs, Mullvad/IVPN/Proton open-source client pages. Full URLs in
research notes of this session; ideas reimplemented clean-room.

## 1.0 status (2026-12-13)
Applied: instant protocol/config switching (gate, token stops,
per-generation cancel, no teardown wait); PSG-lite + Simorgh-fast
sources; universal+arm64+arm32 APK splits, same signing key.
Deferred (not blockers): signed tactics presets, ss prefix/masque:///
ShadowTLS catalog acceptance, Exit Details sheet, MASQUE Repair,
LAN sharing, urltest hysteresis beyond current learning.
