# MSN-GUARD combined cores — feature-by-feature verdict (2026-12-13)

Source: mbm110/MSN-GUARD (AGPL-3.0), README at commit 0ecf4f9.
Farham asked to add its good combined-core features; his standing rule
still applies: only genuinely free + permanent methods, and
permission-gated services are not embedded without permission.
No MSN code was copied; ideas only.

## Eight connection methods

| MSN method | WallWeb verdict |
|---|---|
| WireGuard (WARP) | Already in app (Aether + AmneziaWG + endpoint scan). |
| MASQUE (WARP h3/h2) | Already in app (Aether 2.5, h2+h3, SNI per operator). |
| WoW (WARP-on-WARP) | Already in app (gool + gool-classic + mim MASQUE-in-MASQUE). |
| Lantern | NOT added: permission email sent 2026-12-12, no substantive reply yet. Embedding Lantern's network without permission is exactly the gated case. |
| Psiphon (+ CDN fronting, Psiphon over WARP) | NOT added: sponsor permission pending since 2026-12-12. Same gate. |
| Tor (direct, bridges, meek, Snowflake, Tor over WARP) | Already in app, and **Tor over WARP added in v1.0.10**: explicit Tor tries bridges first; on failure it raises the MASQUE/WARP hop (same first hop as the config chain) and dials Tor's guard through its SOCKS5 (`Socks5Proxy` in torrc, direct/no bridges — PT processes dial directly and would not ride the hop). Exit-country pinning and RU/CN exclusion still apply. Not used in the parallel Auto/location race, where MASQUE already races on the same Aether core/port. |
| Foxy (Firefox VPN) | NOT added: it rides Mozilla/Firefox VPN accounts and quota through a third-party client. Not a free permanent public method for WallWeb; earlier Firefox-VPN research reached the same verdict. |
| SHARD (public node pool, rotation, packet front, AnyTLS nodes) | Pool idea already in app as the configs section (country groups, real ping, IP risk, cap 20/country) plus TLS fragment (`fm=`, v1.0.7) and ByeDPI. AnyTLS not added: upstream anytls-go has **no LICENSE file** — MSN's own anytls README flags this as unresolved before public release. An MIT Rust implementation exists, but there is no proven anytls:// share in WallWeb's config sources yet; revisit only with source evidence. |

## DNS tunneling (11 methods)

StormDNS, MasterDNS, CottenDNS, Soar (+SSH), DNSTT (+SSH),
VayDNS (+SSH), NoizDNS (+SSH): every one needs a delegated domain
and a running server. MSN's work because they run/embed their own
infrastructure; using their servers without permission is not
legitimate, and WallWeb has no permanent free DNS-tunnel server.
Farham also dropped White DNS on 2026-12-13 («ولش کن فعلا»).
DNSTT is already in the app as a Tor pluggable-transport fallback.
National-network DNS (Shecan/Electro/Begzar/403.online) already
shipped in v0.7.53 with honest limits.

## Architecture / other features

- **Three TUN engines (BadVPN/lwIP, Hev, Zeptun):** hev-socks5-tunnel
  is MIT and legitimate, but WallWeb's own Tun2Socks carries DNS,
  kill-switch, per-app, stats and proof logic; swapping in a second
  engine now risks the phone-proven path for no proven gain.
  Future candidate only if the own forwarder becomes the bottleneck.
- **Endpoint discovery / scanner, MTU auto-select, identity vault,
  profiles, verified connection, exit-node choice:** endpoint scan,
  identity handling, verified-exit proof and gool country exits are
  already in app. MTU auto-scan would delay the instant connect
  Farham demands; named profiles are UI sugar, not a core.
- **Chained transports generally:** config chain (MASQUE -> config)
  already shipped; Tor over WARP (above) is the new legitimate
  combination. Psiphon/Lantern chains stay permission-gated.

## Result

One new combined-core route shipped (Tor over WARP, explicit-Tor
fallback). Everything else MSN combines is either already in
WallWeb or blocked by permission / server ownership / license.
Phone test needed: explicit Tor on a network where bridges fail,
and explicit Tor where bridges work (must stay direct and fast).
