# yebekhe channel ideas — 2026-12-13

Source: https://t.me/yebekhe/4728 and surrounding posts (t.me/s/yebekhe).
Ideas only; no code copied. Permission-gated services not adopted.

## Useful, free/permanent, implementable in WallWeb

1. **MASQUE Repair / Fix It (CoreForge post)** — when WARP/MASQUE is
   blocked, one tap finds a healthy endpoint + SNI/name automatically,
   with Undo to restore the previous pair. Directly relevant: MASQUE
   must connect. WallWeb already scans endpoints; add explicit
   repair action + undo + saved known-good pair per operator.
2. **Exit Details + leak check (CoreForge)** — after connect show map,
   exit IP/location, IPv6 leak and DNS leak result in one sheet.
   WallWeb shows exit/ping; add IPv6 + DNS leak verdict.
3. **Resolver Scanner in background, results saved (CoreForge
   DNSForge)** — scan continues in background and persists. Apply to
   WARP endpoint scan / config real-ping: background, resumable,
   saved results, no restart from zero. (White DNS itself: user said
   leave it for now — do not add.)
4. **LAN Sharing (CoreForge)** — share the tunnel to LAN devices via
   local SOCKS/HTTP proxy; enabling it must not disconnect. Free,
   permanent, no server needed.
5. **Config management polish (CoreForge)** — Undo on every delete,
   duplicate config prompt (Skip / Add anyway), protect items from
   cleanup, list does not jump during test/select.
6. **TheFeed-style Telegram config source (LML VPN)** — extract
   configs from public Telegram channels (t.me/s/… pages) as an
   extra config source, then same country grouping / real ping /
   IP-risk pipeline, max 20 per country, RU/CN excluded.
   LML itself is GPL-3.0, 91 MB Android; ideas only, no code copy
   needed. Its Psiphon/Lantern embedding is permission-gated —
   WallWeb must not copy that; permission emails already pending.
7. **Fast server switching (TunRay)** — switch server/protocol
   without long disconnect; real test + auto-sort by speed;
   auto-reconnect after network change / sleep. Matches user's
   instant protocol-switch complaint.
8. **Predefined Iran routing ruleset (PattNG post)** — one-tap
   import of Iran ruleset so Aether configs work; stale rules after
   update broke configs for old installs. WallWeb: version the
   smart-routing ruleset and auto-migrate on update.
9. **Mahsang MASQUE claim** — channel says MASQUE connects better
   on Mahsang (Cloudflare-focused team) and PattNG; worth checking
   their public Aether parameters/SNI/opener choices against ours.
   Ideas/params only, no code copy without license check.
10. **VLESS mlkem + Vision without TLS (CoreForge)** — check if
    bundled Xray supports it; if yes, accept such configs in the
    catalog instead of dropping as unsupported.

## Already in WallWeb (no action)

Multi-engine chain, Tor Snowflake/obfs4/WebTunnel, Xray protocols,
WireGuard/MASQUE, IP scan, real-data ping (ForgePing equivalent),
per-site Iranian-direct routing, config management by country.

## Rejected / not adopted

- Psiphon / Lantern embedded (LML, CoreForge): permission-gated,
  no substantive permission yet.
- CoreForge DNSForge servers (DE/CH/FR StormDNS/MasterDnsVPN/Soar):
  someone else's servers, not free-permanent for WallWeb; White DNS
  explicitly left for now by user. Soar (Lantern, Apache-2.0,
  pre-release) still needs own authoritative-DNS server.
- Enzonic free VLESS node: Enzonic already rejected, do not retest.
- yebekhe paid volumetric/unlimited service, custom plans, pause
  subscription, referral: paid service, not applicable.
- silike iOS-on-Android, EasyCall: unrelated to VPN core.
- Tailscale: account-based, not a free permanent public method.
