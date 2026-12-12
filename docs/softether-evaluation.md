# SoftEther SSL-VPN on VPN Gate — evaluation (proto-softether)

Date: 2026-12-12. Base: cf3f2c3 (v0.7.14). No version bump, no APK.

## Verdict

Implemented as an original pure-Kotlin route
(`softether/SoftEtherRoute.kt`), mirroring the SSTP route's
architecture: own TUN, protect()ed TLS socket, probe-only
allowed-app TUN, HTTPS exit-country proof with byte counters in
the service probe, kill-switch placeholder restore after probe,
chosen-DNS-first policy, IPv6 reject, in-place next-server
recovery, FA/EN strings, diagnostics step.

Candidate `softether_vpngate` sits after OpenVPN and SSTP in the
VPN Gate, Foreign and Auto ladders. Country selection reuses the
existing VPN Gate country picker (`sessionVpnGateCountry`); the
probe filters the pool to that country and rejects an IR exit for
a foreign server, exactly like SSTP.

Assistant-tested: Kotlin compile, sim tests 502 PASS
(PACK/DHCP/framing mirrors + plumbing). NOT live-tested against a real VPN Gate
server: this VM's direct TCP egress is blocked (only an HTTP
proxy; a plain connect returns "Other TCP connections is turned
off"), so the hello/login/DHCP/exit proof needs Farham's phone.
That is the same evidence level SSTP shipped at.

## Why not the existing Android module

`hoang-rio/SoftEther-Android-Module` (Apache-2.0, last commit
2026-11-06, actively maintained; used by the GPL-3.0 VPN Gate
Connector app and by SoftSSTP) was evaluated first:

- License: module Apache-2.0, reusable in this AGPL-3.0 app with
  attribution. The Connector app's own GPL-3.0 code would also
  be combinable with AGPL-3.0 (GPLv3 §13 / AGPLv3 §13 permit the
  combination, AGPL terms govern the whole), but nothing from
  the app was needed or used.
- Shape: it is a full second VPN stack — its own
  `SoftEtherVpnService` (44 KB Kotlin), a 57 KB connection
  controller, a C core (~430 KB source: protocol, PACK, DHCP,
  packet handler, RUDP/NAT-T, AES wrapper) plus prebuilt OpenSSL
  static libs in-repo (arm64: libssl.a 2.1 MB + libcrypto.a
  10.6 MB). Its API is "start my service with a
  ConnectionConfig", not "give me a TUN fd / SOCKS port".
- Fit: WallWeb has one VpnService owning the TUN, kill-switch
  placeholder, probe-only TUNs, per-route stats and failover.
  Embedding a second service would fight all of that, add a
  native core + prebuilt OpenSSL supply chain, and grow the APK
  by roughly the OpenVPN core's size again — for a third wire
  shape on servers we already reach two other ways.
- The cloned module also failed this environment's
  execution-risk check, so it could not be built or copied here
  without explicit user approval regardless.

A compact original client (single TCP connection, no
compression, no UDP acceleration, no multi-connection) covers
the VPN Gate case at zero native size and reuses every existing
protection. Trade-off, stated plainly: no RUDP, so on networks
where TCP to the volunteer is throttled this route is only as
good as SSTP; its value is a different handshake/framing shape,
not a faster transport.

## Feed fields

`VpnGateFeed` rows carry hostname, IP, country, score/ping/speed
and the OpenVPN profile — no SoftEther port/hub/user fields.
That is enough: hub is the public `VPNGATE`, credentials are the
public `vpn`/`vpn` (hashed-password auth,
SHA1(SHA1(pw + UPPER(user)) + server_random)), and volunteers
forward one TCP port to the SoftEther listener, which
multiplexes OpenVPN/SSTP/SoftEther. Seed snapshot: 60 rows, 49
TCP profiles (14 on port 443, the rest forwarded ports such as
995/1236/1877), 11 UDP-only profiles. The probe therefore dials
the forwarded TCP port first, then 443, then 992, after the same
parallel reachability pre-check SSTP uses. UDP-only volunteers
are still tried on 443/992 (the listener may be forwarded even
when the profile is UDP).

## Protocol specifics implemented

- TLS (SNI = `<host>.opengw.net`), self-signed cert accepted +
  SHA-256 TOFU pin per host after the first successful lease,
  expiry checked, pin cleared with connection memory.
- `POST /vpnsvc/connect.cgi` duplex, PACK hello (20-byte server
  random), PACK login (hub, hashed password, protocol=TCP,
  max_connection=1, use_encrypt=1, use_compress=0,
  half_connection=0, udp_acceleration=0), PACK welcome.
  A welcome with compression on or encryption off is refused.
  Auth-shaped server errors (7/8/9/12) sink the host in ranking;
  transient errors do not.
- Data channel: uint32 block count, per block uint32 size +
  Ethernet frame (padded to 60), 0xFFFFFFFF keepalive blocks.
  Mid-message timeout = framing lost = session death; 60 s of
  receive silence despite keepalives = dead peer.
- DHCP inside the tunnel (discover/offer/request/ack, xid + MAC
  matched, lease renew at half-life, address change or NAK on
  renew kills the session for failover), gateway ARP, gratuitous
  ARP, ARP replies for our lease, gateway MAC learning.
- Locally-administered MAC derived from the host name (stable
  lease identity, no device identifier to the volunteer).
- Inbound filtering: only IPv4 addressed to our lease (or
  broadcast) enters the TUN; our own address as source is
  dropped; DHCP replies are consumed, never forwarded.
- TUN MTU 1400, lease address with DHCP prefix, default route,
  fd00::2/128 + ::/0 with IPv6 RST/ICMPv6 reject, chosen DNS
  first with volunteer DHCP DNS as labelled fallback.

## Phone-only checks (Farham)

1. VPN Gate location, pick a country (e.g. JP/US), connect:
   log should show `softether hello/welcome/dhcp lease/gateway
   resolved`, then `softether connected … exit=<country>` —
   exit must equal the picked country.
2. If OpenVPN/SSTP win first in ask-after-test mode, the
   SoftEther row must still show its own ping/exit.
3. Kill the session (airplane mode toggle): in-place recovery
   tries the next servers; traffic must not leak direct
   (kill-switch placeholder) while it does.
4. Speed sanity vs SSTP on the same country; battery over
   30 min (keepalive cadence 15 s send / 5 s read timeout).
5. A UDP-only volunteer country still connects via 443/992 or
   fails over cleanly without burning the whole budget.
