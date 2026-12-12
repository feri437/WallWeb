# WallCore originality audit

Farham's rule: WallCore must not be a copy of other cores.
Audit date: 2026-12-13.

## Verdict
No code was copied from Xray, sing-box, Hysteria, TUIC, Aether,
AmneziaWG, Nova, or any other core. `go.mod` has **zero external
dependencies** — only the Go standard library (BSD-3-Clause).
Every file in `wallcore/` and `cmd/` was written for WallWeb.

## What is generic public knowledge (not anyone's code)
- Multiplexing many streams on one connection (idea as old as
  HTTP/2, RFC 7540) — our wire format "W1" is our own: varint
  header, 2-bit priority class, rhythm padding.
- SOCKS5 local interface (RFC 1928) — standard interface so the
  app's Tun2Socks can feed it, like it feeds every core.
- TLS transport (RFC 8446), HMAC-SHA256 (RFC 2104) handshake.
- UDP-over-TCP encapsulation, padding, SNI rotation: techniques
  described in public censorship research (OONI, Citizen Lab),
  implemented here from scratch.

## What is uniquely WallCore
1. **Adaptive probing engine** (`adaptive.go`): strategy space
   (transport x port x SNI mode x fingerprint x fragmentation x
   padding x mux x UDP-over-TCP x DNS mode), diversity-preserving
   per-family learning, Thompson-style sampling scaled by real
   download speed, champion-per-network, hard probe budget,
   cooldown + fast fallback, TCP group always before UDP.
2. **Priority scheduling** inside the tunnel: interactive frames
   jump queued bulk frames.
3. **Rhythm padding**: burst-aware jittered top-up instead of a
   fixed size table (a fixed table is itself a fingerprint).
4. **Burned IP/SNI memory + diversity cap** in the ladder, and
   shutdown/whitelist detection with honest stop.
5. **Mutual HMAC nonce handshake** (`auth.go`) designed for
   WallCore exits; no secret crosses the wire.

## Names of other protocols in ladder.go
`KindRealityTCP`, `KindXHTTP`, `KindMASQUEh2`, `KindHysteria2UDP`
are only *labels* for methods the app already runs with their own
cores, so the ladder can order them. WallCore does not implement
or copy those protocols.

## Licenses
- WallCore code: AGPL-3.0 (same as the app).
- Dependencies: none. Go standard library: BSD-3-Clause.
- No third-party code, assets, or protocol implementations.
