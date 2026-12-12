# AmneziaWG protocol 3.1 — status (2026-12-12, part C)

## Binary source: already 3.1, no upgrade needed

- `native/amneziawg/go.mod` requires
  `github.com/amnezia-vpn/amneziawg-go/v3 v3.1.20261116`.
- `tools-build-amneziawg.sh` pins commit
  `1015ffbe5c7c17b1911521bdd9c8f63b8bfc5c11`
  (`git describe`: `v3.1.20261116-2-g1015ffb`).
- So the shipped core already speaks protocol 3.1; what
  was missing was using its parameters. ACTIONABLE
  rank 5's "upgrade to 3.1" is done at the source level.
  The native binary must still be rebuilt
  (`./tools-build-amneziawg.sh`) before the next APK so
  the new UAPI lines below reach the phone.

## Implemented now: client-side 3.1 params

The peer is stock Cloudflare WARP (or stock VPNBook
WireGuard), so only parameters upstream labels
**client-side** can run. Added in
`native/amneziawg/config.go` (`peerUapi` +
`peerResetUapi`), on top of the existing per-install
Jc/Jmin/Jmax junk packets and the S1/S2=0, H1..H4=1..4
stock pins:

| Param | Value | Why safe vs stock peer |
|---|---|---|
| `content_padding_addition` | `8-32` | Random zero bytes inside the encrypted transport payload; WireGuard receivers use the IP total length and ignore trailing padding (stock WG already pads to 16). Packet sizes stop being an exact fingerprint. Core bounds it by the UDP window, never fragments. |
| `rekey_after_time` | `105-135` | Client timer only; handshake timing stops ticking at the stock 120 s. |
| `keepalive_timeout` | `8-12` | Client timer only (stock 10 s). |
| `persistent_keepalive_interval` | `22-28` | Range form (3.1); same ~25 s NAT/battery cadence, no fixed interval. |

Evidence: `go test ./...` in `native/amneziawg` passes,
including `TestUapiAcceptedByDevice`, which feeds the
generated UAPI into a real vendored amneziawg-go device
(`IpcSet`) and checks the four params round-trip via
`IpcGet`, plus the endpoint-reset UAPI. A string test
also asserts no server-side param ever appears.
Phone proof against a real WARP endpoint is still owed
(assistant test ≠ phone verdict).

## Deferred, with evidence

Upstream README (`third_party/amneziawg-go/README.md`)
labels these **server-side** — both ends must agree, so
they cannot run against stock WARP/VPNBook and would
break the handshake if sent:

- `S3`/`S4` padding (cookie/transport message padding)
- `H1`..`H4` header ranges (non-stock message types)
- `HeaderProtectionKey` (also requires S1–S4 ≥ 12)
- `RandomTrailers` ("set it on both sides"; handshake
  trailers are only accepted by a peer with it enabled)

Also deferred by choice:

- `I1`–`I5` signature packets: client-side, but a fixed
  signature shipped to every install becomes its own
  fingerprint. Needs a per-install generated profile
  (like Jc/Jmin/Jmax) plus a phone test against WARP
  endpoint behaviour before enabling.
- `DisableCookies`: client-side, but this node is the
  initiator and rarely answers initiations; it removes
  under-load/cookie protection for no measured gain here.

Revisit the server-side set only if WallWeb gains a
peer it controls (own AmneziaWG server) or a free
permanent AWG 3.1 server with permission to use it.
Amnezia's own service/network still needs their written
permission (rank 8) — this work is protocol-only against
WARP/VPNBook, no Amnezia service involved.
