# Protocols round 2 — 2026-12-12 (for v0.7.29)

Approved items from `vpn-app-research/protocol-candidates-2026-12-12-round2.md`
§1, §2, §6. Implemented in working tree; version bump/build by parent.
**Native core must be rebuilt before the APK build**
(`./tools-build-amneziawg.sh`) — new config keys
(`prove_mode`, `scan`, `inner_*`, `preshared_key`) are unknown to the
currently staged `libamneziawg.so`. Old AmneziaWG config is unchanged,
so a stale .so only breaks the new routes, not the existing one.

## 1. VPNBook WireGuard + Outline

Live check 2026-12-12: the WireGuard page
(https://www.vpnbook.com/freevpn/wireguard-vpn) says generation needs
"complete the check" and documents no API. Decision: **do not automate
or bypass the check**. Flow: user generates the 7-day config once in
the browser, pastes the `.conf` into the VPNBook section (clipboard
prefill), app stores it on-device only (`vpnbook-wg.json`, one per
host, max 10), shows days left, long-press deletes. Only the 10 known
VPNBook WG hosts are accepted (no general WG import). Connect tries
config port then UDP 443/123/80/25018, exit proof must match the
server country. Expired/no config skips fast with an honest reason;
renewal = generate + paste again.

Outline: ss:// keys (PL pl134/pl140, CA ca225) fetched from
https://www.vpnbook.com/freevpn/outline-vpn at connect time (cache
fallback, never bundled), run via Xray, exit must match key country.

VPNBook ladder: WireGuard → Outline → OpenVPN, country-filtered in
probes, explicit-only, same anonymous-operator warning.

## 2. WARP endpoint scan + WARP-in-WARP

Scan: candidate in the WARP ladder after AmneziaWG. Core handshake-
ranks up to 24 endpoints (900 ms each, 20 s cap, kilobytes), then
trace-proves the best; winner cached per network in Prefs (7 days)
and leads the next scan.

WARP-in-WARP: explicit "WARP ×2" card only (never Foreign/Auto —
foreign exit is possible, not guaranteed; IR exit gets its own
notice). Two device registrations (`amneziawg/` + `amneziawg2/`),
inner WG UDP bound inside the outer netstack (`nestedbind.go`),
outer scan-ranked, inner rotates, warp=on + country proof.

## 3. ByeDPI strategies

8 new NoDPI/SpoofDPI-family strategies in ciadpi form (fake SNI,
fake-TLS rand, tlsrec fragmentation, SNI split+disorder, OOB at SNI,
multi-fragment, low-TTL fake, drop-SACK); bundled list and
`byedpi-strategies.json` both 18, all pass the desync allowlist.
Probe now fair-share slices the budget so all 18 are auto-tested on
the user's network. Label unchanged: light mode, IP unchanged, no
foreign exit.

## Verification

- `go vet` + `go test` in `native/amneziawg` pass (incl. new
  config-mode tests).
- `tools/sim_test.py`: 778 PASS; 5 FAIL remain in concurrent-agent
  areas (65 deadline, 79/710 configs, 88 choice sheet, 89 locations
  `resources.` line 456) — not touched by this change.
- Phone verdict still needed: WG paste flow, Outline key parse from
  the live page HTML, nested handshake, scan ranking on Iran
  operators, ByeDPI new strategies.
