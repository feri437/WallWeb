# Zero-to-hundred audit — 2026-12-13 (after v1.0.4, fixed in v1.0.5)

Four parallel deep audits: UI/startup/navigation, connection engine/cores,
configs/IP-risk/update/settings, and comparison vs open-source GitHub clients
(sing-box/Hiddify/v2rayNG/NekoBox/Amnezia/Outline/MahsaNG/PattNG/usque).
Static audit; phone verdict still required.

## Fixed in v1.0.5 (code 98)

### Speed — connect in seconds, not tens of seconds
- Ping measurement no longer blocks CONNECTED: Tor post-proof median
  12s → 800ms cap; Aether/config/direct-TUN median 2.5s → 800ms on the
  connect path (ask-after-test and monitor keep full measure).
- Target-country race grace 8s → ≤1s, only when winner risk unknown;
  invalid-exit "success" no longer cuts off the other racer.
- Explicit Config/Chain + country now gets the parallel proof race
  (was sequential; race keyed off targetCountry only).
- Chain DNS: `dns-out` → chain hop in main Xray builder (was circular
  through the not-yet-established config outbound).
- ByeDPI: no synchronous strategy refresh on connect path; initial Auto
  probe capped 10s unless learned champion.
- MASQUE validated-but-exit-unread: ~6s proof window then fresh-gateway
  restart (was burning the whole slice).

### UI / navigation
- Home protocol row always opens Protocols, never the country picker.
- Protocols chain/config card tap selects only; country picker only from
  explicit location badge/button; dismissing picker changes nothing.
- Double-tap guards: country picker + tab show dedupe.
- Diagnostics: tapping highlighted origin tab closes diagnostics.
- Config tap no longer rewrites the location pin (targetCountry).
- Suggestion chip one-shot guard.
- Map: card centered, no IR pin overlap, RU/CN hubs removed.
- Protocols/Settings scroll retained across tab switches.

### Configs / IP risk / update / privacy
- IP risk: exact site score preserved on transient failure (no wipe),
  source + fetch time recorded and shown in label, missing flags =
  Unknown (never fabricated Residential/Native), no age-laundering.
- UpdateChecker: explicit arch token disqualifies other arches even if
  name says "universal"; aarch64/armv7 aliases; primary ABI →
  universal → secondary; download URL restricted to feri437/WallWeb.
- DiagLog redaction: any key containing token/secret/auth/key/cookie/
  psk/ssid (access_token, client_secret, X-Api-Key…) in JSON/bare/
  header/query forms; SSID/cookie/auth headers to end of line.
- Presence: identifier rotates daily (count exact within a day,
  unlinkable across days); default stays on per user order.
- Split tunnel ONLY with no installed picks blocks connect instead of
  silently becoming ALL; settings text corrected FA/EN.

## Found, not yet fixed (next rounds, honest list)

Engine: race loser cancellation can stall winner (Tor blocking probe,
structured concurrency joins losers) and orphan loser cores; kill-switch
leak window during Gate route-TUN probes; failover doesn't rebuild dead
TUN reader; establishTun leaks previous forwarder/fd; config race wave
waits for dead rows then re-proves winner (early-exit not done); config
front-loaded risk-fill/catalog wait; MASQUE foreign is random-exit hunt
(no core --exit-loc), wrong-exit gateways not negative-cached; ladder
budgets tens of seconds, learned-best exempt; chain hop sequential
h2→h3→WG, silent direct fallback; Tor single-transport budget, unknown
exit gap without GeoIP; Gate feed/risk repeated per method; VPNBook
fetches eat budgets; winner-restart validation weaker than proof;
stale activeConfig after losing probe; monitor blackhole detection
36–66s, screen-off skip; split/smart-routing mid-session flips;
same-intent dedupe ignores settings changes.

Configs: median real-ping doesn't validate exit country (wrong/RU/CN
exit can rank); min-5-per-country only logged, not backfilled;
hint-grouped rows can displace verified in 20-cap; reserve memory-only
(lost on restart); cleanliness % is derived (100−risk), labelled risk
is exact; decimal scores truncated; refresh not strictly manual
(connect-triggered refresh/enrichment exceptions).

UI: home can clip bottom cards on short screen + large font; rotation
full recreate, sheets/search lost; Protocols live-sync scroll jumps;
target-country picker builds 80 rows synchronously per keystroke;
globe redraws/allocates per draw; FA Latin digits/units in places;
accessibility roles/selected announcements incomplete.

## vs GitHub clients — real gaps (free/permanent, clean-room)

WallWeb already has more methods than any single comparator. Gaps:
1. Link-field fidelity: fm= (TCP finalmask), cs=/cipherSuites, ech=,
   pqv= silently dropped for VLESS/Trojan/VMess — exactly the anti-DPI
   fields Iranian configs carry (PattNG/MahsaNG). Emit only shapes
   bundled Xray accepts; unsupported → explicit hint.
2. Protocol acceptance: TUIC/ShadowTLS/AnyTLS/Naive/SSH/masque://
   dropped at parse (sing-box/NekoBox accept). Count dropped first,
   then decide sing-box sidecar vs Xray subset.
3. Outline prefix= + ssconf:// not parsed.
4. urltest hysteresis/tolerance, dead-node instant failover.
5. LAN sharing + proxy-only mode (opt-in, auth, off by default).
6. Custom domain/CIDR rules + versioned Iran rule-sets.
7. IPv6 through tunnel where proven + Happy Eyeballs endpoint race.
8. Exit Details leak sheet; MASQUE Repair+Undo; signed per-operator
   strategy presets with offline last-good.
9. Profiles/scenes, pin config, settings export (redacted).
10. User import (clipboard/QR/subscription) — needs Farham's decision;
    conflicts with free-only scope, do not add silently.
Excluded: Psiphon/Lantern/Proton embedding without permission, TunRay
code, Hiddify/MahsaNG code copying, paid/self-host servers, MITM CA.
