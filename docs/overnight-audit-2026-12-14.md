# Overnight audit 2026-12-14 (Farham sleeping, 4 independent reviewers)

Reviewers: cores/protocols, UI all sections, configs/chain/selection,
settings/diagnostics/security. Base v1.0.17 code110 cdc2955.

## Fixed v1.0.18 code111 (2267ec0) — log copy + UI
- Log copy root causes: 60KB EXTRA_IS_SENSITIVE clip hidden from
  keyboard clipboard history (Android13/MIUI), unconditional success
  toast with no read-back, warning-dialog silent guard, view-scoped
  IO cancelled on leaving, no feedback, nested ScrollView trap with
  Copy/Share/Clear below the 320dp log.
- Fix: one-tap copy/share, buttons above log card, NestedScrollView,
  instant "Copying…" feedback, diagScope, plain (redacted) clip,
  clipboard read-back verification, 16KB-tail retry with honest
  shortened toast. Settings error-log copy/share: cap before redact,
  IO, verified copy. Bounded redaction regexes + username redaction.
- Configs ping labels: rowsKey includes pinging/firstRealPingActive,
  sameItemContents includes timestamps (TCP label stuck / measuring stuck).
- Operator: validated Wi-Fi/Ethernet beats data-SIM cellular bonus
  (Home showed SamanTel on modem Wi-Fi).
- Widget minHeight 150->170dp; probe button 44->48dp.

## Fixed v1.0.19 code112 (5c79d73) — connection/selection
- MASQUE priority: grace 10s->20s for config/Tor winner, ends as
  soon as MASQUE verdict arrives failed (no holding proven config).
- Ask-user / picked-country: exempt from instant priorityCaps;
  race budgets MASQUE 60s, config 90s, Tor 90s (was 30/30/45 false fails).
- Explicit chain never substituted: no 10-min hop-dead direct skip,
  no WireGuard hop, no mid-try direct flip (hop rebuilt), honest
  chain-hop failure.
- Chain proof wave reserves 4/16 slots for kept-for-chain
  (direct real-delay failed) configs.
- SamanTel (MVNO on MCI) MASQUE SNI grok.com first.
- Aether lastconn gateway cache keyed by network/operator.
- Race loser Xray token captured before stop thread.

## Fixed v1.0.20 code113 (d78825e) — catalog/nav/update
- Refresh carries fresh direct-failed verdict from chain reserve
  (was resurrecting into direct catalog, dropping from chain pool).
- All-direct-fail publish keeps/merges chain reserve; chain-only
  catalog persists to disk (was wiped + pre-ping catalog resurrected).
- Pinned-country chain admits hint-grouped TCP-dead rows; exit
  proof enforces country exactly.
- Auto real-delay freshness 10min -> 6h (data/battery).
- Nav transitions forced past double-tap guard (state desync).
- Update checker arch aliases arm64v8a/armv8/armv7a.

Sim ALL PASS each round; Kotlin compile each round; v1.0.20 full
assembleRelease BUILD SUCCESSFUL, 3 APKs in dist/.

## Remaining findings (not fixed overnight, ranked)
1. Tor-over-WARP fallback only for explicit Tor; ask/target/Auto
   Tor gets direct bridges only (45-90s). Add sequential phase.
2. AmneziaWG/WARP-scan/WARP-in-WARP ignore target country
   (succeed by luck or burn budget); hunt endpoints or declare
   combo unsupported up front.
3. Ask-mode probing routes all app traffic through unproven VPN
   Gate volunteers (kill-switch probe TUNs); disclose / probe last.
4. UDP ASSOCIATE failure silent hang (no ICMP unreachable, no
   negative cache) — QUIC/calls wait out timeouts.
5. Screen-off blackhole detection 4-10 min.
6. Best-20-by-real-ping not exact: reserve head never real-pinged
   to displace slow kept rows; endpoint dedupe can drop country
   below min5; pinned rows outside cap.
7. Chain/direct winner proof trace-only: throttled ~0KB/s config
   can win; winner volume sample + failover proposed.
8. Catalog: direct reserve not persisted; per-source cache
   fallback no age limit, savedAtMs freshness overstated;
   chain reserve first-come cap, unknown bucket shared, direct
   reserve not offered to chain.
9. RU/CN name-flag pre-filter drops verified-elsewhere configs.
10. Backup import consent counts-only (presence/DNS/split/location
    can change silently); export includes split package list.
11. Leak/speed retained results stale after session change.
12. Release chain can publish arch APK as universal
    (prepare_github_release + release_verify ABI check).
13. Home tier floor clips bottom on short/split-screen heights.
14. Configs sticky continent header tap-through; rotation kills
    dialogs; FA digits inconsistent in chips/settings.
15. Presence "Online" counts Home-visible installs; Shecan/Electro
    labels lack plain-DNS/query-visibility honesty suffix.
16. Widget system-theme/ping-expiry staleness.

Known residuals unchanged: local SOCKS unauthenticated, ipin.io
numeric risk unknown without official API, permission-gated
services absent, Play Protect sideload prompt.
Phone test still required for all of the above (assistant PASS != phone).
