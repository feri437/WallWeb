# Configs per location — measure + fix, 2026-12-12

Farham: «لوکیشنا هم کانفیگاشون خیلی کمه» (locations have too few
configs; JP had 1 in the old 400 cache). Measured live from the VM
2026-12-12 ~14:42 Tehran by fetching every source and simulating
the app merge in Python (parser approximation: same link extraction,
protocol/security/ss-cipher gates; usable counts marked `~` — the
app's Xray-v26 validator is stricter, so phone counts will differ
somewhat). Flag-emoji in the config name is only a *hint*; real
grouping is by resolved-IP country. ~3/4 of configs carry no flag,
so hint distribution understates real country coverage — but it is
the only signal merge can use, and alive-filtering cuts every
country further, which is why locations felt empty.

## Diagnosis (before)

Two bottlenecks, cap was only one:

1. **Per-source sample caps discarded most usable configs before
   merge**: morpheusadam-iran 2748 usable → sampled 700,
   morpheusadam-best 1528 → 500, Alirewa-all 1695 → 700.
2. **Merge cap 1500 + round-robin-by-source + uncapped pass 2**:
   no-flag/US volume crowded rare countries out.

Before (8 sources, cap 1500, host≤4, hint≤90): fetch 2,000,733 B,
sampled input 3011, deduped 2769, kept 1500, hosts 1315,
**32 hint countries, per-country min 1 / median 3 / max 90 (US)**.
JP 23, KR 1, SG 9, HK 6, TW 0, IN 0, AU 0 — before alive filtering.

## Fix (v0.7.19, ConfigSources.kt + ConfigChecker.kt)

- **Cap 1500 → 3000**; sample caps raised (iran 700→1000,
  best 500→700, Alirewa-all 700→1000, verified 700→900).
- **4 new sources** (live-verified below): mahdibland (Asia-strong:
  JP/SG/HK hints 100/154/118, tier-sampled 900 of 4077 usable),
  free18 (RU/PL/SC), 4n0nymou3 (JP 36, hysteria2), V2RayRoot
  (vless, DE/CA/SG). Total 12 sources.
- **Tier merge + tier sampling**: tier 0 rare-flag (≤40 in pool),
  tier 1 common-flag (hint-capped 60/country pass 1, so JP/SG/HK
  reach 60 but US cannot exceed it), tier 2 no-flag bulk, tier 3
  IR-flag last (never a foreign exit). Global order = (tier,
  per-source diverseRank index); passes widen caps host/hint
  3/60 → 4/120 → uncapped fill. Sampling uses the same tiers, so
  a huge bundle's cap keeps its rare-country configs.
- **Alive-check efficiency** (ConfigChecker): TCP ping deduped per
  ip:port endpoint (owner thread pings, sharers wait), parallel
  24→48, host-resolve pool 16→32. Progressive publish unchanged.
- **Cache version bumped** `v3-cap3000-src12-tiermerge`: phone
  refreshes once automatically; load-once + manual-refresh rules
  untouched.

After (simulated merge on fetched data): fetch 3,424,864 B
(~3.4 MB per manual refresh, was ~2.0 MB), sampled input 5704,
deduped 4887, kept 3000, hosts 2556, endpoints 2647,
**71 hint countries, per-country min 1 / median 6 / max 60**.
JP 60, KR 52, SG 60, HK 60, TW 17, IN 20, CA 49, AU 18, US 60
(capped, no longer crowding). Kept per source: Alirewa-all 677,
morpheusadam-best 544, 0xRadikal-verified 446, morpheusadam 407,
mahdibland 214, V2RayRoot 154, free18 151, lagzian 122,
4n0nymou3 100, Alirewa 97, 0xRadikal 49, Mahdi0024 39.
JP-flag TCP probe from VM: 37/37 reachable in an earlier sim cut
(CF-fronted IPs accept TCP regardless — not an alive guarantee;
phone real-ping is the verdict).

Data cost per manual refresh (estimate): fetch ~3.4 MB +
TCP checks ~2647 endpoints × ~100 B ≈ 0.3 MB + country batch
(ip-api 100 IPs/call; alive-first) + DoH resolves. First load /
manual refresh only; cache + load-once unchanged.

## Source-by-source live check (final audit checklist)

Re-fetched 2026-12-12 ~14:44 Tehran, raw.githubusercontent.com.
All 12 PASS (HTTP 200, parseable, non-empty usable):

| source | HTTP | bytes | parsed | usable~ | hosts (usable) | hint countries | verdict |
|---|---|---|---|---|---|---|---|
| 0xRadikal top100 | 200 | 26,399 | 100 | 100 | 65 | 2 | PASS |
| Alirewa sub1 | 200 | 32,132 | 100 | 100 | 94 | 0 | PASS |
| morpheusadam iran | 200 | 762,071 | 2796 | 2748 | 2585 | 53 | PASS (sample 1000) |
| morpheusadam-best | 200 | 273,880 | 2000 | 1528 | 1473 | 12 | PASS (sample 700) |
| Alirewa-all config | 200 | 560,616 | 1987 | 1695 | 1498 | 44 | PASS (sample 1000) |
| Mahdi0024 proxies | 200 | 19,764 | 60 | 60 | 40 | 7 | PASS |
| lagzian subscription-all | 200 | 38,100 | 176 | 152 | 151 | 24 | PASS |
| 0xRadikal-verified | 200 | 283,069 | 818 | 778 | 498 | 15 | PASS (sample 900) |
| mahdibland sub_merge | 200 | 1,143,526 | 4389 | 4077 | 2348 | 59 | PASS NEW (sample 900) |
| free18 v.txt | 200 | 114,797 | 301 | 301 | 270 | 31 | PASS NEW |
| 4n0nymou3 proxy_configs | 200 | 94,375 | 397 | 397 | 347 | 34 | PASS NEW |
| V2RayRoot vless | 200 | 71,433 | 263 | 217 | 147 | 20 | PASS NEW |

Note: bodies rotate (0xRadikal was 31,101 B / 99 usable an hour
earlier) — counts are a snapshot, not a guarantee.

Candidates probed live and REJECTED (do not re-add without
re-checking): roosterkid/openproxylist V2RAY_RAW (200, 18,568 B,
122 usable but only 10 novel after dedupe — near-total overlap);
mahdibland Eternity (200, 42,592 B, 17 novel); MatinGhanbari
all_sub (200, 1,244,286 B, 3822 usable, US/IR-heavy — 1.2 MB for
US volume we cap anyway); Surfboardv2ray converted (200,
1,443,685 B, US/CA/DE-heavy); Au1rxx v2ray-base64 (200, 519,556 B,
1666 usable, zero flag hints); ermaozi (200, 12,147 B, 51 usable,
US-heavy — viable cheap backup if a source dies); pawdroid
(200, 1520 B, 6 configs — too small); barry-far, Epodonios,
yebekhe, aiboboxx, mfuu, Sakha1370, coldwater-10, Argh94,
niREvil, hamedp-71, itsyebekhe paths probed = 404.

Licenses/operators: 0xRadikal + morpheusadam MIT (prior research);
the rest unknown — same volunteer-aggregator class as existing
sources, fetched at runtime, never bundled, validated in-app;
existing UI operator-unknown warning covers them. Strings footer
must be synced by design agent (see report).

## Country-grouping checklist (final audit)

- [x] Merge keeps rare countries first (tier 0) — sim: 71 hint
  countries kept vs 32 before; median 6 vs 3.
- [x] US/common countries hint-capped (60 pass 1) — sim max = 60.
- [x] Per-host cap 3 (pass 1) — sim 2556 hosts / 3000 configs.
- [x] IR-flag deprioritized to last tier; picker already excludes
  IR-country rows (ConfigCatalog.countryGroups).
- [x] Sampling keeps rare-flag configs from huge bundles
  (sampleRank tiers) instead of head-only.
- [x] Cache-version bump forces one phone refresh to the new
  catalog; manual-refresh + load-once unchanged.
- [x] Alive check bounded + endpoint-deduped + 48-parallel;
  progressive publish, deadline-unchecked rows stay honest.
- [ ] PHONE VERIFY (Farham): after update, one auto-refresh;
  locations list shows JP/KR/SG/HK with real counts, alive counts
  per country, load time + data use acceptable. Assistant sim is
  NOT the verdict — alive/real-ping from Iran decides.
- [ ] KNOWN GAP (out of this workstream's files): IpInfo
  MAX_FALLBACK_IPS = 1600 — at cap 3000 the RIPE-fallback stage
  may truncate unknown-country IPs past 1600 (primary ip-api
  batch is uncapped, alive-first). Parent/design to raise to
  ~3200 in IpInfo.kt if phone log shows country truncation.
- [ ] Strings sync (design agent): configs_sources +
  licenses_body (en + fa) add mahdibland, free18, 4n0nymou3,
  V2RayRoot.
