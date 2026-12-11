# WallWeb v0.5.0 research — public V2Ray configs, ipin.io-style IP info, Xray embedding

Date: 2026-12-12 (Tehran). Research only, no code edits.
Method: every URL below was fetched live from the VM with curl/python on 2026-12-11 ~21:00–21:30 UTC
unless marked as docs-only. Counts are that fetch's counts; these feeds churn hourly.
App context: Kotlin, minSdk 29, AGPL-3.0, existing own TUN→SOCKS5 forwarder (`Tun2Socks.kt`),
Aether/Tor/OpenVPN run as separate native processes.

## TL;DR verdicts

1. **Config sources:** use 3 small, frequently-updated, MIT-licensed aggregators, fetched at runtime
   (never bundled): **0xRadikal top100** (verified, ~100), **Alirewa sub1** (top-100, REALITY/TLS-heavy),
   **lagzian SS-Collector** (~192, TCP-tested). Merge + dedupe + cap ~300, then real-delay-test in-app.
   Fetch chain per source: `raw.githubusercontent.com` → jsDelivr (`cdn`/`fastly`/`gcore`) mirrors.
2. **ipin.io has no usable public API.** Its data endpoint is obfuscated + HMAC-signed + rate-limited,
   and its Terms forbid bypassing rate limits/scraping. Do not reverse-engineer it. Replicate the
   screenshot fields from free APIs instead (recipe in §2.3): ip2location.io keyless (location/ASN) +
   RIPEstat (network range, exactly reproduces `13.51.0.0/16`) + ip-api.com (hosting/proxy/mobile flags)
   + a locally computed 0–100 risk score. Optional keyed upgrades: proxycheck.io / AbuseIPDB free keys
   (but a key embedded in a public APK is extractable — see §2.4).
3. **Xray embedding:** two viable prebuilt AARs, both downloadable from the VM via curl (verified,
   SHA-256 below). **XTLS/libXray v26.11.9** (MIT wrapper + MPL-2.0 core) is the cleaner license/API fit
   and has `convertShareLinksToXrayJson` + `pingBatch`, BUT it does **not** parse legacy
   `vmess://base64(JSON)` links — which are the majority of public VMess configs. **2dust/AndroidLibXrayLite
   v26.12.11** (LGPL-3.0 wrapper, v2rayNG-proven) has `measureOutboundDelay` and tunFd support but no
   share-link parser either (v2rayNG parses in Kotlin). Either way WallWeb needs its own share-link→JSON
   parser (or libXray's converter + own legacy-VMess decoder). Preferred pattern stands: Xray with a
   `socks` inbound on 127.0.0.1 + existing Tun2Socks forwarder; no native TUN inbound.
   Size cost: ~34 MB arm64 `libgojni.so` uncompressed per ABI; ABI splits mandatory.

---

## 1. Free public V2Ray config sources

### 1.1 Live-verified candidates (fetched 2026-12-11 ~21:10 UTC)

| Source | Exact URL | HTTP / bytes | Configs | Protocol mix | Repo pushed (UTC) | License |
|---|---|---|---|---|---|---|
| 0xRadikal top100 ⭐ | `https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/top100.txt` | 200 / 29,290 | 100 (+2 header lines) | vmess 56, ss 34, vless 10 | 2026-12-11 21:14 | MIT |
| 0xRadikal verified (b64) | `https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/verified/configs_base64.txt` | 200 / 292,509 | 820 | vmess 312, vless 269, ss 230, trojan 6, hy2 3 | same | MIT |
| Alirewa sub1 (b64) ⭐ | `https://raw.githubusercontent.com/Alirewa/V2ray-Configs/main/sub1.txt` | 200 / 32,036 | 100 | vless 53, trojan 47 | 2026-12-11 14:47 | none in repo metadata (README claims MIT) |
| Alirewa config (plain) | `https://raw.githubusercontent.com/Alirewa/V2ray-Configs/main/config.txt` | 200 / 559,053 | 2,000 | vless 876, vmess 654, ss 241, trojan 229 | same | same |
| lagzian all (b64) ⭐ | `https://raw.githubusercontent.com/lagzian/SS-Collector/main/configs/subscription-all.b64` | 200 / 42,712 | 192 | ss 107, vless 78, trojan 7 | 2026-12-11 11:17 | MIT |
| lagzian psg mix (plain) | `https://raw.githubusercontent.com/lagzian/SS-Collector/main/configs/psg/mix.txt` | 200 / 42,790 | 146 | vless 119, ss 14, vmess 12, hy2 1 | same | MIT |
| morpheusadam iran | `https://raw.githubusercontent.com/morpheusadam/v2ray-config/main/subs/bundles/iran.txt` | 200 / 785,308 | 3,000 | vless 2,459, hysteria2 317, ss 145, trojan 76, tuic 3 | 2026-12-11 10:00 | MIT |
| morpheusadam best | `https://raw.githubusercontent.com/morpheusadam/v2ray-config/main/subs/bundles/best.txt` | 200 / 287,399 | 2,000 | trojan 1,935, vless 65 | same | MIT |
| morpheusadam lite | `https://raw.githubusercontent.com/morpheusadam/v2ray-config/main/subs/bundles/lite.txt` | 200 / 59,778 | 300 | trojan 300 | same | MIT |
| Mahdi0024 proxies | `https://raw.githubusercontent.com/Mahdi0024/ProxyCollector/master/sub/proxies.txt` | 200 / 27,088 | 87 | vmess 68, vless 18, hy2 1 | 2026-12-11 05:20 | none |
| Surfboard TGParse mixed | `https://raw.githubusercontent.com/Surfboardv2ray/TGParse/main/splitted/mixed` | 200 / 2,625,549 | 8,325 | vless 5,369, ss 1,915, vmess 626, trojan 293, hy2 71, socks 51 | 2026-12-10 01:25 | none |
| Pawdroid sub | `https://raw.githubusercontent.com/Pawdroid/Free-servers/main/sub` | 200 / 2,220 | 7 | vless 4, ss 3 | 2026-12-11 21:03 | none |

Notes per source:

- **0xRadikal/Free-v2ray-Configs** (992★): claims ~15-min updates, 3-round verification by relaying a
  real request; top100 sorted by median delay. README itself documents a jsDelivr mirror for when
  raw.githubusercontent is blocked. Best primary source. Caveat: top100 is VMess/SS-heavy, only 8
  REALITY links at fetch time — pair with Alirewa for REALITY/TLS-WS diversity.
- **Alirewa/V2ray-Configs**: claims 30-min updates from 180+ Telegram channels; sub1/2/3 are
  quality-ranked top-100s (REALITY/TLS priority). `config.txt` has 275 `security=reality`,
  577 `security=tls`, 424 `type=ws` at fetch time — good Iran-relevant mix. No LICENSE file detected
  by GitHub API despite MIT badge in README → treat as attribution-required, fetch-at-runtime only.
- **lagzian/SS-Collector** (200★, MIT): claims 2-hourly, TCP-reachability tested, ad-filtered,
  country/protocol splits exist under `configs/`. Small and clean; SS-heavy.
- **morpheusadam/v2ray-config** (MIT): daily rebuild, huge catalog; `iran.txt` is REALITY/XHTTP-oriented
  but 3,000 configs / 785 KB is too much to delay-test wholesale — use as fallback pool or sample.
  `best.txt`/`lite.txt` are ~all Trojan (single-protocol risk). Young repo (75★), 1.9 GB repo size.
- **Mahdi0024/ProxyCollector**: old, small (87), still updated same-day. Usable extra diversity.
- **Surfboardv2ray/TGParse**: 8,325 untested configs, 2.6 MB — do NOT ship as default; only as an
  optional "more servers" pool with strict caps. No license.
- **Dead/renamed at fetch time (404) — do not use:** barry-far/V2ray-configs (repo itself 403/gone),
  yebekhe/TelegramV2rayCollector (repo 404), Epodonios/v2ray-configs paths, 10ium/VPN-Config path,
  soroushmirzaei/telegram-configs-collector path, AvenCores/goida-vpn-configs path,
  Leon406/SubCrawler path, mfuu/v2ray path. Classic aggregators die/rename often → the app must treat
  every source as replaceable config, not hardcoded truth, and tolerate per-source failure silently.

### 1.2 Licensing / ToS reality

- A repo's MIT license covers its code/scripts; it does not clearly license the harvested third-party
  server credentials inside the lists. Safest posture for an AGPL app: **fetch at runtime from the
  source URL, show source attribution in UI, never bundle/redistribute a snapshot in the APK or repo.**
- Public configs = unknown operators who can see destination IPs/SNI and any plaintext traffic.
  In-app warning (FA+EN) is a must: "public servers, operator unknown — not for sensitive use."
  Prefer TLS/REALITY configs in ranking; deprioritize plain `security=none` VMess/SS where possible.
- Filter to protocols the embedded Xray actually runs: vless/vmess/trojan/ss (+hysteria2 if libXray).
  Drop tuic/socks/hy2 lines if unsupported rather than showing dead entries.

### 1.3 Reachability from Iran + mirrors

- Cannot be tested from the VM (not in Iran). Known facts: GitHub public repos are generally reachable
  from Iran (GitHub holds an OFAC license for Iran; restrictions historically hit private/paid features,
  not public raw files), but `raw.githubusercontent.com` is intermittently throttled/filtered during
  crackdown periods — exactly when users need configs. Hence a mirror chain is mandatory, not optional.
- **jsDelivr mirrors verified live** (200, content matches modulo cache lag):
  - `https://cdn.jsdelivr.net/gh/0xRadikal/Free-v2ray-Configs@main/top100.txt`
  - `https://fastly.jsdelivr.net/gh/0xRadikal/Free-v2ray-Configs@main/top100.txt`
  - `https://gcore.jsdelivr.net/gh/0xRadikal/Free-v2ray-Configs@main/top100.txt`
  - `https://cdn.jsdelivr.net/gh/Alirewa/V2ray-Configs@main/sub1.txt`
  - `https://cdn.jsdelivr.net/gh/lagzian/SS-Collector@main/configs/subscription-all.b64`
  - `https://cdn.jsdelivr.net/gh/morpheusadam/v2ray-config@main/subs/bundles/lite.txt`
  - Pattern: `https://cdn.jsdelivr.net/gh/<owner>/<repo>@<branch>/<path>` (also `fastly.`/`gcore.` hosts).
  - Caveats: branch URLs are CDN-cached **up to 12 h** (jsDelivr docs) — mirror data can be half a day
    stale vs raw; single GitHub file limit 20 MB (all our files ≪ that). jsDelivr is a CDN for
    open-source files; using it as fallback mirror of public repos is its intended use.
  - Observed: mirror byte sizes differed slightly from raw at fetch time, confirming cache lag.
- Also verified but **not recommended**: `ghproxy.net` / `raw.githack.com` proxies returned 200 — unknown
  third-party operators, no need given jsDelivr's three hosts.
- Recommended fetch order per source: raw (freshest) → cdn.jsdelivr → fastly.jsdelivr → gcore.jsdelivr,
  short timeouts (~6 s), first success wins; cache last good list on-device with timestamp so the
  section still works fully offline/filtered. Also fetch through an already-connected tunnel
  (Aether/WARP) as a last resort if direct fetch fails — chicken-and-egg solved by existing routes.

### 1.4 Suggested merge policy

Fetch top100 + sub1 + lagzian-all (~392 lines, ~105 KB total) → parse → dedupe by
(protocol, host, port, credential) → cap 300 → real-delay test in batches (see §3) → sort by delay,
group/label by source + country (from §2 lookup, cached). Refresh at most every ~3 h or on manual tap;
respect that these are volunteer-run GitHub Actions outputs.

---

## 2. ipin.io + replicating its IP-info card

Screenshot fields to replicate per config server IP: IP address; type badge (Data Center / Residential /
…); Location (flag + country, city/region); Network Range / IP Type (e.g. `13.51.0.0/16`,
"Likely Native"); Risk Score 0–100 with Low/High label + bar. "Data sponsored by ip2location.io".

### 2.1 ipin.io itself — no usable public API (verified)

- `https://ipin.io/` returns 200; the page's own field guide confirms the screenshot semantics:
  `usage_type` (badge; taken from `as_info.as_usage_type` first, else `usage_type`),
  `fraud_score` 0–100 with progress bar + risk label, `is_proxy` master switch (when false,
  VPN/Tor/DataCenter sub-items are forced "No"), `is_native_ip` = "native" iff `is_proxy=false` AND
  usage type ∈ {ISP, MOB} AND address_type empty/unicast — that is the screenshot's "Likely Native".
- The data loader (`/static/js/home_get.js`, 78 KB) is an **obfuscated build** with embedded keys;
  the Privacy Policy states requests use encrypted bootstrap, short-lived request keys, HMAC signatures,
  nonces and rate limiting. There is **no documented public API, no key signup, no rate-limit table**.
- Terms of Use (effective 2025-06-16, updated 2025-12-21): users must not "bypass rate limits, or
  scrape content in a way that harms performance"; automated workloads must use "reasonable request
  rates"; results may be used for internal/personal/business purposes but not copied/resold/redistributed.
- **Verdict: do not call ipin.io from the app.** Reverse-engineering its signed endpoint would be
  bypassing its protection, against its Terms, and brittle (keys rotate). Replicate the fields instead.

### 2.2 Candidate APIs — fields vs screenshot, limits, keys (live-tested where keyless)

| API | Endpoint (exact) | Key? | Free limit | Location flag/city/region | ASN/org | Usage type (DC/Residential/…) | Proxy/VPN/Tor flags | Risk/fraud score | Network range (CIDR) |
|---|---|---|---|---|---|---|---|---|---|
| **ip2location.io** (sponsor) | `GET https://api.ip2location.io/?ip={ip}` (+ `Authorization: Bearer {key}` or `&key=`) | optional | keyless 1,000/day/IP (reset 00:00 UTC); free key 50,000/mo | ✅ country_code/name, region, city, lat/lon, zip, tz | ✅ asn, as | ❌ free (Starter $49+); AS usage type/CIDR paid | ⚠️ `is_proxy` free = **open proxies only** (VPN exits return false); VPN/Tor = Plus $249+ | ❌ Security $499+ (0–99) | ❌ free (AS CIDR paid) |
| **RIPEstat** (RIPE NCC) | `GET https://stat.ripe.net/data/network-info/data.json?resource={ip}&sourceapp=wallweb` and `.../prefix-overview/data.json?resource={ip}` | no | no count cap; ≤8 concurrent/IP; register if >1,000/day regularly; non-commercial, attribution | ❌ (holder name only) | ✅ asns + holder | ❌ | ❌ | ❌ | ✅✅ `data.prefix` — live test `13.51.1.1` → **`13.51.0.0/16`**, AS16509 Amazon — exact screenshot value |
| **ip-api.com** | `GET http://ip-api.com/json/{ip}?fields=status,country,countryCode,regionName,city,isp,org,as,asname,mobile,proxy,hosting,query` | no | 45 req/min/IP, HTTP only, **non-commercial only** | ✅ | ✅ isp/org/as/asname | ⚠️ derived: `hosting`→Data Center, `mobile`→Mobile, else Residential/ISP | ⚠️ one combined `proxy` = proxy/VPN/Tor | ❌ (derive locally) | ❌ |
| **ipwho.is** | `GET https://ipwho.is/{ip}` | no | 1,000/day/client IP, commercial allowed | ✅ + flag emoji/img URL | ✅ connection.asn/org/isp/domain | ❌ free | ❌ free (security object = Business $39.99+) | ❌ | ❌ |
| **proxycheck.io** v3 | `GET https://proxycheck.io/v3/{ip}?key={key}` (v2: `https://proxycheck.io/v2/{ip}?vpn=1&asn=1&risk=1`) | optional | 100/day no key (live test: VM IP already exhausted → `denied`), **1,000/day free key** | ✅ country/city (asn data) | ✅ asn, provider, organisation | ✅ `type`: Residential/Business/Wireless/Hosting | ✅ proxy/VPN/Tor/hosting/scraper/compromised + confidence | ✅ `risk_score` 0–100 (v2: <33 low, 34–66 high, >66 very dangerous) | ✅ `range` |
| **AbuseIPDB** | `GET https://api.abuseipdb.com/api/v2/check?ipAddress={ip}&maxAgeInDays=90` header `Key: {key}` | **required** (free account) | 1,000 checks/day | ⚠️ countryCode (+name verbose) | ⚠️ isp, domain | ✅ `usageType` e.g. "Data Center/Web Hosting/Transit", "Fixed Line ISP" | ⚠️ `isTor` only | ✅ `abuseConfidenceScore` 0–100 (abuse reports, not fraud) | ❌ (check-block endpoint separate) |
| **GetIPIntel** | `GET https://check.getipintel.net/check.php?ip={ip}&contact={email}&format=json&oflags=a` | no key, **monitored contact email required per request** | 500/day, 15/min; attribution; no resale w/o consent | ⚠️ country via `oflags=c` | ⚠️ ASN via `oflags=a` | ⚠️ residential-proxy beta `oflags=r` (IPv4) | ⚠️ single probability 0–1 (proxy/VPN/bad-IP combined) | ⚠️ probability×100 | ❌ |

Live-test evidence (2026-12-11): ip2location keyless `8.8.8.8` → US/California/Mountain View,
asn 15169 Google LLC, `is_proxy:false`, plus the 1,000/day notice; `key=demo` → error 10000
"Invalid API key" (no demo key exists). ip-api.com `8.8.8.8` → `proxy:true, hosting:true, mobile:false`.
ipwho.is free → full geo + connection, no security object. proxycheck keyless → quota denied message
confirming 100/day. GetIPIntel with a placeholder contact → error `-5` (banned/invalid contact) —
it really enforces the monitored-email rule; embedding Farham's email in a public APK is a bad idea.

Field-mapping notes:

- **Type badge:** ip2location free tier cannot produce it (usage_type is paid). Derive from ip-api.com
  `hosting`/`mobile` (+proxycheck `type` if keyed). Badge values: Data Center / Mobile / Residential
  (ISP) / Business-unknown. This matches ipin.io's own logic (badge = usage type).
- **"Likely Native":** replicate ipin.io's published rule with our signals:
  native ⇔ not proxy/VPN/Tor AND type ∈ {Residential/ISP, Mobile}. Show "Likely Native" /
  "Likely Non-native" — keep the "Likely" hedge, it is a heuristic.
- **Risk score:** no free keyless API gives a true fraud score (ip2location's is $499/mo).
  proxycheck's `risk_score` is the closest real one but needs a key for usable volume (see §2.4).
  Otherwise compute a transparent local score (§2.3) and label it as WallWeb's estimate, not ipin.io's.

### 2.3 Recommended keyless recipe (no signup, no embedded secrets)

Per server IP (resolve hostname via DoH first; cache per IP ≥7 days in app DB — IP facts change slowly):

1. `GET https://api.ip2location.io/?ip={ip}` — location + ASN. Show attribution line
   ("IP data: IP2Location.io") — **required** on keyless/free tiers. 1,000/day per user IP is plenty
   with caching (only look up IPs the user actually views/tests, never all 300 at once).
2. `GET https://stat.ripe.net/data/network-info/data.json?resource={ip}&sourceapp=wallweb` —
   network range CIDR + announcing ASN. Non-commercial use + attribution to RIPE NCC; ≤8 concurrent.
   (WallWeb is free/AGPL → non-commercial fits; keep attribution in About screen.)
3. `GET http://ip-api.com/json/{ip}?fields=...` — hosting/proxy/mobile flags + ISP/org.
   ⚠️ Two warts: **HTTP only** on free tier (Android cleartext exception needed for this one host;
   the queried IP is not secret, but on-path tampering is possible) and **non-commercial only**
   (fine for free AGPL app; would block a future paid version). 45/min/IP → throttle + cache.
   Fallback if cleartext is unacceptable: derive type from ASN org name heuristics (known cloud ASNs)
   + proxycheck keyless 100/day as a scarce second opinion.
4. **Local risk score 0–100** (documented in-app as estimate), e.g.:
   base 5; +35 if ip-api `proxy`; +25 if `hosting` (datacenter); +10 if ip2location `is_proxy`;
   +15 if ASN org matches known VPN/hosting brands; −20 if residential/mobile and not proxy;
   clamp 0–100. Labels: <34 Low, 34–66 Medium/High, >66 High (mirrors proxycheck bands).
   Bar + label exactly like screenshot. Never present as ipin.io/ip2location fraud_score.

Privacy: these lookups reveal which server IPs the user is inspecting to three third parties, from the
user's own IP (or tunnel exit if connected). Lookup on demand (tap/expand), cache aggressively, and
note it in the privacy text. Do not batch-lookup the whole list on refresh.

### 2.4 If a real risk score is wanted later (keyed options)

- **proxycheck.io free key (1,000/day)** is the best single upgrade: type + range + VPN/Tor + risk 0–100
  in one call. **AbuseIPDB free key (1,000/day)** adds abuse confidence + usageType.
- ⚠️ Any key shipped inside a public APK/GitHub repo **will** be extracted and abused; the quota is
  per-key, so one abuser burns it for everyone and the account can be banned. Options: (a) user brings
  own key (settings field, like panel tokens — fits WallWeb's existing pattern), (b) a tiny proxy
  endpoint on Farham's own panel/worker holding the key + per-IP rate limit, (c) skip keyed APIs.
  Recommendation: ship keyless recipe first; add optional user-key field for proxycheck later.

---

## 3. Xray core embedding on Android

### 3.1 The two AARs (both prebuilt, both verified downloadable from VM via curl)

| | XTLS/libXray ⭐ (license/API) | 2dust/AndroidLibXrayLite (v2rayNG-proven) |
|---|---|---|
| Repo | https://github.com/XTLS/libXray | https://github.com/2dust/AndroidLibXrayLite |
| Latest release | **v26.11.9** (2026-11-09) | **v26.12.11** (2026-12-11) |
| Asset | `libxray-android.zip` 52,573,017 B → `libxray-android/libXray.aar` 53,228,649 B | `libv2ray.aar` 61,990,203 B |
| Download URL | `https://github.com/XTLS/libXray/releases/download/v26.11.9/libxray-android.zip` | `https://github.com/2dust/AndroidLibXrayLite/releases/download/v26.12.11/libv2ray.aar` |
| SHA-256 (verified locally = GitHub digest) | zip `1b1aa12124a7112af983a6cea74c77f27aadc6b650acf3c5a57019619ba9fa48` | aar `228e169a49c44a7f49474c8eff900201c035f2e1abe16088dfeeaee491544d20` |
| ABIs inside | arm64-v8a (34.3 MB .so), armeabi-v7a (33.6), x86 (33.6), x86_64 (36.7) | same 4 (34.9 / 34.2 / 34.1 / 37.3 MB) + `assets/geoip.dat` 16.4 MB, `geosite.dat` 11.7 MB |
| License | wrapper **MIT**, Xray-core **MPL-2.0** → clean inside AGPL-3.0 | wrapper **LGPL-3.0**, core MPL-2.0 → also OK in AGPL app, keep notices; LGPL relink obligations are satisfiable since app is open source |
| Maven/JitPack | none — flat-file `implementation(files("libs/libXray.aar"))`, fetch script pins version+SHA | none — same flat-file pattern (v2rayNG CI does exactly this) |
| minSdk | AAR min API 21 default (`LIBXRAY_ANDROID_API` if self-building) → fine for 29 | gomobile default → fine for 29 |
| API style | single JSON-RPC: `libXray.LibXray.invoke(requestJson)` apiVersion 3 | typed Java: `libv2ray.Libv2ray.*`, `CoreController` |
| Share-link parsing | ✅ `convertShareLinksToXrayJson` (vless/vmess-AEAD/trojan/ss/hysteria2) — ❌ **legacy `vmess://base64(JSON)` NOT supported** | ❌ none (parser lives in v2rayNG app code, GPL-3.0) |
| Delay test | ✅ `pingBatch` (≤5 configs/call, concurrent, `warm` option, delay 10000=error/11000=timeout) + `testXray` (validate only) | ✅ `Libv2ray.measureOutboundDelay(configJson, url)` (temp instance) + `controller.measureDelay(url)` (running core, 12 s timeout) |
| TUN | `xray.tun.fd` in config root `env` (SetTunFd removed) | `controller.startLoop(json, tunFd)`; tunFd=0 = no native TUN |
| Socket protect | `LibXray.setDNS(controller, "8.8.8.8:53")` + controller callbacks (protect) | callback handler; protect handled via VpnService in v2rayNG pattern |
| Stability note | README: API stability not guaranteed, only latest Xray-core; pin version | tracks Xray CalVer, battle-tested in v2rayNG/PattNG |

Java/Gradle networking on the VM may be blocked, but **curl works**: both artifacts downloaded at
~2 MB/s and hash-verified above. Fetch-at-build-time script (curl + sha256 check) is the way; do not
commit the ~53–62 MB blob to git.

Self-build alternative (either repo): `python3 build/main.py android` (libXray; needs git+Go+NDK,
gomobile) or gomobile bind (AndroidLibXrayLite). Only needed to trim ABIs/geo assets or raise
`LIBXRAY_ANDROID_API` to 29 for smaller relocations. Prebuilt + ABI splits is enough for v0.5.0.

### 3.2 Size / packaging

- Per-ABI cost in APK: ~34 MB uncompressed `libgojni.so` (compresses in APK/AAB; still the single
  biggest component). **ABI splits / AAB per-ABI delivery mandatory**; ship arm64-v8a primary,
  armeabi-v7a secondary, x86_64 only if emulator support wanted. Universal APK would add ~138 MB of .so.
- AndroidLibXrayLite additionally bundles geoip/geosite (28 MB in AAR). If routing rules don't use
  geoip/geosite (public-config mode: simple socks→proxy + direct bypass rules by IP/CIDR only),
  exclude those assets — verify core still starts. libXray AAR has no geo assets (smaller, cleaner).
- **One Go runtime per process** (libXray README warning): WallWeb's other cores (Aether, Tor,
  OpenVPN, ByeDPI) are separate native processes, so one gomobile AAR in the app process is safe.
  Do not later add a second gomobile AAR (e.g. sing-box libbox) to the same process.

### 3.3 Recommended integration shape (fits existing forwarder)

```
apps → TUN (VpnService) → Tun2Socks (existing) → SOCKS5 127.0.0.1:<port> → Xray socks inbound → outbound (vless/vmess/trojan/ss) → server
```

- Xray config JSON: one `socks` inbound on 127.0.0.1 (udp:true for UDP relay), one proxy outbound
  built from the share link, `freedom` direct outbound, minimal routing (private IPs direct if desired),
  DNS via DoH/remote to avoid leaks. No `tun` inbound, tunFd unused (libXray: omit `xray.tun.fd`;
  AndroidLibXrayLite: `startLoop(json, 0)`).
- **Protect:** Xray's outbound sockets must bypass the VPN or they loop into TUN. With VpnService
  `addDisallowedApplication(own package)` (existing pattern for Aether process) the whole app process
  is excluded — simplest and already proven in this app. If per-app routing ever needs the app inside
  the tunnel, switch to libXray controller `protect(fd)` callbacks.
- **Real delay:** libXray `pingBatch` (5 at a time, `warm:true` for RTT-like numbers,
  url `https://cp.cloudflare.com/` or generate_204) or AndroidLibXrayLite `measureOutboundDelay`.
  ⚠️ libXray: `pingBatch`/`testXray` reject while a `runXray` instance is active (managed lifecycle
  lock) → delay-test before connecting / after disconnect, or in a separate process. Plan UX around it:
  test-on-refresh while disconnected; while connected, only test via the live socks port.
- **Share-link → outbound JSON:** the gap both options share. Public lists are full of legacy
  `vmess://base64(JSON)` (0xRadikal top100: 56/100 VMess, mostly legacy format) which libXray's
  converter rejects. Options: (a) libXray converter + own ~100-line legacy-VMess decoder producing
  outbound JSON; (b) fully own parser for vless/vmess/trojan/ss (v2rayNG's parser is GPL-3.0 —
  AGPL-compatible to adapt with attribution, but it's a big Kotlin surface). (a) is less code and
  keeps REALITY/XHTTP/FinalMask parsing upstream-maintained. Validate every generated config with
  `testXray` before showing it as connectable.
- **Choice:** libXray v26.11.9 (MIT+MPL, no geo bloat, converter+pingBatch, official XTLS) +
  own legacy-VMess shim. Fallback if libXray API churn bites: AndroidLibXrayLite v26.12.11
  (LGPL, v2rayNG-proven, measureOutboundDelay, but +28 MB geo assets to strip and no converter).

---

## 4. Open items for Farham / implementation phase

1. Confirm source set (0xRadikal + Alirewa + lagzian) and the "public server, unknown operator"
   warning wording (FA).
2. ip-api.com cleartext-HTTP exception acceptable? If not, type badge falls back to ASN heuristics.
3. Attribution lines: IP2Location.io (required keyless), RIPE NCC (required), config sources (courtesy).
4. Optional later: user-supplied proxycheck.io key field for a real risk score (§2.4).
5. APK size: accept +~15–20 MB compressed (arm64 split) for Xray, or download-on-demand module later.
