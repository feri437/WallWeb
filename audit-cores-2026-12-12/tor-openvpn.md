# Audit — Tor + OpenVPN3 cores (WallWeb VPN v0.7.11, commit 7d45f45)

Date: 2026-12-12. Audit-only: no app code edited, no APK built.
Scope read: `tools-fetch-tor.sh`, `tools-build-openvpn.sh`, `native/openvpn-glue/`,
`tor/` (TorEngine, PtController, MoatFetcher), `openvpn/` (OpenVpnEngine, OpenVpnRoute),
`vpngate/VpnGateFeed.kt`, `vpnbook/VpnBookFeed.kt`, Tor/OpenVPN parts of
`engine/AutoBestEngine.kt` and `vpn/WallWebVpnService.kt`, vendored
`org/torproject/jni/TorService.java`, Tun2Socks Tor paths, manifest/build config,
bundled seed feed and license assets. Embedded binaries inspected with `strings`/hashes.
Upstream currency checked by web search as of Dec 2026 (sources inline).

Severity: P0 = exploitable now, fix before release · P1 = serious security/correctness,
fix next release · P2 = real weakness, schedule · P3 = hardening/polish.

**Counts: P0 0 · P1 4 · P2 6 · P3 7.**

Headline: **Tor stack is current stable — no update needed. OpenVPN stack is the
problem: a master-snapshot core of unverified CVE ancestry on top of a
security-stale mbedTLS, and VPN Gate profiles authenticate the server against a
public root CA with no name/EKU check.**

---

## 1. Version currency verdict

### Tor — CURRENT, update risk LOW

| Component | Embedded | Latest stable (Dec 2026) | Verdict |
|---|---|---|---|
| tor daemon | 0.4.9.18 (`libtor.so` strings: `tor 0.4.9.18`) | 0.4.9.18, security release 2026-12-02 | ✅ current |
| tor-android | 0.4.9.18.1 (`tools-fetch-tor.sh:24`) | 0.4.9.18.1 (OpenSSL 3.5.10, libevent 2.1.13, zlib 1.4, zstd 1.6.0) | ✅ current |
| IPtProxy | 5.10.0 (`tools-fetch-tor.sh:25`, gradle dep) | Orbot 17.9.9 ships 5.9.0 | ✅ ahead |
| Lyrebird (obfs4/WebTunnel/meek_lite) | pseudo-version `v0.0.0-20261201155143-0332f937b740` (Go module path in `libgojni.so`) | 0.10.1 (early Dec 2026, in Orbot 17.9.9) | ✅ contemporaneous; exact release equivalence unverified (no clean version string embedded) |
| Snowflake | 2.15.4 | 2.15.4 (2026-11-18) | ✅ current |
| DNSTT | `v1.20260501.0` | no newer stable established | ✅ presumed current |
| WebTunnel lib / goptlib | 0.0.7 / 1.6.0 | — | no staleness signal |
| Go runtime (PT lib) | go1.27.4 | — | current |
| geoip | 9,955,331 B asset, SHA-256 `7a86edc2…b35801b` | from tor-android 0.4.9.18.1 | ✅ (but see F-6: fetch script writes it to the wrong path) |

Tor 0.4.9.18 is itself the Dec-2026 security release (relay/DDoS hardening,
TROVE-2026-074/076, new sekhmet authority); Tor Browser 16.0.4 (2026-12-08) ships
the same tor. Nothing to bump. Sources:
<https://forum.torproject.org/t/security-release-0-4-9-18/22725>,
<https://blog.torproject.org/new-release-tor-browser-1604/>,
<https://github.com/guardianproject/tor-android>,
<https://git.jordan.im/snowflake/file/ChangeLog.html>.

Caveat: Tor is arm64-only (`libtor.so` arm64; IPtProxy `libgojni.so` excluded for
armeabi-v7a/x86_64 in packaging). OpenVPN/ByeDPI keep 3 ABIs. Verify the UI gates
the Tor method honestly on non-arm64 instead of failing at connect time.

### OpenVPN3 — STALE/UNPINNED, update risk HIGH (do it, carefully)

| Component | Embedded | Latest stable (Dec 2026) | Verdict |
|---|---|---|---|
| OpenVPN3 core | git master snapshot `53d0deb8…`, version string `3.12_git:master` (`tools-build-openvpn.sh:11`) | **3.11.8** (2026-11-06) | ⚠️ not a release; CVE ancestry unknown (F-2) |
| mbedTLS | **3.6.2** (`tools-build-openvpn.sh:15`) | **3.6.8** LTS (2026-11-16) | 🔴 6 security releases behind (F-1) |
| Asio | 1.30.2 | 1.38.2 stable | 🟠 old, no specific CVE established |
| fmt | 11.0.2 | 12.2.1 | 🟠 old |
| lz4 | 1.10.0 | 1.11.1 | 🟠 old |

Update risk: mbedTLS 3.6.2→3.6.8 is same-LTS-branch, low API risk, **do first**.
Core master→3.11.8 (or a post-fix master pin with recorded ancestry) is medium
risk: re-test VPN Gate AEAD + classic CBC fallback + VPNBook tcp443/80/udp53,
renegotiation, and the DECRYPT_ERROR latch after the bump. Asio/fmt/lz4 bumps are
routine but should ride along in the same rebuild so the binary is rebuilt once.
Upstream explicitly warns master "contains bleeding-edge stable and unstable
code" and not to depend on it for production
(<https://openvpn.github.io/openvpn3/md_VersionNumbering.html>).

---

## 2. P1 findings

### F-1 (P1) mbedTLS 3.6.2 is six security releases behind; remote-exploitable CVEs fixed since

Evidence: `tools-build-openvpn.sh:15` pins mbedTLS 3.6.2, statically linked into
`libwallwebovpn.so` (all 3 ABIs). Latest 3.6 LTS is 3.6.8 (2026-11-16). Fixes in
3.6.6–3.6.8 include, among others: CVE-2026-50580 (remote buffer overflow,
(D)TLS ECDHE-PSK), CVE-2026-35336 (overflow in `mbedtls_ecdh_calc_secret()`),
CVE-2026-50713 (DTLS renegotiation overflow), CVE-2026-49300 (X.509
basicConstraints CA forgery), CVE-2026-50587 (RSA PKCS#1 v1.5 Bleichenbacher
timing), CVE-2026-93776 / CVE-2026-93831 / CVE-2026-90469 (3.6.8: cross-SNI
session-resumption client-auth bypass, session-ticket version confusion →
all-zero master secret, remotely exploitable TLS overflow in some ECJPAKE
configs). Reachability of each through OpenVPN3's mbedTLS usage was not proven
per-CVE, but the client parses server-controlled TLS/X.509 from volunteer
(VPN Gate) and anonymous (VPNBook) servers — exactly the untrusted-peer case.
Sources: <https://raw.githubusercontent.com/ARMmbed/mbedtls/mbedtls-3.6/ChangeLog>.

Fix: bump pin to mbedTLS 3.6.8 (or newer 3.6.x), rebuild all ABIs, re-run the
OpenVPN connect matrix (Gate AEAD/classic, VPNBook ×3 transports). Add the
mbedTLS version to the diagnostics screen so field logs show it.

### F-2 (P1) OpenVPN3 core is an unreleased master snapshot; CVE-2026-106017 status unknown

Evidence: `tools-build-openvpn.sh:11` pins commit `53d0deb8046416178578f0ef9576c97ed1b46d89`;
binary version string is `3.12_git:master` — a pre-3.12 master snapshot, not a
tagged release. Latest stable is 3.11.8, which fixes **CVE-2026-106017**:
in core 3.4–3.11.7, `remote-cert-tls` from a client profile is silently
discarded by KUParse, so a MITM holding *any* certificate from the configured
CA (even without serverAuth EKU) can impersonate the VPN server
(<https://community.openvpn.net/Security%20Announcements/CVE-2026-106017>,
fix commit `32f53472bfd2750922b4707a69b7c5b353f10044`). Whether the pinned
master commit contains that fix could not be established from the repo (no
recorded ancestry/date; exact-hash search found nothing). Do not claim either
way — verify: `git merge-base --is-ancestor 32f5347… 53d0deb…` in a fresh clone.

Fix: move to tagged 3.11.8+ (preferred) or a master pin whose ancestry vs the
CVE fix is recorded in `tools-build-openvpn.sh`. Record core version + commit
date in the script header and diagnostics.

### F-3 (P1) VPN Gate server authentication is effectively "any Let's Encrypt cert"

Evidence: all 60 profiles in bundled `app/src/main/assets/vpngate-seed.csv`
carry `<ca>` = **ISRG Root X1** (public root) and **no `remote-cert-tls`, no
`verify-x509-name`**; `OpenVpnEngine.prepareConfig()` (OpenVpnEngine.kt:241ff)
inserts neither. So the client accepts any certificate chaining to Let's
Encrypt's root — with F-2 unresolved, possibly even a clientAuth-only cert;
even with `remote-cert-tls server` added, any LE *website* cert passes, because
`remote` is a bare IP and no expected name is checked. A network MITM (the
Iranian-filter threat model) can impersonate the volunteer server and become
the exit. Mitigations already present: Auto/Foreign require measured non-IR
exit, so a domestic MITM is rejected there; explicit VPN Gate selection has no
such protection, and a foreign/relaying MITM is undetectable by exit proof.
OpenVPN's own guidance: enforce server-cert verification, `remote-cert-tls
server` first preference
(<https://openvpn.net/community-docs/important-note-on-possible--man-in-the-middle--attack-if-clients-do-not-verify-the-certificate-of-the-server-they-are-connecting-to/>).

Fix (exact): in `prepareConfig()` strip any existing `remote-cert-tls`/
`verify-x509-name`/`ns-cert-type` lines, then insert `remote-cert-tls server`
for both Gate variants and VPNBook (after F-2, so it is not discarded).
Then investigate the SoftEther server-cert SAN pattern (likely a DDNS name):
if predictable from the feed row, add `verify-x509-name <expected> name`;
if not, document in UI/diagnostics that VPN Gate identity = "any publicly
trusted cert" so the trust claim stays honest. Test against live Gate servers
before shipping — if some volunteers' certs lack serverAuth EKU, those rows
will (correctly) start failing; count them first.

### F-4 (P1) OpenVPN TUN establishes even when route/DNS/IPv6 safety-net fails → silent leak or false "connected"

Evidence: `OpenVpnEngine.kt:559-641` (`tunEstablish`). Fallback IPv4 route
addition failure is caught and logged, then establishment continues
(:588-590). IPv6 blackhole/address/route failure is swallowed entirely
(`catch (_: Exception) {}` :613). `addDnsServer` failures are logged per
server (:628-631); if all fail, TUN establishes with no DNS server and the
system resolver path is undefined. Related: `tunAddAddress`/`tunRerouteGw`/
`tunAddRoute` set their "saw" flags even when `builder` is null (safe-call
`builder?.`, :446/:458/:474), so the safety net can be suppressed by a
no-op. Result: a TUN that claims connected while some/all traffic (or DNS, or
IPv6) goes outside — the exact failure the /1-half tracking (:401-408) was
built to prevent.

Fix: make safety-net failures fatal: if the IPv4 default (or missing half),
IPv6 blackhole (or missing half), or at least one DNS server cannot be added,
return -1 from `tunEstablish()` so the core aborts and failover picks another
server. Guard flag-setting with `builder ?: return false` at the top of
`tunAddAddress`/`tunRerouteGw`/`tunAddRoute`/`tunExcludeRoute`.

---

## 3. P2 findings

### F-5 (P2) Tor SOCKS/DNS are fixed, unauthenticated loopback ports

Evidence: `TorService.java:417` pins `SOCKSPort 127.0.0.1:19050` (no
`Socks5ProxyUsername`/auth), `TorEngine.kt:631` sets `DNSPort 127.0.0.1:19053`;
constants in `Config.kt:18,21`. While Tor runs, any local app can use the
Tor SOCKS/DNS (bandwidth abuse, and traffic attributed to the user's Tor
circuits). Before Tor starts, a local app can squat 19050/19053: best case Tor
fails to bind (DoS of the method), worst case proof traffic hits a fake SOCKS
service. Control port itself is fine: Unix socket in private dir,
`--CookieAuthentication 0` (`TorService.java:365`) relying on filesystem
privacy — acceptable.

Fix: pick ephemeral ports per session (bind 0 via torrc `SOCKSPort
127.0.0.1:0` + read actual from control `GETINFO net/listeners/socks`, same
for DNS), or add SOCKS username/password auth with a per-session random
credential also given to Tun2Socks/proof code. Ephemeral is cleaner. At
minimum, verify listener ownership via control before trusting proof results.

### F-6 (P2) Build provenance: no checksums, stale-artifact reuse, geoip path mismatch, untracked binaries

Evidence: `tools-fetch-tor.sh:33-45` and `tools-build-openvpn.sh:32-40`
download AARs/tarballs over HTTPS with **no checksum/signature verification**,
and reuse any pre-existing non-empty file/directory unchecked. OpenVPN3 is
cloned+checked out only if `third_party/openvpn3` is absent — an existing
checkout at the wrong commit is silently built. `tools-fetch-tor.sh` copies
geoip to `app/src/main/res/raw/geoip`, but the app reads `assets/geoip`
(`TorEngine.kt:607`, size-pinned :756) and `res/raw/` does not exist — rerunning
the script does **not** update the shipped geoip, so a future Tor bump can
ship new libtor with stale geoip (size check then fails → exit-country
silently dropped, see §5). `.gitignore:16` ignores `app/src/main/jniLibs/`;
`git ls-files` confirms no native binary is tracked — a fresh clone cannot
build the shipped app without both scripts and network, and nothing records
the hashes of the binaries actually shipped (this audit's hashes: libtor
arm64 `2b75a5d7…8378e`, libwallwebovpn arm64 `02251ed6…d668`, v7a
`711afc8d…5cf`, x86_64 `a35d4a8a…f87`).

Fix: pin SHA-256 for every artifact/tarball in both scripts and verify after
download *and* on reuse; always `git -C third_party/openvpn3 rev-parse HEAD`
and fail if ≠ pin; fix geoip destination to `app/src/main/assets/geoip`;
commit a `native/SHA256SUMS` of shipped `.so`s per release (or track binaries
via Git LFS). 

### F-7 (P2) OpenVPN profile sanitization is a denylist; VPNBook cipher not pinned; legacy algorithms globally on

Evidence: `prepareConfig()` strips a denylist (OpenVpnEngine.kt:290-320:
route/route-nopull/dhcp-option/script-security/up/down/plugin/management/…)
but leaves e.g. proxy directives, `local`, `lport`, `nobind`, `float`,
`setenv`, `tls-version-min`, `reneg-sec`, `explicit-exit-notify`, `fragment`,
`link-mtu`, `block-ipv6`, `ifconfig`, `topology`, TLS-verify directives.
Some are ignored by OpenVPN3, but each unclassified directive is server/feed-
controlled input. Matching is prefix-based and case-sensitive after trim, so
case/tab variants may evade strips (verify core parser case handling).
VPN Gate AEAD pinning is good (`CHACHA20-POLY1305` + AEAD-only
`data-ciphers`, :354-359; classic `AES-128-CBC`/`SHA1` only as decrypt-failure
fallback, :344-346 — accepted SoftEther compatibility risk, correctly gated).
But generic VPNBook keeps profile cipher/auth unverified, while native glue
sets `enableLegacyAlgorithms=true` and `enableNonPreferredDCAlgorithms=true`
for *all* profiles — a changed/compromised VPNBook profile could downgrade.
Inserted directives go before first `<ca>`/`<cert>`; a profile whose first
inline block is `<key>`/`<tls-auth>`/`<tls-crypt>` may parse differently —
verify.

Fix: switch to allowlist reconstruction (keep only known-safe directives +
inline blocks; drop everything else, log dropped names), or extend denylist +
case-insensitive matching as an interim. For VPNBook, strip and pin
`cipher AES-256-GCM` / `data-ciphers AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305`
/ `auth SHA256` like Gate, and scope legacy/non-preferred algorithm flags to
the Gate classic attempt only if the core allows per-config control.

### F-8 (P2) VPNBook: remote pinned to IP without name verification; indefinite plaintext credential/profile cache

Evidence: `VpnBookFeed.pinRemote()` replaces the remote hostname with page/DoH
IP; combined with F-3's missing name check, server identity rests on CA chain
only. Cache `filesDir/vpnbook-cache.json` holds the shared password in
plaintext (private storage, but no expiry); profiles cached indefinitely in
`filesDir/vpnbook-profiles/`; refresh only on auth failure. Profile validation
is just "contains `remote ` and `<ca>`". Positives: credentials not bundled,
atomic writes, content validator stops block pages winning the fetch ladder,
explicit-only (excluded from Auto/Foreign) with operator-logging warning.

Fix: after F-3, keep hostname in `remote` when DoH resolution is only for
reachability, or add `verify-x509-name <hostname> name` when pinning to IP.
Add cache TTL (e.g. 7 days) for credentials+profiles and revalidate profile
directives through the F-7 allowlist before caching.

### F-9 (P2) Tor lifecycle: stop() doesn't wait; persistent state/log hygiene

Evidence: `TorEngine.stop()` (:541-580) sends control `SHUTDOWN`, unbinds,
stops PT — but does not wait for the Tor thread/`runLock` release. Rapid
transport switching relies on the next TorService thread blocking on
`runLock`; bind can return before old Tor exits, and stale ControlSocket /
SOCKS / DNS listeners can eat the next attempt's budget or confuse proof.
Mitigations exist (destroyed-flag checks, generation guards). State persists
across sessions: data dir `app_TorService/data`, cache dir, `filesDir/tor/tor.log`
(SafeLogging on, truncation on start), `filesDir/pt_state`, bridge cache
`filesDir/tor_bridges.json` (plaintext, private). `AvoidDiskWrites 1` helps;
no user-facing wipe/rotation was seen.

Fix: in `stop()`, wait bounded (e.g. 5 s) for Tor thread exit/runLock release
before returning, or serialize connect attempts on that completion. Add log
rotation/size cap and a "reset Tor state" action wiping data/cache/pt_state/
bridge cache. Document retention in diagnostics.

### F-10 (P2) License completeness for PT components

Evidence: `assets/licenses/tor/` contains only `IPtProxy-LICENSE.txt` (MIT),
`orbot-LICENSE.txt`, `tor-android-LICENSE.txt` (older composite texts).
Settings text (`strings.xml:63`) names Lyrebird GPL-3.0 and Snowflake BSD-3
but no full GPL-3.0/Snowflake/DNSTT/Go-dependency texts ship in assets, and
DNSTT isn't mentioned. OpenVPN side is complete (Asio/fmt/lz4/mbedTLS/
OpenVPN3 LICENSE + MPL-2.0). App relies on MPL-2.0 for OpenVPN3 (dual
AGPL/MPL) — consistent with AGPL app license.

Fix: add full texts: Lyrebird GPL-3.0, Snowflake BSD-3, DNSTT license,
goptlib/ptutil/WebTunnel notices (generate from IPtProxy's Go module list);
refresh tor-android/orbot texts to the 0.4.9.18.1 component set; mention
DNSTT in `licenses_body`.

---

## 4. P3 findings

- **F-11 torrc injection defense-in-depth.** Bridge lines are sanitized (CR/LF
  stripped, <1024 chars, alnum first char), but cached `transport` is
  interpolated unchecked into `ClientTransportPlugin ${option.transport} …`
  (`TorEngine.kt:646`) and `MoatFetcher.cached()` (:90ff) accepts any
  non-blank transport from cache JSON; `exitCountryCode` is interpolated into
  torrc/SETCONF (:323, :659) without `[A-Z]{2}` validation (callers currently
  supply curated UI values). Private-storage only, so not remotely exploitable
  today. Fix: allowlist transport ∈ {obfs4, webtunnel, snowflake, dnstt,
  direct} in `cached()` and `writeTorrc()`; validate country regex at
  TorEngine entry; also require each bridge line to start with its transport
  name.
- **F-12 Moat fetch quirks.** Country hardcoded `"ir"` (`MoatFetcher.kt:254`)
  even if the user/network is elsewhere; bridge cache write is non-atomic
  `writeText` (:138) — torn cache loses bridges; `Authenticator.setDefault()`
  is process-global and the "previous" authenticator is hardcoded null
  (:233) then cleared in `finally` (:278) — concurrent SOCKS-auth users would
  race (none today). Fix: atomic tmp+rename like VPN Gate cache; save/restore
  real previous authenticator; derive country from network locale with "ir"
  fallback.
- **F-13 PtController.** `available()` (:84) actually initializes the PT core;
  once `loadFailed` (:26, :75) it never retries in-process; Snowflake params
  parsed from first bridge line only, unvalidated, while torrc carries all
  lines. Fix: separate availability probe from init; allow retry after
  failure cooldown; validate ice/url/front shapes; if Snowflake lines
  disagree on broker/front, keep only lines matching the configured params.
- **F-14 OpenVPN TUN details.** MTU from core accepted unclamped if >0
  (`OpenVpnEngine.kt:536`) — server-pushed tiny/huge MTU reaches Builder.
  `tunExcludeRoute` API-33+ branch (:510-528) may double-apply with core
  route emulation enabled in glue (verify whether core forwards exclusions
  when emulation is on; if it does, complementary routes + excludeRoute can
  conflict). `tunAllowFamily(allow=false)` ignored (:546-557) — safety net
  forcibly blackholes IPv6 regardless. Fix: clamp MTU to [576, 1500] (or
  [1280,1500]); pick one exclusion mechanism; log disallowed-family events.
- **F-15 Native glue JNI hygiene.** Kotlin handle refcounting correctly
  addresses the captured-handle UAF class; remaining: JNI code doesn't
  consistently check exceptions after `NewStringUTF`/`FindClass`/
  `NewObjectArray`/`NewGlobalRef`/`GetStringUTFChars`; `NewStringUTF`
  truncates at embedded NUL and expects modified UTF-8 (event/log strings);
  `destroy()` can deadlock if called from a host callback on the connect
  thread; no native mutex around stop/reconnect/stats vs connect (relies on
  ClientAPI thread-safety). Fix: exception-check helper after each JNI alloc;
  use `NewString` with explicit length from UTF-16 conversion for logs;
  document/assert destroy-not-from-callback.
- **F-16 Feed/profile cross-validation.** VPN Gate row IP/hostname/country
  aren't checked against decoded profile `remote`; a row could display one
  country/operator while the profile dials another endpoint (exit proof
  catches country, not operator). `usesUdp` misses `proto udp4/udp6`;
  `remotePort` reads only first `remote`. Seed list goes stale silently.
  Fix: require profile remote IP == row IP (or log+drop row); parse proto
  variants; show seed age in diagnostics.
- **F-17 Honest-status edges.** Tor proof is via SOCKS pre-TUN; post-winner
  Tun2Socks self-test failure only shows a notice if no traffic flows, doesn't
  tear down claimed-connected state. OpenVPN `isConnected` flips on CONNECTED
  event before 3 s stability + HTTPS proof (probe path normally precedes
  winner selection; ask-mode disconnect/reconnect means the proven session
  isn't the final session). `decryptFailed` detection depends on log text
  (`DECRYPT_ERROR`). Stats `lastPacketMsAgo` semantics vs upstream
  `transport_stats().lastPacketReceived` unverified. Fix: self-test failure →
  mark method degraded + trigger failover; gate `isConnected` on proof;
  verify stats field meaning against pinned core headers.

---

## 5. What is already done well (don't regress)

- **Tor exit-country honesty:** torrc + SETCONF `ExitNodes {cc}` with
  `StrictNodes 1` (`TorEngine.kt:323-324, 659-660`); post-bootstrap exit
  measured through Tor SOCKS (ipapi.co/ipwho.is/country.is); mismatch or
  unverifiable requested country = proof failure; Auto never fabricates a
  country; Foreign requires measured non-IR. Weak spot: if GeoIP copy fails,
  requested country is dropped to Auto with only a diagnostic log — surface
  this in UI. No `GeoIP6File` configured; check IPv6-exit country matching
  under StrictNodes. After initial proof, Auto/Foreign circuits can rotate —
  StrictNodes protects requested-country mode, but monitor should re-verify
  non-IR exit periodically for Auto/Foreign.
- **Tor DNS/IPv6 fail-closed:** TUN adds v4+v6 default routes, DNS placeholder
  10.192.0.1, own package disallowed (failure aborts TUN); Tun2Socks sends
  UDP/53 to Tor DNSPort before any LAN handling, RSTs TCP/53 and IPv6 TCP,
  drops non-DNS UDP and other IPv6. No local DNS leak path found. DoH/DoT
  apps resolve through Tor (app-chosen resolver, not a leak).
- **Moat:** meek_lite fronting → DNSTT → direct HTTPS ladder; empty-settings
  DIRECT only on valid 2xx; non-2xx/missing settings treated as error (no
  false-DIRECT caching); bridge lines never logged; 7-day cache with stale
  fallback; budgets sane (Moat 45 s, ≤4 transports, ≥45 s/attempt, stall
  45 s/90 s at 0%, refetch needs ≥105 s; explicit Tor 300 s, Foreign 180 s,
  ask cap 90 s).
- **PT lifecycle:** start tokens prevent stale teardown killing a newer
  transport; unsafe logging off.
- **OpenVPN routes/DNS:** /1 halves tracked separately with missing-half
  safety net; pushed DNS filtered to public v4/v6 (strict octet checks in
  ResolverRacer), private/sinkhole dropped, fallback DNS if none survive;
  no `allowBypass()` → Android bypass off by default; transport socket
  protected; own package intentionally not disallowed so proof runs through
  tunnel (side effect: app feed/update traffic also exits via volunteer —
  acceptable, note in privacy text).
- **OpenVPN lifecycle:** generation-guarded events, AUTH_FAILED/DECRYPT_ERROR
  latches, silent-server abort (6 s TCP/9 s UDP), classic retry only on AEAD
  decrypt failure with ≥3 s left, stop-wait with no-two-cores rule, 3 s
  CONNECTED stability + HTTPS proof + TUN byte movement + exit-country proof,
  90 s internal-reconnect grace in monitor.
- **Feeds:** VPN Gate plain-HTTP rungs removed (MITM CA injection), DoH-IP
  rungs verify SNI/Host/cert hostname, atomic complete-feed cache, partial
  salvage not cached fresh. VPNBook explicit-only with logging warning.
- **Auto/Foreign:** VPNBook excluded; Gate+SSTP primary, Tor last fallback;
  foreign-exit proof required; Tor probe holds without TUN until winner;
  OpenVPN probe is a real TUN connect (ask-mode churn is the cost).

## 6. Suggested fix order

1. mbedTLS 3.6.8 + OpenVPN3 stable pin with recorded CVE ancestry (F-1, F-2) — one rebuild.
2. `remote-cert-tls server` insertion + live Gate cert survey (F-3); VPNBook name check (F-8).
3. TUN establish fail-closed (F-4).
4. Build-script checksums + geoip path + binary hashes (F-6).
5. Profile allowlist + VPNBook cipher pin (F-7).
6. Tor ephemeral ports (F-5), stop-wait + state wipe (F-9), license texts (F-10).
7. P3 batch.

## 7. Explicit unknowns

- OpenVPN3 pinned commit date and CVE-2026-106017 ancestry (F-2) — needs clone check.
- Exact Lyrebird release equivalence of the 2026-12-01 pseudo-version.
- Per-CVE reachability of mbedTLS flaws through OpenVPN3 usage (F-1 rated on exposure, not proven exploit).
- Whether SoftEther Gate server certs have a predictable SAN for `verify-x509-name` (F-3).
- Monitor's continuous Tor exit re-verification and OpenVPN renegotiation handling were only partially inspected; `lastPacketReceived` stats semantics unverified (F-17).
