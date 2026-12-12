# WallWeb VPN — APK/native packaging + cross-core integration audit

Date: 2026-12-12 · Repo `~/workspace/wallweb-app` @ `7d45f45` (v0.7.11) ·
APK `dist/WallWeb.apk` (md5 `50e46e08770e92488d0ac90942409d23`, identical to
`dist/wallweb-v0.7.11-debug.apk`)
Method: `aapt dump badging/permissions/xmltree`, `apksigner verify`,
`zipalign -c -P 16`, `readelf -h/-lW/-dW/-SW/-nW` on every `.so` extracted
from the APK, source read of `AutoBestEngine.kt`, `WallWebVpnService.kt`,
`Prefs.kt`, `diag/Diagnostics.kt`, `UpdateChecker.kt`, `tools/sim_test.py`.
Audit-only: no code edited, no APK built.

Severity: P0 = broken/unsafe for users now · P1 = fix before public release ·
P2 = should fix · P3 = polish.

---

## 1. APK contents

`app.wallweb.vpn`, versionCode 40, versionName 0.7.11 (consistent:
`app/build.gradle.kts`, aapt badging, UI reads PackageInfo — no hardcoded
version anywhere), minSdk 29, target/compileSdk 35.
APK 54,226,417 B compressed, 113,013,570 B uncompressed, 975 entries.

### 1.1 Native libs per ABI (uncompressed / compressed in APK)

| lib | arm64-v8a | armeabi-v7a | x86_64 |
|---|---|---|---|
| libxray.so (PIE exec) | 36,700,418 / 14,153,217 | — | — |
| libgojni.so (IPtProxy) | 25,511,864 / 9,464,701 | excluded in gradle | excluded in gradle |
| libaether.so (PIE exec) | 9,923,376 / 4,915,064 | — | — |
| libtor.so | 7,508,592 / 3,356,121 | — | — |
| libwallwebovpn.so | 2,603,928 / 1,134,620 | 1,715,252 / 955,399 | 2,655,064 / 1,187,290 |
| libbyedpi.so (PIE exec) | 72,880 | 66,204 | 75,648 |

Plus `assets/geoip` 9,955,331 / 3,282,026, `assets/vpngate-seed.csv` 808,532,
14 dex files totalling 12,982,388 B (classes.dex alone 11,000,256 B, stored
uncompressed), resources.arsc 1,216,476 B stored.

**[P2] One universal APK: every user downloads every ABI, and non-arm64
users download ~32 MB compressed of arm64-only cores they can never run**
(xray+gojni+aether+tor). An armv7 phone gets a 54 MB APK of which the
runnable native code is ~1 MB compressed. Installed size ~113 MB
(`extractNativeLibs=true` + legacy packaging, required for exec-from-
nativeLibraryDir, so libs exist both in APK and extracted).
Fix: per-ABI splits (`splits.abi` or AAB-style manual splits) — arm64
~50 MB, armv7/x86_64 ~21 MB; or drop armv7/x86_64 from `native-code`
entirely and say arm64-only honestly (see §2). Also `resConfigs("en","fa")`:
aapt shows application-label in ~90 locales from AndroidX/Material —
dead weight in resources.arsc.

**[P2] No minification/shrinking in any build type** (`isMinifyEnabled =
false` even for release; proguard-rules.pro is a one-line comment).
14 dex / 13 MB is mostly unshrunk AndroidX+Material+Kotlin. Fix: enable
R8 for release with keep rules for JNI (`org.torproject.jni.*`,
IPtProxy, OpenVPN glue) and test on phone; expect several MB and fewer dex.

### 1.2 ELF properties — good, one exception

All 10 libs: stripped (no `.symtab`, no `.debug_*`), `GNU_STACK` RW
(non-exec stack), no `TEXTREL`, `GNU_RELRO` present.
Aether/ByeDPI/Xray are PIE executables (`ET_DYN` + `FLAGS_1 PIE`) as
required for exec; Tor/IPtProxy/OpenVPN are shared objects.
Full RELRO (`BIND_NOW` + `FLAGS_1 NOW`): aether, byedpi, gojni, tor,
wallwebovpn (all ABIs).
**[P3] libxray.so is partial-RELRO only** (GNU_RELRO segment, no
BIND_NOW) — Go external-linker default. Fix if wanted:
`-extldflags=-Wl,-z,relro,-z,now` in `tools-build-xray.sh`; verify the
core still starts (Go runtime + packed dyn relocs can be touchy).
libtor.so exports 13,182 dynamic symbols (unstripped dynsym) — size/info
leak only, P3; `llvm-strip --strip-all` keeps needed dynsym.

### 1.3 16 KB page alignment (Android 15+) — PASS

Every arm64 lib has `LOAD` segment alignment `0x4000` (16 KB), libxray
`0x10000` (64 KB). `zipalign -c -P 16 -v 4` → "Verification succesful".
Build scripts pass `-Wl,-z,max-page-size=16384` (aether/byedpi/openvpn
CMake). Note this is belt-and-braces: with `extractNativeLibs=true` the
libs are extracted to files, so zip alignment is not load-critical, but
ELF alignment is, and it is correct. armv7 libs also show 0x4000 (harmless).

### 1.4 Signing / debuggable — the big one

**[P1] The shipped APK is a debug build: `android:debuggable=true`
(aapt: `application-debuggable`) and signed with the Android Debug key**
(apksigner: v2 scheme only, 1 signer, `C=US, O=Android, CN=Android Debug`,
RSA-2048, cert SHA-256 `cf2de37d…f2fa7`). There is no `signingConfigs`
block in `app/build.gradle.kts`, so `assembleRelease` would produce an
unsigned APK; `dist/WallWeb.apk` is literally the debug artifact renamed.
Consequences:
- Anyone with USB/adb (or a malicious app with adb-equivalent access on a
  rooted/debuggable context) can `run-as app.wallweb.vpn` and read private
  data: Aether identity (`files/aether/*.toml`), Tor state, xray config
  files with config credentials, Prefs (network SSIDs/carriers, history).
  `allowBackup=false` does not stop run-as on a debuggable app.
- Debug key is per-machine and not a trust anchor: anyone can build a
  same-package APK signed with *their* debug key; users cannot verify
  authenticity, and the update checker (§6) cannot either.
- Switching to a real release key later forces uninstall+reinstall for
  every existing user (signature change), losing settings/history —
  the longer this ships, the more painful.
Fix: create a release keystore (backed up, password in Secure Vault),
add `signingConfigs.release`, ship `assembleRelease` with
`debuggable=false`, R8 on; publish the cert SHA-256 fingerprint in the
repo/README and in the licenses dialog; plan the one-time
uninstall/reinstall notice for debug-build users.

### 1.5 Permissions / components / FGS — clean

Permissions (6 + the androidx dynamic-receiver one): INTERNET,
ACCESS_NETWORK_STATE, ACCESS_WIFI_STATE, FOREGROUND_SERVICE,
FOREGROUND_SERVICE_SPECIAL_USE, POST_NOTIFICATIONS. No location, no
WAKE_LOCK, no QUERY_ALL_PACKAGES, no storage. ACCESS_WIFI_STATE is used
for SSID learning key; on modern Android SSID is redacted without
location and the code honestly falls back to a shared "wifi" key
(`NetworkIdentity.kt`) — good.
Exported components: MainActivity (launcher), WallWebTileService
(guarded by BIND_QUICK_SETTINGS_TILE), androidx ProfileInstallReceiver
(standard). WallWebVpnService `exported=false` +
`BIND_VPN_SERVICE`, TorService `exported=false`, InitializationProvider
`exported=false`. No exported provider/receiver of the app's own.
FGS: `foregroundServiceType="specialUse"` + `PROPERTY_SPECIAL_USE_FGS_SUBTYPE
= vpn` + runtime `startForeground(..., FOREGROUND_SERVICE_TYPE_SPECIAL_USE)`
on API 34+ with a 2-arg fallback (`startForegroundSafe`) — correct for
targetSdk 35. `VPN_SUPPORTS_ALWAYS_ON=true` declared.
Network security config: cleartext only for `*.vpngate.net` and
`ip-api.com`, base-config cleartext=false — scoped and documented.
**[P3]** `uses-feature android.hardware.wifi` is implied by
ACCESS_WIFI_STATE and not declared `required=false`; aapt badging lists
it — on a Wi-Fi-less device (rare emulator/TV) install could be filtered.
Fix: explicit `<uses-feature android:name="android.hardware.wifi"
android:required="false"/>`.

---

## 2. Non-arm64 behaviour (armv7 / x86_64): no crash, but dishonest UX in places

No ABI gating exists in the UI: `Locations.kt` marks only Psiphon
`available=false`; every method card (WARP, Foreign, Tor, Chain, Config,
VPNBook, VPN Gate) is tappable on armv7/x86_64. What actually happens,
traced in `WallWebVpnService.startTunnel` / `probeCandidate`:

| User pick on armv7/x86_64 | Result | Honest? |
|---|---|---|
| WARP (all-Aether ladder), ByeDPI off | Fast honest `error_core_missing` ("needs a 64-bit ARM processor") before probing (service ~L794) | ✅ |
| Auto / Foreign | Aether candidates fail instantly (`AetherProcess.start` → binary missing → `probe_fail_core`, no budget burn), Tor fails instantly (`corePresent()` false), ladder reaches OpenVPN/SSTP which genuinely work; ByeDPI works | ✅ mostly — but results sheet shows 4–5 "Core could not start" rows instead of one "not available on this phone" |
| Tor (explicit) | Instant fail, generic `error_tor_failed` | ⚠️ P2: not the core-missing message |
| Config (direct) | **Catalog load + check + real-ping head run first** (budget 240 s); only inside `tryConfigOnce` is `xrayProcess.binaryPresent()` checked → 5 fast `probe_fail_core` tries → `error_config_method_failed`. Real-ping itself correctly returns Untested when binary missing (ConfigChecker L306/L498), so no fake failures are recorded — but the user can wait minutes for a method that can never start | ❌ P1/P2 |
| Chain | Same catalog burn (budget 360 s), then xray-missing check fires before the Aether hop is even tried → `error_chain_failed` | ❌ P1/P2 |
| Configs tab tap / real ping | Real ping = Untested (honest); connect tap → same xray-missing path | ⚠️ |
| VPN Gate / VPNBook / SSTP / ByeDPI / DNS-only | Fully work (ovpn+byedpi ship all ABIs; SSTP/DNS pure Kotlin) | ✅ |

No crash path found: every core start checks existence first
(AetherProcess L79, XrayProcess L68, TorEngine L106, ByeDpiProcess L45,
PtController catches UnsatisfiedLinkError for missing libgojni,
OpenVpnRoute.coreAvailable() guards loadLibrary). Diagnostics also
reports missing cores as FAIL with the core-missing text (§5).

**[P1] Fix (exact):** one `CoreAvailability` check (aether/xray/tor/gojni
present in nativeLibraryDir) used in three places: (1) LocationsFragment —
dim Chain/Config/Tor/WARP cards with the core-missing subtitle on
non-arm64, same pattern as the Psiphon card; (2) `probeConfigMethod` —
return `probe_fail_core` immediately if `!xrayProcess.binaryPresent()`
(or chain && !aether binary) **before** catalog load; (3) explicit Tor —
map missing core to `error_core_missing`. Longer term the build scripts
already support it: `tools-build-aether.sh` and `tools-build-xray.sh`
both accept `armeabi-v7a|x86_64` targets — only arm64 was staged.
Building xray+aether for armv7/x86_64 (+ IPtProxy gojni un-excluded,
~10 MB/ABI) would make every method work everywhere; decide by size.

---

## 3. Licenses

Correction to the task premise: `licenses/` at repo root has only
Vazirmatn, but **`app/src/main/assets/licenses/` is well populated and
ships in the APK** (21 files): aether (AGPL-3.0 full text + Apache/BSD/
MIT/Zlib sub-texts), byedpi MIT, openvpn (openvpn3 LICENSE.md + MPL-2.0,
mbedtls Apache-2.0, asio Boost-1.0, fmt MIT, lz4 BSD-2), sstp MIT,
tor (IPtProxy MIT, orbot + tor-android license files), xray MPL-2.0,
Vazirmatn OFL. Settings → "Open-source licenses" dialog
(`licenses_body`, FA+EN) names every core with license + upstream URL
and points at assets/licenses. Root `LICENSE` = AGPL-3.0. This is
better than most apps. Gaps:

- **[P2] AndroidX/Kotlin/Material/coroutines Apache-2.0 texts are
  stripped, not shipped**: `packaging.resources.excludes` removes
  `META-INF/AL2.0` and `META-INF/LGPL2.1` from dependency jars, and no
  Apache-2.0 text for the Kotlin/AndroidX stack is in assets/licenses
  (the aether Apache-2.0.txt covers Aether's deps, not the app's).
  Fix: add `assets/licenses/androidx-kotlin/Apache-2.0.txt` + a line in
  `licenses_body`, or stop excluding AL2.0.
- **[P2] Lyrebird (GPL-3.0) and Snowflake (BSD-3) full texts missing**:
  dialog credits them, but assets/licenses/tor has only IPtProxy MIT +
  orbot/tor-android files (which describe Tor/Orbot licensing, not the
  PT binaries inside libgojni). GPL-3.0 requires the license text with
  the binary. Fix: add `tor/Lyrebird-GPL-3.0.txt`,
  `tor/Snowflake-BSD-3-Clause.txt` (+ obfs4proxy if bundled in gojni).
- **[P2] AGPL corresponding-source offer is implicit, not stated**:
  dialog says "free and open source under AGPL-3.0… Full license texts
  are included in the app package and in the source repository" but
  never gives the WallWeb source URL (repo is `farham4371/wallweb` per
  `Config.GITHUB_REPO`, used for updates/strategies but not shown to
  users). AGPL §6 wants a clear route to corresponding source for the
  exact binary. `third_party/` and `jniLibs/` are gitignored; source
  reconstruction relies on `tools-build-*.sh` (xray pinned by tag+commit
  with sha256-verified Go — good; aether script assumes a pre-existing
  `third_party/aether` checkout at v2.4.0 with no fetch/pin step;
  tor fetch script pins Maven artifacts). Fix: put the source URL +
  "corresponding source for this version: <release tag>" in
  `licenses_body` (FA+EN) and README; make `tools-build-aether.sh`
  clone/checkout the pinned Aether commit like the xray script does;
  tag each APK release in git (versionCode 40 ↔ tag) so source↔binary
  correspondence is provable. README is also stale (says v0.3.0, no
  Xray/chain/VPNBook/SSTP in status/license sections) — update.
- **[P3]** OpenVPN3 dual AGPL/MPL: MPL-2.0 text shipped, AGPL text
  available via aether/LICENSE but not referenced from openvpn dir.
  State the MPL election in `licenses_body` (it already says MPL-2.0 —
  fine) or copy AGPL text in. `assets/geoip` (Tor GeoIP) and
  vpngate-seed.csv have no attribution file; dialog credits VPN Gate,
  GeoIP source uncredited. Add one line each.
- Psiphon: correctly absent (no binary, blocked card, sponsor pending)
  — nothing to license yet; when added, GPL-3.0 text + sponsor config
  handling per `PsiphonRoute.kt` plan.

---

## 4. Cross-core integration (AutoBestEngine + service)

### 4.1 Registry completeness

`CandidateKind` = MASQUE_H3, MASQUE_H2, WIREGUARD, GOOL_FOREIGN,
MIM_FOREIGN, OPENVPN_VPNGATE, SSTP_VPNGATE, TOR, XRAY_CONFIG,
XRAY_CHAIN, OPENVPN_VPNBOOK. `Candidates.all` has 13 candidates
(incl. masque_foreign + gool_classic reusing kinds); `xrayConfig`
(tab-tapped config) is deliberately not in `all` but `byId()` resolves
it. Every `LocationKind` (AUTO, WARP, FOREIGN, VPNGATE, TOR, PSIPHON,
CHAIN, CONFIG, VPNBOOK) maps in `forSelection`; PSIPHON → emptyList +
unavailable card + explanatory dialog with official-app links — honest
blocked state, and Diagnostics has a Psiphon SKIP line. ByeDPI and
DNS-only are not Candidates (special paths in the service) — handled,
including learned-name special cases in Home/Settings
(`"byedpi" -> R.string.method_byedpi` etc.). VPNBook is explicit-only
(removed from Auto/Foreign ladders, trust warning) — verified in
`forSelection`. Chain/config are explicit-only too (never in Auto).
**[P3]** `Candidate.available` flag exists but is never set false or
read anywhere — dead field; the ABI gating in §2 is where it should live.

### 4.2 Budgets (per candidate, hard) vs total caps — coherent

| Candidate | Budget | | Ladder worst case (sum) | Cap |
|---|---|---|---|---|
| masque_h3 / masque_h2 | 75 s | | AUTO+AUTO: 75+90+75+120+90+90+300 = 840 s | TOTAL 1,200 s |
| wireGuard / mim / gool / gool_classic | 90 s | | FOREIGN+AUTO primary: 120+90+90+90+60+60+180 = 690 s | FOREIGN_PRIMARY 960 s |
| masque_foreign | 120 s | | + fallback nearest 75+90+75 = 930 s | TOTAL 1,200 s |
| openvpn/sstp (explicit 90 s, foreign 60 s) | 90/60 s | | Ask-after-test: full ladder + restart | ASK_TOTAL 1,350 s |
| tor (explicit 300 s, foreign 180 s) | 300/180 s | | Remembered winner | 45 s |
| config_direct / config_chain | 240 / 360 s | | In-place Aether failover | 120 s total, ≤45 s/candidate |
| vpnbook / xray_config (tab) | 120 / 30 s | | Auto-reconnect loop | 6 attempts, backoff 0.4–120 s |

First-success-wins in Auto; ask-after-test probes all. Caps are sized
above ladder sums so per-method budgets are never fair-share divided
(the v0.2.3 regression) — but that also means a fully-failing Auto
connect can legitimately run ~14 min before `error_all_routes_failed`,
and the reconnect loop can re-run the ladder 6 times. That is a
deliberate "never give up" posture; the UI shows stage/attempt, so it
is honest, but see battery §7. **[P3]** Budget comments in
`AutoBestPolicy` cite stale numbers (45/60/150 s era) — update comments
to match the table above so the next audit doesn't misread headroom.
Chain first-hop sub-budgets (h2 60 s → h3 45 s → wg 60 s, 20 s reserve
for config proof) fit inside the 360 s chain budget. Config method:
catalog wait ≤60 s + real-ping head (top 12) + ≤5 config tries, all
deadline-threaded. Good.

### 4.3 Failover

Monitor every 10 s (30 s battery-constrained): HTTPS probe through the
active route (per-kind port/direct), exit-country checks (foreign IR
escape, pinned-country drift, VPNBook server-country drift), core-death
check per kind (incl. chain = xray AND aether alive). Triggers: 2 probe
failures or core death = tunnelDead; bad-ping hysteresis
(>800 ms +1, >1200 ms +2, <500 ms reset; Tor thresholds 3000/1500)
reaching 3 = degraded. Degraded respects `smartAutoSwitch` off (warn
only) and a 60 s switch cooldown. Recovery per kind: OpenVPN/SSTP/
VPNBook try next servers in place (90 s OpenVPN renegotiation grace);
config method reconnects via next-best config, tab config restarts
itself; Tor/non-Aether full ladder reconnect with failure demotion;
Aether rotates in place keeping TUN up, foreign winners only rotate to
foreignExit candidates, capped 120 s total / 45 s per candidate, then
honest CONNECTING + reconnect loop. This is thorough; no cap-less loop
found. **[P3]** Failover rotation includes the current (just-failed)
candidate last — with the 45 s cap it can burn the tail of the 120 s
window re-proving a dead route; consider excluding it when others exist.

### 4.4 Learning keys

Key = network (SSID if exposed else "wifi"; carrier for mobile) ×
locationId × candidateId, time-of-day bucket weighting (×1.8), age
decay exp(-days/7), failure penalty 450·exp(-hours/6), history 200
records / 30 d retention, learned-best eligibility 7 d. Fell-back
sessions learn under "warp" not "foreign" (bucket correctness fixed).
**[P2] Picked country is not part of the key**: chain/config/VPN
Gate/Tor/VPNBook wins for e.g. DE boost the same candidateId when the
user later picks JP, and failures likewise — `ConnectionRecord` stores
exitCountry but `candidateScore` never filters on it. Impact is ranking
noise (these are mostly single-candidate explicit ladders, so mainly
Home suggestion/Settings "best" and ask-mode skip logic), not wrong
connections. Fix: add country to record+score filter for
country-pinned kinds, or scope bestForNetwork display by exitCountry.
**[P3]** All-Wi-Fi-shared "wifi" key when SSID redacted mixes home/café
learning — already documented honestly in code; UI could say so.

### 4.5 Exit-country honesty per method — strong

Aether nearest: exit shown as probed, IR possible and shown; foreign
routes must prove warp=on + non-IR (+allowlist for masque_foreign) or
the probe is rejected with exit-IR vs exit-unverified distinction;
fallback to nearest carries `notice_fell_back_nearest`. OpenVPN/SSTP
foreign copies must prove non-IR, monitor treats IR exit as escape;
explicit VPN Gate copy allows user-picked country incl. IR. Tor
foreign must prove non-IR, T1 trace loc never shown as country.
Config: pinned country must match probed exit exactly, best-any
accepts any non-IR, IR always rejected; chain exit = config country
proof, DNS via proxy outbound. VPNBook: exit must match server
country, drift monitored. ByeDPI: exit = real IP country shown (IP
unchanged, light mode labelled). DNS-only: no IP change claimed.
No fake-country path found.

### 4.6 FA/EN parity — perfect

372 strings in `values/strings.xml`, 372 in `values-fa/strings.xml`,
identical key sets, identical format-specifier sets per key (checked
programmatically), no plurals/arrays. Only 4 identical values
(language names, "ByeDPI", one untested label) — all legitimate.
The 20 EN-only resources are colors/theme, correctly untranslated.

---

## 5. Diagnostics coverage per core (`diag/Diagnostics.kt`, 1,645 lines)

Steps: internet (direct vs via-tunnel labelled), DNS per resolver
(majority=PASS, minority=partial SKIP), Aether binary, Aether tunnel
live proof, ByeDPI binary+strategy probe, VPN Gate feed, OpenVPN core,
SSTP, Tor (core/PT/bridges/bootstrap/exit), Aether methods
(h2/wg/h3 live, 45 s each), Xray binary, config sources/catalog,
IP-risk, endpoint DNS/TCP/TLS stages, chain, config method, VPNBook
(page+fresh profile), foreign routes, DNS-only, Psiphon (SKIP +
permission note), TUN forwarder self-test. PASS generally requires
live proof; readiness-only states are SKIP/partial — honesty model is
consistent and unusually good. Gaps:

- **[P2] No overall diagnostics deadline**: worst case sums to many
  minutes (methods 3×45 s + Tor bootstrap + catalog load + VPNBook
  60 s + endpoints…). Cancellation exists (ensureActive) and the UI can
  leave, but a single "run" on a bad network looks hung. Fix: global
  budget (e.g. 6 min) after which remaining steps report SKIP-budget.
- **[P3]** Methods step live-tests only the 3 nearest Aether routes —
  gool/mim/masque_foreign (the foreign-exit routes users actually
  struggle with) have no live diag; foreign-routes step is SKIP unless
  connected. Add one foreign candidate (masque_foreign or gool) to the
  methods step when time allows.
- **[P3]** Chain step readiness checks `xray.binaryPresent()` only, not
  the Aether hop binary (masked today because both are arm64-only, but
  wrong in principle). OpenVPN step is binary-presence only (PASS
  without loadLibrary proof — `coreAvailable()` does load it, so it is
  slightly more than presence; detail text could say "core loads").
  SSTP honestly SKIP. No step reports app version/signing/ABI summary
  as its own line (ABI is in techDetail of core steps; version is in
  the shareable report header) — fine.
- Diagnostics on non-arm64 correctly FAILs aether/tor/xray steps with
  core-missing text — the best non-arm64 honesty in the app; the
  connect paths (§2) should match it.

---

## 6. Update checker

Manual check only (Settings button), GitHub Releases list (per_page=20),
drafts skipped, prereleases only offered to prerelease installs, max
version chosen (not first listed), numeric+suffix version compare
(beta10 > beta2), empty list = Failed not UpToDate, 10 s total deadline
with watchdog, 1 MB body cap. Version compared is installed
versionName. Solid. Issues:

- **[P2] First `.apk` asset wins**: if a release ever carries multiple
  APKs (per-ABI splits per §1.1, or debug+release), users may download
  the wrong ABI/build. Fix: prefer asset name containing the device's
  primary ABI, else `WallWeb.apk`/universal; never offer a
  `*-debug.apk` to a release install.
- **[P2]** No integrity check beyond HTTPS+GitHub: download opens in
  browser; Android enforces same-signer on update install, but with
  the debug key (§1.4) that guarantee is weak, and a first install from
  a tampered mirror has no published fingerprint to check against.
  Fix with §1.4 (release key + published cert SHA-256); optionally
  publish APK SHA-256 in release notes and show it in the dialog.
- **[P3]** versionCode is never compared — a re-released same-versionName
  build with higher versionCode won't be offered; and per_page=20 could
  miss the max if >20 newer drafts/prereleases pile up. Encode
  versionCode in the tag or asset name if hotfix re-releases are planned.
- **[P3]** No automatic/background check — deliberate (no wakeups), but
  users who never open Settings never learn of fixes. A check on app
  start (throttled to 1/day, only when DISCONNECTED) would close this
  without battery cost.

---

## 7. Battery / CPU / log volume

- **Wake locks: none** (no WAKE_LOCK permission, no PowerManager lock
  in code). FGS + VpnService keep the process; monitor/stats loops are
  coroutine delays. Battery-friendly; trade-off: in Doze the 10 s
  monitor and failover can be deferred by the OS — acceptable, cores
  keep forwarding, and network-change callbacks still fire.
- **Polling while connected**: monitor probe every 10 s (30 s when
  battery-constrained: low battery/saver + `batteryAware` pref) — each
  probe is a real HTTPS request through the tunnel (radio wakeup +
  tunnel traffic ~every 10 s, forever). Stats loop every 1 s (3 s
  constrained) updating StateFlow + notification (notify only when
  text changed — good). **[P2]** 1 s stats + 10 s HTTPS probe is the
  main idle drain; consider stats 2 s / monitor 15–20 s when screen
  off (PowerManager.isInteractive check in the loop), keeping 10 s
  when screen on. Tor probe is heavier (15 s timeout, 4 latency
  attempts) — already special-cased.
- **Connect-time CPU/radio**: Aether endpoint scans (turbo/verified),
  config catalog fetch+check (hundreds of configs, TCP+real ping),
  Tor bootstrap — all budget-capped (§4.2) but a failing Auto ladder +
  6× reconnect loop can keep radios/CPU busy for tens of minutes.
  **[P3]** Reconnect loop should stop earlier on battery-constrained
  devices (e.g. 3 attempts) or when screen has been off throughout.
- **Log volume**: DiagLog capped 128 KB file / 300 lines memory,
  CrashLog 256 KB, share report tail-capped ~60 KB — good. But core
  stdout is mirrored to logcat line-by-line: Aether at `--log-level
  info` every line → `Log.i` (AetherProcess.drainLog), ByeDPI every
  line → `Log.d`; Xray is `warning` level and only kept in a 40-line
  ring (not logcat) — the model to copy. Tun2Socks logs per-flow
  failures at Log.d (10 call sites; a flaky network = many lines, each
  with destination host:port — privacy-relevant in a debuggable build
  where any adb user can read logcat). **[P2]** In release: drop
  Aether/ByeDPI logcat mirroring (keep ring buffers), gate Tun2Socks
  Log.d behind a debug flag, and never log destination hosts.
  114 `Log.*` call sites total, no Log.v spam.

---

## 8. `tools/sim_test.py` coverage (4,462 lines, ~400 checks)

What it is: Python mirrors of pure logic + **source-substring asserts**
(259 `_read(` calls, ~1,050 `in <source>` checks). Sections per release
v0.3.4 → v0.7.11 (note: no v0.7.10 section header; its checks are folded
into 0.7.11 sections). Coverage by core is broad on logic: aether
ladder/budgets/failover strings, byedpi strategies, tor share/bootstrap
mirrors, openvpn prepareConfig mirrors, sstp, xray parser/risk/chain
dialerProxy, vpnbook parse, psiphon blocked-state, dns, config catalog
country completeness, diagnostics honesty strings, FA/EN parity +
placeholders, learning/Prefs mirrors.

Not covered at all (zero hits): **APK/packaging** (no manifest,
permission, ABI, 16 KB alignment, signing, debuggable, license-file
checks — `manifest`/`arm64`/`align`/`wakelock`/`battery` = 0 mentions),
UpdateChecker version-compare logic (only substring mentions of
"update"), ELF properties, native lib presence per ABI, gradle config
(minify, splits, resConfigs), notification/FGS behaviour, anything
requiring Android runtime (by design — mirrors can drift from Kotlin
silently; substring asserts break on refactors but also pass when logic
around the string changes). **[P2]** Add a packaging section: parse
AndroidManifest.xml (permissions allowlist, exported components),
assert jniLibs ABI matrix matches the UI availability matrix, assert
every assets/licenses entry for each embedded core + dialog mentions,
assert versionName/versionCode monotonic vs a recorded floor, and —
when an APK exists in dist/ — run aapt/apksigner/readelf checks
(debuggable=false for release, LOAD align ≥0x4000, signer DN not
"Android Debug"). That one section would have caught §1.4 and §2.

---

## 9. Priority fix list

1. **[P1]** Release signing + `debuggable=false` + R8; publish cert
   fingerprint; plan debug→release reinstall notice. (§1.4)
2. **[P1]** Non-arm64: gate Chain/Config/Tor/WARP cards by core
   availability; fail config/chain before catalog load; core-missing
   message for explicit Tor. Or build aether/xray for armv7/x86_64. (§2)
3. **[P2]** Per-ABI splits + `resConfigs(en,fa)`; shrink 54 MB APK. (§1.1)
4. **[P2]** Licenses: Apache-2.0 for AndroidX/Kotlin, Lyrebird GPL-3.0
   + Snowflake BSD texts, source URL + corresponding-source statement
   in dialog/README, pin Aether checkout in build script, refresh
   stale README. (§3)
5. **[P2]** Update checker: ABI-aware asset pick, no debug APKs,
   publish APK hash. (§6)
6. **[P2]** Learning key: include picked country for country-pinned
   methods. (§4.4)
7. **[P2]** Diagnostics global deadline. (§5) · Screen-off polling
   relaxation + release logcat hygiene. (§7) · sim_test packaging
   section. (§8)
8. **[P3]** xray full RELRO, tor dynsym strip, wifi uses-feature
   required=false, dead `Candidate.available`, stale budget comments,
   failover exclude-current, diag foreign-route live test. (§1–5)

Verified good, no action: 16 KB alignment, stripped/NX/RELRO (except
xray partial), permission minimalism, exported-component hygiene, FGS
specialUse wiring, cleartext scoping, budget/cap coherence, failover
caps, exit-country proof per method, FA/EN parity 372/372, Psiphon
blocked-card honesty, VPNBook explicit-only, log file caps.
