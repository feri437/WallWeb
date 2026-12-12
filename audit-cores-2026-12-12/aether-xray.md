# Audit — Aether + Xray cores (WallWeb VPN v0.7.11, commit 7d45f45)

Date: 2026-12-12. Audit-only; no app code edited, no APK built.
Scope read: `BUILD-AETHER.md`, `research-aether.md`, `research-xray.md`,
`tools-build-aether.sh`, `tools-build-xray.sh`, `AetherProcess.kt`,
`configs/XrayProcess.kt`, `configs/XrayConfigBuilder.kt`,
`configs/V2RayConfig.kt`, `engine/AutoBestEngine.kt` (chain parts),
`third_party/aether`, `third_party/xray-core`, plus the callers that decide
core behaviour (`WallWebVpnService.kt` connect/monitor/failover/chain,
`ConfigChecker.kt`, `Tun2Socks.kt` DNS/IPv6/bypass, `Diagnostics.kt` core use).

Severity: P0 = broken/unsafe now for the main flow; P1 = real bug with
user-visible or privacy impact on a plausible path; P2 = real bug/gap on a
narrower path or a correctness/honesty issue; P3 = minor, cosmetic, or
future-risk. **No P0 found.**

## Version currency verdict

| Core | Embedded (verified) | Latest stable upstream at 2026-12-12 | Verdict |
|---|---|---|---|
| Aether (CluvexStudio) | **v2.4.0**, commit `d58f9d568083129ce2c767c85054021eb3ee6a38` (`BUILD-AETHER.md:3-5`, `third_party/aether` HEAD + tag `v2.4.0`, `Cargo.toml` 2.4.0, binary strings `Aether v2.4.0` / `aether 2.4.0`) | **v2.4.0** (2026-10-24); repo HEAD is still that same commit, last push 2026-11-19 | **Current. No update exists.** |
| Xray-core (XTLS) | **v26.11.9**, commit `676eaf66f8f05d4d558ee7a74b4736623d3feeb9` (`tools-build-xray.sh` pins, `third_party/xray-core` HEAD + tag, commit string in binary) | **v26.11.9** (2026-11-09) | **Current. No newer stable.** |

- Security-fix check: the two urgent Xray security releases of Oct 2026
  (v26.10.21 compromised-CA removal, v26.10.31 MPTCP-off) are both *older*
  than the embedded v26.11.9, so both fixes are included. No Xray security
  release after v26.11.9 was found. Aether has no release after v2.4.0.
- Toolchain is ahead of upstream's: Xray built with Go 1.27.5
  (`tools-build-xray.sh`), Aether with NDK r28c + 16 KB page flags.
  Host-built Xray from the pinned source reports
  `Xray 26.11.9 … 676eaf66… (go1.27.5 linux/amd64)`.
- Binaries: `libaether.so` 9.5 MB sha256
  `d7fce401baa0027134e81a16b884cb0f8cf413e0ffb5e5bd29a97712e6279ce2`;
  `libxray.so` 36 MB sha256
  `e186557a13259ce92af0a12246a4f0a21b706789ad88d432a3a76b33e400cbbf`.
  Both arm64-v8a ELF PIE, interpreter `/system/bin/linker64`, stripped,
  LOAD alignment 0x4000 (Aether) / 0x10000 (Xray) — 16 KB-page safe.
  Android binaries, not runnable in the VM; versions verified via
  tags/commits/strings as above, Xray additionally via a host build.
- Update risk when a new release lands: **medium for both.** Aether's
  flag/log/identity-file surface changes between minors (research-aether.md
  §2; v2.4.0 itself broke the port-bind invariant and renamed flags) — any
  bump must re-verify every flag in `AutoBestEngine.kt`/`AetherProcess.kt`,
  lastconn carrier names, and identity filenames against `cli.rs`/`lib.rs`.
  Xray v26 already removed allowInsecure/proxySettings/Trojan-flow/QUIC/h2;
  the host `run -test` matrix below shows the next removals being telegraphed
  (ws `headers.Host`, gRPC, HTTPUpgrade, VMess, Trojan, Shadowsocks all print
  deprecation warnings). Re-run that matrix on every bump.

## What was verified good (no finding)

- Aether flags: every flag the app passes exists in v2.4.0 `cli.rs`
  (`--masque/--h2/--h3/--wg/--gool/--gool-classic/--mim/--fragment/
  --enable-ech-grease/--bind/--config/--scan/--dual/--quick-reconnect/
  --dns/--log-level/--exit-loc`). Protocol+scan+IP-version are always
  supplied, so the core never blocks on an interactive prompt.
  `--fragment` on the WG/gool-classic candidates only fragments the WARP
  API calls (cli.rs:131-135) — harmless, not a WG obfuscation claim in code.
- Aether lastconn carrier mapping in the app (`AetherProcess.kt:143-149`)
  matches the core: masque-h2/masque-h3/wireguard, gool rides the MASQUE
  lastconn, mim/gool-classic keep none (`third_party/aether/aether/src/lib.rs`
  run_masque/run_wireguard/run_mim/run_gool). Identity files persist in
  `filesDir/aether`, never wiped; per-carrier cache copies prevent
  h2/h3/WG clobbering (but see P1-2 for the exit-loc dimension).
- Aether readiness is honest: real HTTPS trace through SOCKS with
  `warp=on` + exit-country/allowlist proof and process-token identity
  check (`WallWebVpnService.kt` tryCandidateOnce), not port-open, not
  log parsing. Stdout is drained on a daemon thread into a bounded
  200-line tail; no stage is inferred from log text.
- Scan budgets vs core deadlines: turbo 45 s core deadline vs 75 s
  candidate budget, verified 60 s vs 90–120 s foreign budgets
  (`prober.rs` strategy table) — coherent, first-success-wins.
- Xray config matrix: host Xray v26.11.9 `run -test` **passed** for
  builder-shaped configs: VLESS ws/grpc/xhttp/httpupgrade/kcp/tcp-http-header
  + TLS, VLESS tcp/xhttp + REALITY + Vision, VLESS kcp + PQ encryption
  (no TLS), VMess ws+TLS and tcp+none, Trojan ws+TLS and tcp+REALITY,
  SS aes-256-gcm / chacha20-ietf-poly1305 / 2022-blake3-aes-128-gcm /
  2022-blake3-aes-256-gcm (serverKey:userKey), chain (`dialerProxy`)
  variants of VLESS-ws, SS and VLESS-kcp, IPv6 server literal, pcs+vcn pin.
  Chain dialerProxy form is the correct v26 form
  (`XrayConfigBuilder.kt:482-486`); exit proof (pinned country exact,
  IR never accepted) is enforced before TUN.
- Xray process lifecycle: generation guard, unique credential config file
  per start, stale-file cleanup, reference kept until exit confirmed,
  start refused while a predecessor still holds the port
  (`XrayProcess.kt:49-190`). Aether has the same predecessor guard
  (`AetherProcess.kt:57-73,219-241`). Rapid switch cannot be "proven" by
  the previous core on the same port (token check + isRunning truth).
- No fake DNS / sniffing in the Xray config — consistent with the design
  (Tun2Socks feeds IP destinations, DNS answered via DoH through SOCKS,
  smart-routing by IP range). Absence is not a bug; domain-based routing
  is simply not available. No Xray stats/metrics/policy either; UI stats
  come from Tun2Socks counters, ping is a real trace + TCP-connect RTT
  through the SOCKS (`TunnelProber`), which is honest.
- IPv6: TUN routes `::/0` only to reject fast in Tun2Socks; Xray DNS is
  `UseIPv4`; Aether `--dual` therefore only widens gateway scanning.
  No IPv6 leak path found; IPv6 destinations fail closed to IPv4 fallback.

## Findings

### P1-1. Direct Xray config with unresolved hostname falls back to the system resolver (leak + filter + rebinding), contrary to the code comment

Evidence: `WallWebVpnService.kt:3682-3709` — "A null here is not fatal:
Xray then resolves the hostname through the outbound itself", then
`XrayConfigBuilder.build(..., serverIpOverride = serverIp /* may be null */,
chainSocksPort = null)` for direct mode. In Xray v26.11.9 that is false for
direct mode: with no `sockopt.domainStrategy`, `DialSystem`
(`third_party/xray-core/transport/internet/dialer.go`) passes the domain
destination to the Go system dialer (`system_dialer.go`, `net.Dialer`),
i.e. Android's local resolver. The builder's `dns` section
(`XrayConfigBuilder.kt:45-63`, DoH 1.1.1.1 routed to `proxy`) does **not**
resolve the proxy server's own hostname. Consequences on exactly the path
where the DoH racer already failed (filtered network): the config server
name is queried on the local/filtered resolver (leak of which config
server is being used, likely poisoned answer), and a public hostname
resolving to a private/loopback address bypasses the non-public-server
rejection (`V2RayConfig.kt:110-122`) because that check only sees the
hostname. Same fallback exists in `ConfigChecker.realDelay`
(`serverIpOverride = ip`, may be null) and batch (`serverIps` entries may
be null). Chain mode is **not** affected: the domain destination is handed
to the `chain` SOCKS outbound and resolved by Aether inside WARP.

Suggested fix: in direct mode, treat `serverIp == null && !config.isIpServer`
as a failed try (next config / honest "could not resolve" reason) instead
of starting Xray with a hostname; or set
`streamSettings.sockopt.domainStrategy = "ForceIPv4"` so Xray's built-in
DNS (already routed to `proxy`… which is circular for the server name —
so the fail-the-try option is the correct one). Apply the same rule in
`ConfigChecker` single/batch. Fix the comment either way.

### P1-2. Aether gateway cache is keyed by carrier only, not by exit-loc policy — foreign hunt reuses the nearest/IR gateway and burns its budget re-rejecting it

Evidence: `AetherProcess.kt:96-98,143-180` — cache key is
`lastconn-cache-<carrier>.toml`; `exitLoc` is not part of the key.
`masque_h2` (no exit-loc) and `masque_foreign` (allowlist,
`AutoBestEngine.kt:84-87,116-122`) share carrier `masque-h2`; plain
MASQUE h2 and `gool` (`--exit-loc !IR`, `AutoBestEngine.kt:104-108`)
share it too. The core saves lastconn when a peer is *selected*, before
the tunnel/exit is proven (`lib.rs` run_masque: `lastconn::save` then
tunnel), and on exit-loc rejection its loop retries the same
last-known-good peer first, resting it only after 3 short tunnels
(GatewayStrikes). So after any successful nearest connect, the next
Foreign connect quick-reconnects to the IR-exit gateway, gets rejected
by `--exit-loc`, retries it up to 3× (each settle lookup up to 10 s),
and only then scans — inside a 120 s budget that was sized for scanning.
The reverse also happens: a foreign-proven gateway is overwritten by the
next nearest connect. `invalidateLastConnCache()` is only called on the
h3 retry path, not on exit-loc rejection.

Suggested fix: include the exit-loc policy in the cache key, e.g.
`lastconn-cache-<carrier>-<exitLoc?.hashCode() ?: "any">.toml`, threading
`exitLoc` through `restoreLastConn`/`snapshotLastConn`/
`invalidateLastConnCache` (store the active policy next to `lastCarrier`).
That preserves fast foreign reconnect *and* fast nearest reconnect.

### P2-1. REALITY + ws/httpupgrade/kcp configs pass `unsupportedReason` but Xray refuses to load them

Evidence: host `run -test` on builder-shaped configs:
`vless-ws-reality`, `vless-httpupgrade-reality`, `vless-kcp-reality`,
`vmess-ws-reality` all exit 23 — "REALITY only supports RAW, XHTTP and
gRPC for now". `V2RayConfig.unsupportedReason` (`V2RayConfig.kt:105-225`)
checks REALITY pbk/sid but not the transport combination, and the builder
emits the combination verbatim (`XrayConfigBuilder.kt:261-470`).
Impact: such a config can be marked alive by TCP check, wastes one of the
5 connect tries with a generic timeout reason, and in a real-ping batch
kills the whole chunk instance (bisect-retry isolates it, so batch
survives, but at extra cost). REALITY+ws is common in public lists.

Suggested fix: in `unsupportedReason`, after the REALITY block add
`if (security == "reality" && network !in setOf("tcp","raw","xhttp","splithttp","grpc")) return "reality on unsupported transport: $network"`.

### P2-2. No kill-switch during reconnect; TUN is closed first and traffic goes direct for the whole ladder

Evidence: `scheduleReconnect` (`WallWebVpnService.kt:336-421`) calls
`teardownConnection` each attempt, which closes the TUN fd
(`WallWebVpnService.kt:3515`) before re-probing; initial connect likewise
establishes TUN only after proof. Until the winner is proven (foreign
ladder can run minutes), app traffic is direct. The only kill-switch is
Android's always-on/lockdown, which the settings text does describe
honestly (`strings.xml` settings_always_on_desc) — but it is off unless
the user enables it in system settings, and nothing in the connect/
reconnect UI says traffic is unprotected meanwhile. In-place Aether
failover is better (TUN stays up, blackholes to the dead port, then
flows via the candidate once its tunnel is up — foreign candidates are
exit-loc-enforced in-core before serving, so no IR-exit window there).

Suggested fix: either keep a blocking TUN (establish TUN to a dead
SOCKS port / Tun2Socks paused) during reconnect attempts, or surface
"reconnecting — traffic is not protected unless Android lockdown is on"
in the reconnect notice. The blocking-TUN option matches the failover
behaviour users already get.

### P2-3. Smart-routing direct bypass also applies to chain/config sessions — "exit = config country" is not true for Iranian/LAN destinations

Evidence: `establishTun` is shared by all SOCKS routes and always passes
`directBypass = { LAN/private || (Prefs.smartRouting && IranRoutes.isIranian) }`
(`WallWebVpnService.kt:2549-2556`), with `smartRouting` defaulting to
true (`Prefs.kt:621-624`). For Aether-nearest that is the advertised
feature; for «پروکسی زنجیره‌ای»/«اتصال کانفیگ» with a pinned country,
Iranian-range destinations silently exit direct (real IP) while the UI
shows the pinned country. LAN bypass is reasonable everywhere; the
Iran-range bypass in a pinned-country session is a honesty/privacy
surprise.

Suggested fix: pass `directBypass` per route — LAN/private only for
XRAY_CONFIG/XRAY_CHAIN (and arguably foreign-exit Aether), Iran-range
bypass only for nearest/Auto sessions; or label the pinned-country UI
"except Iranian sites (smart routing)".

### P2-4. Unauthenticated loopback SOCKS ports are usable by any app on the phone

Evidence: Aether `--bind 127.0.0.1:1819` (core accepts every client
without authentication — `third_party/aether/aether/src/socks.rs:127`
warns about exactly this), Xray socks inbound `auth: "noauth"` on
10808 (`XrayConfigBuilder.kt:33-42`), plus ephemeral real-ping batch
ports. Android does not isolate loopback per app, so any installed app
can send traffic through the tunnel/config (bypassing per-app rules,
spending the public config's quota, learning the exit IP) while
connected. This is the common v2rayNG-pattern trade-off and Aether
offers no SOCKS auth to enable, but Xray does support socks accounts.

Suggested fix: at minimum document it; optionally put a per-session
random user/pass on the Xray socks inbound and teach Tun2Socks/probes
to authenticate (Aether port would remain open — chain mode's first hop
is the exposed one). Do not claim per-app isolation while this stands.

### P2-5. Orphaned core after app-process death is never reaped; next connect bind-fails on 1819/10808

Evidence: neither `AetherProcess` nor `XrayProcess` records a pid or
checks port ownership; a fresh instance starts with `process = null`
and execs a second core. If Android kills the app process but the child
core survives (same UID, not guaranteed to be killed with the parent),
the orphan keeps 127.0.0.1:1819 (Aether holds the bind from startup)
and the identity dir; every subsequent candidate then fails as
"core failed" with no recovery short of force-stop/reboot. Diagnostics
has the same shape (separate `AetherProcess` instance, guarded by
state checks with a check-then-start race, `Diagnostics.kt:244-300`).

Suggested fix: persist child pid + start time in filesDir; on start,
if the SOCKS port is already bound and the recorded pid is alive and
not ours, kill it (same UID) before exec; if the port is bound by an
unknown owner, fail with that specific reason in diagnostics.

### P2-6. License/provenance in the APK is incomplete for both cores' dependencies

Evidence: `app/src/main/assets/licenses/aether/` contains the AGPL-3.0
`LICENSE` plus `license-texts/` (standard texts only — the generated
`THIRD-PARTY-NOTICES.txt` that `third-party-notices.py` produces is not
in the APK, so the Rust crates' copyright notices are absent);
`assets/licenses/xray/` contains only Xray's MPL-2.0 `LICENSE`, none of
the Go module dependency notices. Nothing in the app UI surfaces these
files (no reader of `assets/licenses/` in app code). Corresponding
source: `third_party/` and `jniLibs/` are gitignored; Aether is
reproducible from the pin in `BUILD-AETHER.md`, Xray from
`tools-build-xray.sh`, but `tools-build-aether.sh` itself neither
fetches nor verifies the pinned commit (it builds whatever checkout is
present, unlike the Xray script which clones + verifies HEAD) and the
Rust toolchain is unpinned ("stable").

Suggested fix: generate and ship Aether's THIRD-PARTY-NOTICES and Xray's
dependency notices (e.g. `go-licenses`), add a licenses screen or at
least a README pointer that matches reality, and make
`tools-build-aether.sh` clone/verify commit `d58f9d5…` like the Xray
script does. (Not legal advice; AGPL-3.0/MPL-2.0 notice duties are the
concern.)

### P3-1. `host` field is never validated/split — comma host lists and host:port become a bogus Host header and SNI

Evidence: parser stores `q["host"]` verbatim (`V2RayConfig.kt` parseVlessLike/
parseVmess); builder emits it as ws `headers.Host`, httpupgrade/xhttp
`host`, and as TLS/REALITY `serverName` fallback when `sni` is empty
(`XrayConfigBuilder.kt:284-300,340-470`). `unsupportedReason` validates
`sni` shape but not the host fallback. Host `run -test` loads
`serverName: "a.com,b.com"` / `"a.com:443"` fine — it then fails the
handshake mysteriously. Comma-separated host lists are a real public-list
spelling (clients pick one).

Suggested fix: normalize at parse time: `host = host.substringBefore(',').trim()`,
strip a trailing `:port` (reuse `cleanSni`), and validate the effective
serverName (sni ?: host ?: server) with `isValidSni` in
`unsupportedReason`.

### P3-2. PQ encryption validator accepts padding segments the core rejects at load

Evidence: `isValidPqEncryption` (`V2RayConfig.kt:495-516`) accepts any
segment <20 chars as padding. Core `ParsePadding`
(`third_party/xray-core/proxy/vless/encryption/common.go:223-256`)
requires `a-b-c` integer triples (first: a≥100, b,c≥35). Host test:
`mlkem768x25519plus.native.0rtt.100-200.<1184-byte key>` passes the app
validator, Xray exits 23 "invalid padding lenth/gap parameter".

Suggested fix: short segments must match `Regex("""\d+-\d+-\d+""")`
(and ideally the first-segment minimums); anything else is malformed.

### P3-3. SS links with transport/security params are silently downgraded to tcp/none

Evidence: `parseSs` forces `network = "tcp", security = "none"`
(`V2RayConfig.kt:1066-1071`) and ignores `type=`/`security=`/`host=`/
`path=` query params (only `plugin=` is kept and marked unsupported).
SS-over-ws/TLS without a plugin loads fine in Xray (host-tested
ss+ws+tls = OK) but the app will dial plain SS to a ws endpoint and
mark a working config dead.

Suggested fix: parse the same transport fields as vless-like for ss
(or, minimally, mark ss links carrying `type`/`security` params as
unsupported with that reason instead of silently mis-dialing).

### P3-4. Builder emits ignored/deprecated fields; error reasons are generic when a core dies at load

Evidence: `packetEncoding` is emitted into `streamSettings` where v26
has no such field (builder comment admits it is ignored,
`XrayConfigBuilder.kt:472-481`) — harmless but misleading; ws
`headers.Host` is deprecated in favour of `wsSettings.host` (host
`run -test` warning) and will break on a future core. `XrayProcess.start`
returns true on exec even if the config is load-invalid; the connect
path then reports `probe_fail_timeout` even when the core died instantly
(`WallWebVpnService.kt` tryConfigOnce proof loop), and `ConfigChecker`
comments claim "core refused this config" for an exec failure.
`buildBatch` DNS has no `tag`, unlike `build` — internal DNS queries in
a batch would default-route via the first outbound (currently dead
code in practice since destinations are IP literals, but inconsistent).

Suggested fix: drop the packetEncoding emission (keep the parsed field),
switch ws to `wsSettings.host`, return `probe_fail_core` when
`!xrayProcess.isRunning` at proof failure, and give batch DNS the same
tag+routing treatment or remove the dns block from batch.

### P3-5. Hardcoded Cloudflare DNS inside both cores ignores the user's DNS-service choice

Evidence: Aether `--dns 1.1.1.1,1.0.0.1` (`AetherProcess.kt:109`) and
Xray `dns.servers = [https://1.1.1.1/dns-query, 1.1.1.1]`
(`XrayConfigBuilder.kt:45-63`, batch likewise) regardless of
`Prefs.dnsServiceId` (Google/AdGuard/Quad9/OpenDNS choices exist,
`DnsServices.kt:52-86`). App DNS via Tun2Socks does honour the choice;
domain destinations handed to the cores (chain server name, SOCKS
domain requests) do not. Privacy-relevant for users who picked a
non-Cloudflare resolver on purpose.

Suggested fix: thread the effective DNS service into `AetherProcess.start`
and `XrayConfigBuilder.build/buildBatch` (iranOnly services already fall
back to Cloudflare in `dnsService()`).

### P3-6. arm64-only cores in a multi-ABI APK; README/research docs stale

Evidence: only `jniLibs/arm64-v8a` has `libaether.so`/`libxray.so`;
armeabi-v7a/x86_64 ship ByeDPI/OpenVPN only, so the APK installs on
those devices with Aether/Xray methods present but dead (honestly
reported at connect for Aether, `WallWebVpnService.kt:794-810`; Xray
via `binaryPresent`). `tools-build-aether.sh` defaults to building all
three ABIs although armeabi-v7a/x86_64 are known to fail in boring-sys
bindgen (`BUILD-AETHER.md`). `README.md` still says v0.3.0, "no configs
bundled/imported", and omits `tools-build-xray.sh`; `research-xray.md`
recommends the AndroidLibXrayLite AAR that the implementation
deliberately did not use (exec binary instead, for the libgojni clash —
the right call, but the doc now misleads).

Suggested fix: gate Aether/Xray method cards on binary presence (or ship
per-ABI splits), default the Aether build script to arm64-v8a, and
refresh README + add a superseded note to research-xray.md.

### P3-7. Coverage gaps (not bugs): newer Xray transports/protocols not parsed

Xray v26.11.9 also speaks hysteria/masque/xdrive transports and
Hysteria2 links; the parser only extracts
`vless|vmess|trojan|ss` (`V2RayConfig.kt` linkRegex) and rejects unknown
transports. Public catalogs increasingly carry hysteria2:// links,
which are currently invisible rather than shown unsupported. Optional
future work; no correctness issue today.

## Bottom line

Both cores are the latest stable upstream, correctly pinned, correctly
built (16 KB-aligned, stripped, exec-from-nativeLibraryDir), and the
integration is unusually careful about proof honesty and process
identity. The fixes worth doing first are P1-1 (direct-mode hostname
fallback to the system resolver) and P1-2 (exit-loc-blind gateway
cache), then P2-1 (REALITY transport check, one line) and the
kill-switch/smart-routing honesty items (P2-2/P2-3).
