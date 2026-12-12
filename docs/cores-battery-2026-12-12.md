# Cores data/battery pass — 2026-12-12 (v0.7.19 workstream)

Farham: «هسته ها رو بررسی کن و بهترش کن کم مصرف تر تو اینترنت مصرف کردن
همچنین مصرف باتریو کم کن». Builds on `data-usage-2026-12-12.md` (monitor
trace cadence already cut there). All byte figures are estimates from
header/probe math, not phone measurements. "Idle" = connected, no app
traffic, screen on, session stable (>~1 min). Before = v0.7.18 steady
state; after = this pass, stable cadence. First minute and any
failure/bad-ping period keep the old fast cadence.

## Bundled core versions (audited, none changed)

| Core | Bundled | Current? |
|---|---|---|
| Aether (MASQUE h2/h3, WG, gool/mim) | 2.4.0 (own core, third_party/aether v2.4.0) | own release train |
| Xray | Xray-core v26.11.9 (pinned tag) | recent (Nov-2026 scheme); currency not re-verified |
| Tor | 0.4.9.18 (libtor.so strings) | yes — latest stable, released 2026-12-02 |
| OpenVPN | OpenVPN3 3.11.8 (pinned) | recent; currency not re-verified |
| AmneziaWG | amneziawg-go v3.1.20261116, Go 1.25 | pinned Nov-2026 |
| ByeDPI (ciadpi) | commit 97bdf6b, no tag | unverified |
| DNS helper (DNSCrypt/DoQ) | own Go module, quic-go v0.66.0, Go 1.27.5 | recent |
| SoftEther / SSTP | own Kotlin implementations | n/a |
| Tun2Socks | own Kotlin | n/a |

No core binary was rebuilt in this pass; Aether tuning below is via
its documented env knobs from Kotlin.

## What was wasting idle data/battery

1. **Monitor probed a healthy tunnel every 10 s forever.** Each cheap
   cycle is a real TCP connect through the tunnel (2 attempts), full
   TLS trace every 120 s. Tor paid 720 stream opens/h, ByeDPI/OpenVPN
   the same on the direct path.
2. **Aether core defaults:** h2 PING keepalive every 15 s, WG
   persistent keepalive 5 s, WG stale-dead at 10 s silence (lost
   health-probe replies → reconnect+rescan storm), exit-loc re-check
   trace every 60 s when a foreign-exit policy is set.
3. **Aether WG health probe every ~3 s** (DNS query inside the tunnel,
   `WG_HEALTHCHECK_INTERVAL` const in wireguard.rs, no env knob):
   ~1200 probes/h ≈ 310 KB/h — now the dominant idle cost of the WG
   carrier. Needs a core change (env knob / 15 s interval); flagged,
   not fixable from Kotlin.
4. **Tun2Socks sweep thread woke 10×/s forever**, iterating all flows
   even with an idle tunnel (36,000 wakeups/h).
5. **Stats job:** 1 s loop forever (screen off too), battery-state
   binder IPC every second, StateFlow publish every second even when
   totals/speed were unchanged (UI recompose wakeups).
6. **SoftEther reader** 5 s socket timeout = 720 idle wakeups/h;
   **SSTP echo** every 20 s; **OpenVPN ping 10**; **Tor** default
   30 s proactive circuit building; **DNS-only monitor** 30 s;
   **ResolverRacer** 5 ms busy-poll during connect races.

Already good, unchanged: no wake locks anywhere, no exact alarms
(Doze-friendly; foreground service only), log levels warning
(Aether/Xray), Tor `DormantClientTimeout 10 minutes` + log rotation,
DNS answer/negative/in-flight cache in Tun2Socks, TUN MTU 1400
(AWG 1280 — raising risks fragmentation, left), VPN Gate feed
12 h min interval, config country-retry deferred while connected
(previous pass), notification text dedupe.

## Changes (Kotlin only)

- **Monitor stable stretch** (`WallWebVpnService.startMonitor`):
  after 6 clean cycles (~1 min) cycle 10 s → 30 s (60 s screen-off
  or battery-constrained; constrained+screen-off unstable stays
  90 s as before), full trace 120 s → 300 s, cheap RTT attempts
  2 → 1. Any failure or bad sample resets to fast cadence
  immediately; failure still re-arms full trace at once; core-death
  still checked every cycle. Trade-off, documented: while healthy,
  worst-case dead-tunnel declaration ~90 s (3 failed cycles at
  30 s) vs ~30 s before; exit-country drift seen within 300 s
  instead of 120 s. Kill-switch/DNS protections untouched.
- **Aether env** (`AetherProcess.start`): h2 keepalive 15→45 s
  (timeout 20→30 s), WG keepalive 5→25 s, WG stale 10→30 s,
  exit-loc check 60→300 s. App monitor probes on top; 45 s is well
  inside TCP NAT lifetimes.
- **Stats job:** screen-off cadence 1 s → 5 s (totals are counter
  reads, stay exact), battery-constrained cached 30 s, publish
  skipped when totals unchanged and speed is zero.
- **Tun2Socks sweep:** 100 ms only while a flow has unacked data or
  FIN pending (RTO needs it); otherwise 1 s.
- **SoftEther:** read timeout 5 s → 15 s (keepalive at first wake
  after 15 s send-silence, i.e. 15–30 s; dead-peer 60 s silence
  detected ≤75 s; DHCP renew granularity 15 s, lease/2 margin ok).
- **SSTP:** echo cadence 20 s → 30 s, dead after 3 silent rounds
  (~90 s vs 60 s).
- **OpenVPN:** `ping 10` → `ping 20` in all 3 profiles,
  `ping-restart 60` unchanged (server push may override anyway).
- **Tor:** `NewCircuitPeriod 60` (default 30).
- **DNS-only monitor:** 30 s → 60 s, but 15 s confirm after a
  failure (dead resolver surfaces in ~75 s).
- **ResolverRacer:** poll 5 ms → 25 ms (≤20 ms added to a
  seconds-bounded race).

Not changed, with reasons: AmneziaWG keepalive 25 s (native config,
standard NAT value), Xray tcpKeepAliveIdle 60/interval 30
(`XrayConfigBuilder`, outside this workstream's scope), QUIC h3
keepalive 20 s (hardcoded in core, no env knob), MTUs, scan budgets
(connect-time, field-proven), feed fetches (12 h floor already).

## Idle cost before → after (estimate, screen on, stable)

Probe unit costs (wire, both directions): cheap RTT connect ≈0.3 KB,
full TLS trace ≈6 KB, h2 PING ≈0.12 KB, QUIC ping ≈0.15 KB, WG
health DNS probe ≈0.26 KB, keepalive/echo/ping ≈0.1–0.15 KB.

| Method | Probes/h before → after | Idle KB/h before → after |
|---|---|---|
| Aether MASQUE h2 | ~990 → ~200 | ~425 → ~120 (exit-loc policy: ~475 → ~130) |
| Aether MASQUE h3 | ~930 → ~300 | ~450 → ~140 (QUIC ping hardcoded) |
| Aether WireGuard | ~2190 → ~1400 | ~710 → ~420 (core 3 s health probe dominates) |
| AmneziaWG | ~1130 → ~260 | ~415 → ~130 |
| Xray config | 120 traces → 40 | ~720 → ~240 |
| Xray chain (via MASQUE h2) | ~360 → ~120 | ~850 → ~285 |
| OpenVPN (Gate/Book) | ~1110 → ~300 | ~450 → ~140 |
| SSTP | ~930 → ~240 | ~425 → ~130 |
| SoftEther | ~990 → ~280 | ~420 → ~125 |
| Tor | ~750 streams → ~120 | ~650–750 → ~180–250 (incl. circuit/dir est.) |
| ByeDPI | ~750 → ~120 | ~395 → ~110 |
| DNS-only | 120 → 60 | ~24 → ~12 |
| DNS helper | on-query only | ~0 idle (cached upstream) |

Screen-off stable is roughly half the "after" column again
(60 s monitor cycle). First minute after connect and any unstable
period run at the old cadence by design.

CPU wakeups/h at idle: Tun2Socks sweep 36,000 → 3,600; monitor
cycles 360 → 120; SoftEther reader 720 → 240; battery IPC
3,600 → 120; stats loop screen-off 3,600 → 720; StateFlow
publishes while idle 3,600 → ~0.

## Honest limits

- Estimates, not phone measurements; radio tail energy (the real
  battery cost of a probe) depends on carrier/rat and is not
  quantified here — fewer, batched probes is the lever either way.
- WG carrier stays the most expensive idle method until the core
  health-probe interval gets a knob; MASQUE h2/h3 or AmneziaWG are
  ~3× cheaper idle.
- Degraded/dead detection is slower while healthy (above); it
  returns to fast cadence on the first bad sample.

## Per-core zero-to-hundred checklist (for the final audit)

Status key: PASS = code-audited this round, no change needed;
FIX = changed this pass (above); GAP = known, needs core/phone work.
Nothing here is a phone verdict — field test still decides.
Common to all tunnel methods: foreground service, no wake lock, no
exact alarms; kill-switch = blocking TUN placeholder
(`blockingOnly`, RST/SERVFAIL/ICMP-unreachable, nothing forwarded)
when `Prefs.killSwitch` is on and the tunnel is down/reconnecting;
monitor = cheap RTT cycle + periodic full trace, 3 failures or
core-death = dead, bad-ping hysteresis = degraded → failover with
switch cooldown; stable stretch (FIX) applies to every method.

### Aether MASQUE h3 / h2 (WARP, exit usually IR; foreign via gool/mim)
- Version: 2.4.0. Config shape: CLI args (`--masque --h3/--h2
  --fragment`, `--bind 127.0.0.1:SOCKS`, `--config aether.toml`,
  `--scan`, `--dual`, `--quick-reconnect`, `--dns`, `--log-level
  warning`, optional `--exit-loc`) + env (FIX: keepalive/stale/
  exit-loc knobs). Per-carrier lastconn gateway cache.
- Connect/proof: gateway scan or quick-reconnect cache; proof =
  HTTPS trace through SOCKS (warp=on, exit country), awaitReady
  350 ms poll. Reconnect: core-internal + app failover ladder.
- Degraded: monitor RTT/trace; IR-escape check on foreign routes.
- DNS: chosen service passed to core; TUN DNS via Tun2Socks cache
  + DoH-or-tunnel, no clearnet fallback. Kill-switch: common.
- Data/battery: FIX (h2 ping 45 s, exit-loc 300 s, monitor
  stretch). GAP: h3 QUIC keepalive 20 s hardcoded in core.
- Verdict: PASS with FIX applied.

### Aether WireGuard (`--wg --fragment`)
- Version/config: same core/CLI shape as MASQUE, WG carrier cache.
- Connect/proof/reconnect/degraded/DNS/kill-switch: as MASQUE.
- Data/battery: FIX (keepalive 25 s, stale 30 s) but GAP: core
  dataplane health DNS probe every ~3 s (~310 KB/h idle, no env
  knob) — the one big remaining idle cost; needs core change.
- Verdict: PASS functionally; GAP on idle cost.

### AmneziaWG (obfuscated WG to WARP, exit usually IR)
- Version: amneziawg-go v3.1.20261116. Config shape: generated
  `core.conf` (keys, endpoints proven-first, jc/jmin/jmax junk,
  mtu=1280, socks port, dns, endpoint budgets 6 s/4 s).
- Connect/proof: endpoint ladder with budgets; same SOCKS trace
  proof + TUN plumbing as Aether. Reconnect/degraded: common
  monitor; core-death via process liveness.
- DNS/kill-switch: common. Data/battery: keepalive 25 s native
  (PASS, standard); monitor stretch FIX applies.
- Verdict: PASS.

### Xray config (direct) + proxy chain (config inside Aether)
- Version: Xray-core v26.11.9. Config shapes: generated JSON
  (loglevel warning; VLESS/VMess/Trojan/SS/Hysteria2 etc. via
  ConfigCatalog — sources/caps are the configs workstream);
  chain = Xray outbound dials through Aether SOCKS.
- Connect/proof: catalog candidate → real-ping head → proof trace
  through Xray SOCKS (httpsLatency, SOCKS-accept not trusted),
  pinned-country exit must match, IR exit rejected; up to 10
  tries, pool re-read between attempts. Direct mode refuses
  system-resolver fallback for the server name (leak guard).
- Reconnect/degraded: monitor timedTrace (every 3rd cycle) +
  full trace; pinned-country drift = failure; chain also gates
  on Aether liveness. DNS: DoH through outbound (IP-literal form
  when available), TUN DNS common. Kill-switch: common.
- Data/battery: FIX via monitor stretch (traces 120/h → 40/h
  stable). Note: tcpKeepAliveIdle 60/interval 30 lives in
  XrayConfigBuilder (outside this scope) — reasonable, PASS.
- Verdict: PASS with FIX applied.

### OpenVPN — VPN Gate + VPNBook (own TUN, app rides it)
- Version: OpenVPN3 3.11.8. Config shapes: generated profiles —
  generic (AEAD), classic (AES-128-CBC/SHA1 for SoftEther-generated
  VPN Gate profiles), VPNBook; `remote-cert-tls server`,
  `redirect-gateway def1`, tun-mtu 1400, mssfix 1360, ping/
  ping-restart (FIX: ping 20). Server-pushed MTU clamped 1280–1500.
- Connect/proof: probe disconnects before winner (no TUN held in
  ask mode); proof = direct trace through TUN, exit must be
  foreign (IR = escaped = failure), VPNBook country must match.
- Reconnect: core-internal renegotiation with 90 s grace
  (auth/decrypt failure latches = dead, no grace); dead VPN Gate
  session tries next servers in place before full ladder.
- Degraded: common monitor (direct RTT/trace). DNS: pushed
  servers into TUN builder. Kill-switch: common placeholder when
  TUN down.
- Data/battery: FIX ping 20 + monitor stretch.
- Verdict: PASS with FIX applied.

### SSTP (VPN Gate, own Kotlin PPP/SSTP, own TUN)
- Version: own implementation. Config shape: TLS to server,
  PPP LCP/IPCP, MRU 1400, echo keepalive.
- Connect/proof: per-server budget in ladder; proof = direct
  trace, foreign exit required. Reconnect: next-server/failover
  via monitor (core-death = reader/pump death).
- Degraded: common monitor + echo dead-peer (FIX: 30 s cadence,
  dead ~90 s). DNS: IPCP-provided into TUN. Kill-switch: common.
- Data/battery: FIX echo cadence + monitor stretch.
- Verdict: PASS with FIX applied.

### SoftEther (VPN Gate, own Kotlin, own TUN, DHCP/ARP inside)
- Version: own implementation. Config shape: TLS session,
  Ethernet frames, DHCP lease (renew at lease/2), keepalive
  blocks, TUN MTU 1400.
- Connect/proof: per-server budget (20 s, DHCP+ARP); direct
  trace proof, foreign exit. Reconnect/degraded: common monitor;
  dead-peer = 60 s receive silence (FIX: detected ≤75 s at 15 s
  read timeout). DNS: DHCP-provided. Kill-switch: common.
- Data/battery: FIX read-timeout wakeups 720/h → 240/h +
  monitor stretch.
- Verdict: PASS with FIX applied.

### Tor (bridges via Moat/PT, exit-country pinning)
- Version: 0.4.9.18 = latest stable. Config shape: generated
  torrc (DNSPort, AutomapHosts, VirtualAddrNetwork 10.192.0.0/10,
  ClientOnly, AvoidDiskWrites, DormantClientTimeout 10 min,
  SafeLogging, Log notice w/ rotation, GeoIPFile, UseBridges +
  ClientTransportPlugin + sanitized Bridge lines, ExitNodes +
  StrictNodes when pinned; FIX: NewCircuitPeriod 60).
- Connect/proof: DisableNetwork 1 → control conn → SETCONF exit
  → bootstrap % polling; proof = trace through Tor SOCKS
  (loc=T1 not treated as country), latency warm-up attempts.
- Reconnect/degraded: common monitor with Tor-specific ping
  thresholds (only >3000 ms counts bad); core kept across
  probe→winner. DNS: Tor DNSPort via TUN (10.192.0.1), automap.
  Kill-switch: common.
- Data/battery: FIX monitor stretch (720 → ~120 stream opens/h
  stable) + NewCircuitPeriod. GAP: monitor probes keep Tor from
  ever going dormant while connected — accepted, dormancy would
  fight the connected state; revisit only with phone data.
- Verdict: PASS with FIX applied.

### ByeDPI (ciadpi, light mode, direct exit = IR)
- Version: commit 97bdf6b (no tag — GAP: pin/record upstream
  version at next core rebuild). Config shape: strategy argv
  allowlist, SOCKS5 on local port, strategies refreshed/probed
  per network, winner remembered per network key.
- Connect/proof: strategy probe = real HTTPS through ciadpi
  (generate_204 + Wikipedia), winner left running; failure
  stops ciadpi before Aether probes. Degraded: common monitor;
  failure records strategy failure + reconnect. DNS: DoH-or-fail
  only (plain DNS through ciadpi is DPI-visible). Kill-switch:
  common TUN placeholder.
- Data/battery: no core keepalive (direct); FIX monitor stretch.
- Verdict: PASS; version-pin GAP noted.

### DNS helper (DNSCrypt / DoQ) + DNS-only mode
- Version: own Go module (quic-go v0.66.0). Config shape: chosen
  DNS service (DnsServices), helper process for DNSCrypt/DoQ,
  ResolverRacer for plain/DoH racing (FIX: 25 ms poll).
- Connect/proof: DNS-only TUN + forwarder probe; monitor FIX:
  60 s cadence, 15 s confirm after failure, 2 failures = stop
  with error (no fake-connected). DNS protections: no plain-DNS
  fallback in DNS-only/anonymous modes, cache + negative cache
  in Tun2Socks, oversize responses fitted to TUN MTU.
  Kill-switch: DNS-only failure stops the tunnel rather than
  leaking to system DNS.
- Data/battery: on-query only, ~0 idle; probe 120/h → 60/h.
- Verdict: PASS with FIX applied.

### Tun2Socks (shared data plane: Aether/AWG/Xray/Tor/ByeDPI/DNS)
- Own Kotlin. Config shape: TUN MTU 1400, app excluded via
  addDisallowedApplication (no routing loop; OpenVPN/SSTP/
  SoftEther are the deliberate exception), blocking mode for
  kill-switch, smart-routing snapshot for LAN DNS.
- Coverage: TCP flow table with RTO retransmission (FIX: sweep
  100 ms only with unacked/FIN flows, else 1 s), UDP idle sweep
  60 s, DNS cache/negative/in-flight dedupe, global buffered-byte
  budget, IPv6 fast-reject, ICMP frag-needed at MTU 1400.
- Verdict: PASS with FIX applied.
