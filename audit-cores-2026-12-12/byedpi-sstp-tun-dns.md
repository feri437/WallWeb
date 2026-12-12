# Audit — ByeDPI + MS-SSTP + Tun2Socks/TUN + DNS (v0.7.11, 7d45f45)

Audit-only, 2026-12-12. No code edited, no APK built. Static read of the listed
files + `Prefs.kt` learning/pins, `AetherProcess.kt` TunnelProber, tile, manifest.
Severity: P0 = leak/fake-connected/data loss by default · P1 = real bug, common
path · P2 = real bug, narrower path / honesty gap · P3 = minor/robustness.

## Version currency verdict

- **ByeDPI: current.** Embedded `third_party/byedpi/main.c:32` `#define VERSION
  "17.3"`, shipped `libbyedpi.so` strings agree, built by `tools-build-byedpi.sh`
  (NDK r28c, API 29, 16 KB pages, stripped, 3 ABIs). Upstream hufrea/byedpi
  latest tag is **v0.17.3** (published 2025-09-22; corroborated by FreshPorts
  net/byedpi 0.17.3, AUR byedpi 0.17.3-1, winget hufrea.byedpi 0.17.3 — checked
  2026-12-12). No newer release, no known CVE found. Nothing to upgrade.
  Gaps (P3): no upstream tarball checksum/commit recorded for the vendored
  tree, and build artifacts (`*.o`, `ciadpi`) are committed in
  `third_party/byedpi/` — a rebuild diff can't prove the tree is pristine
  v0.17.3. Fix: record tag + SHA-256 (FreshPorts distinfo:
  `0a9cb858…262566c`) in the build script, gitignore artifacts.
- **SSTP: in-app reimplementation, no version to be current with.**
  `SstpRoute.kt:47-52` — compact client adapted from Open SSTP Client
  (KOBAYASHI Ittoku, MIT, license shipped in assets). No upstream commit/date
  recorded (P3 provenance gap). MS-CHAPv2/MD4/HLAK/crypto-binding are
  hand-rolled here, so correctness rests on this file, not upstream fixes.
- **Tun2Socks/DNS: in-app.** No external core; findings below are the currency.

## Findings

### P1

1. **No kill-switch during reconnect / SSTP-OpenVPN in-place recovery — traffic
   leaks direct.** `WallWebVpnService.kt:351` scheduleReconnect tears down
   (TUN fd closed in teardownConnection) *before* backoff+ladder, which can run
   minutes (ladder budgets sum to ~20 min cap, AutoBestEngine TOTAL_BUDGET_MS).
   Same window in monitor in-place SSTP/OpenVPN recovery: old TUN dies in
   `SstpRoute.connect()`→stop, new TUN only after handshake+proof. Android
   always-on lockdown would cover it, but the app itself doesn't hold a
   blackhole TUN. Aether in-place failover does keep the TUN (good).
   Fix: keep/re-establish a placeholder TUN (routes + DNS, drop-all forwarder)
   during reconnect, or document+prompt for always-on lockdown.

2. **Tun2Socks uplink ACKs before delivery; advertised window ≥ queue cap →
   flows RST under backpressure instead of slowing.** Window 65535<<3 =
   524,280 (`Tun2Socks.kt:772`, OUR_WINDOW_SCALE=3) vs MAX_WRITE_QUEUE_BYTES
   512 KiB, and ACK is sent on enqueue (`:501-502`), so the client window
   slides as fast as the TUN reader queues; a slow SOCKS writer fills the
   queue and `enqueueToSocket` RSTs a healthy flow. Fix: advertise window
   ≤ queue cap, ACK only as writer drains (or shrink window as queue fills).

3. **Tun2Socks downlink `unacked` retention unbounded + zero-window violation.**
   Reader waits only while `unackedBytes >= max(clientWindow, MSS)` and only
   30 s (`:688-689`), then sends a full 1360 B chunk anyway — into a zero
   window (dropped by kernel, retransmit-only-oldest recovery) and, with a
   large scaled client window (up to 1 GiB), retains every unacked segment in
   heap with no cap. A stalled/dead client app = memory growth per flow.
   Fix: hard cap unackedBytes (e.g. 512 KiB) with socket backpressure;
   zero-window probe = 1 byte, no 30 s override.

4. **DNS resolution path can head-of-line block all DNS for ~40 s.**
   `dnsResolve` fallbacks are sequential: DoH 8 s → DNS-over-TCP (10 s connect
   + 8 s read) → UDP ASSOCIATE (8+8 s) on a 48-thread pool with
   SynchronousQueue; rejections are silently dropped (`handleUdp` ignores
   safeExecute result). No in-flight dedup. A dead DoH + dead resolver = pool
   saturated, every app's DNS blackholed. DnsOnlyForwarder same shape
   (32 threads, DoH 4 s + UDP 3 s + TCP 3 s + secondary 6 s ≈ 16 s/query, no
   cache/dedup). Fix: race DoH vs TCP, cap total per query ~8 s, dedup
   identical in-flight queries, add cache to DNS-only.

5. **DNS-only mode blackholes ALL IPv6, silently.** Builder routes `::/0`
   into the TUN (`WallWebVpnService.kt` startDnsOnly, ~:4600) but
   `DnsOnlyForwarder.handle` drops every non-IPv4 packet with no RST/ICMPv6
   unreachable (unlike Tun2Socks fast-reject). Dual-stack apps stall on
   Happy Eyeballs; v6-only hosts break; mode claims CONNECTED. Fix: reuse
   Tun2Socks' IPv6 RST/unreachable builders, or don't route ::/0 and accept
   the v6-DNS leak explicitly. (SSTP TUN has the same silent v6 drop —
   `SstpRoute.kt` pumpLoop/readerLoop — P2 there since full-tunnel fallback
   is the intent; still add fast-reject.)

6. **DNS-only answer not size-fitted; TCP DNS dropped without RST.**
   `DnsOnlyForwarder.buildUdpReply:278` writes payload up to 65,535 B into a
   1400-MTU TUN with DF — oversize (EDNS/DNSSEC/TXT) answers vanish, client
   retries identically forever; total-length put16 wraps >65,535.
   TCP/53 packets are dropped silently (`:159`) — a stub resolver that fell
   back to TCP after TC hangs to timeout instead of getting RST/forwarding.
   Tun2Socks.fitDnsResponse already does the right thing. Fix: fit+TC like
   Tun2Socks; RST or forward TCP DNS.

### P2

7. **SSTP IPCP ACKs every server option, incl. IP-Compression (VJ).**
   `SstpRoute.kt:787` "acking is harmless" is false for option 2: server may
   then send VJ-compressed TCP (PPP 0x002d), which readerLoop drops → TCP
   dead inside a "connected" tunnel. Fix: ACK only known options (3, 129,
   131), Configure-Reject the rest. Same class: LCP Nak resends identical
   options (MRU/magic never adjusted) → loop to deadline; frameId exceeds
   255 after many retransmits so ACK id match (`id == lcpId`, :600/:766)
   can never succeed.

8. **SSTP dead-peer detection absent.** Post-connect `tls.soTimeout = 0`
   (:261), client never sends SSTP Echo-Request; a silently dead NAT/server
   leaves reader blocked forever. Only the service monitor (10 s probe,
   2 failures) catches it — acceptable, but `isConnected` lies between.
   Fix: periodic echo + read timeout, or document monitor as the detector.

9. **SSTP TOFU pinning is weaker than it reads.** Cert chain/hostname/expiry
   unchecked (self-signed volunteers — unavoidable), pin per feed hostname
   only, and pinning after "successful auth" adds little: credentials are the
   public vpn/vpn, so a first-connect MITM can complete MS-CHAPv2, derive
   HLAK, satisfy crypto binding, and get its cert pinned permanently.
   Bare CHAP Success (<42 B) also skips authenticator verification.
   Inherent to VPN Gate; fix is honesty: label first-connect trust in UI/docs,
   pin key = host+IP, check cert expiry.

10. **SSTP stop-during-establish race can leave isConnected/isRunning true on
    a dead session.** Between the gen check after `builder.establish()` and
    `running.set(true)/isConnected=true` + pump start, a concurrent stop()
    increments generation and closes fields that aren't set yet; pumps then
    exit immediately and stale `onPumpDeath` deliberately doesn't clear the
    flags. Monitor coreDied (`!sstpRoute.isRunning`) would read false.
    Narrow window; fix: re-check gen after publishing flags, clear flags in
    onPumpDeath when fd/socket were ours.

11. **Tun2Socks ignores IP fragmentation.** `handlePacket` never checks
    MF/offset: non-first fragments are parsed as TCP/UDP headers (garbage
    RSTs/datagrams), first-fragment payload is ACKed as a complete segment →
    permanent stream hole. Large DF=0 UDP datagrams fragment at the TUN MTU.
    Fix: drop fragments + ICMP frag-needed, or reassemble.

12. **LAN/private DNS + LAN destinations always direct, even with smart
    routing off.** `establishTun` directBypass: site-local/link-local always
    direct; `Tun2Socks.kt:832` LAN resolver queries go direct UDP. A query to
    10.10.34.x (filter sink range, site-local) is sent direct and its answer
    trusted — sinkhole rejection (DnsResponseCheck) is not applied on this
    path, nor in Tun2Socks dnsResolve generally (only DNS-only/DnsPing/
    ResolverRacer validate). DoH-through-tunnel makes the main path safe;
    fallback DNS-over-TCP to the TUN resolver via SOCKS is also safe. Fix:
    apply DnsResponseCheck in dnsResolve/dnsDirect; make LAN-direct follow
    the smart-routing toggle or label it.

13. **DoH hostname resolution leak (DNS-only + possibly Tun2Socks).**
    DnsOnlyForwarder queryViaDoh opens `https://cloudflare-dns.com/…` direct
    from the excluded app process: system DNS lookup leaks and can be
    sinkholed, killing DoH before fallback. Tun2Socks dnsViaDoh goes through
    SOCKS with a hostname URL — whether Android's SOCKS impl resolves locally
    or sends the domain to the proxy needs on-device verification.
    ResolverRacer already does this right (IP literal + Host + no-SNI race).
    Fix: IP-literal DoH endpoints everywhere (DnsServices dohUrl → ip+host).

14. **ResolverRacer plain-DNS last resort usually never runs.** DoH race
    consumes the whole deadline when endpoints hang (filtered), then
    `resolve()` returns null before plain tasks start. Also: positive cache
    10 min regardless of record TTL; cache not invalidated on network change
    (clearCache only from config refresh paths); AliDNS/DNSPod DoH HTTP/1.1
    support unverified (Quad9/Mullvad were removed for exactly this — verify
    223.5.5.5/dns.alidns.com and 1.12.12.12/doh.pub or they burn race slots).
    Fix: reserve a slice of deadline for plain, cache min(TTL,10 min),
    clear on network-key change.

15. **DNS cache correctness (Tun2Socks).** Key ignores EDNS (DO bit/ECS/
    bufsize in OPT) — DNSSEC-stripped and DO answers share entries; TTL
    clamped to ≥10 s caches TTL-0 records; cached TTLs never aged, so the
    stub resolver re-caches at full TTL each hit. Fix: include DO bit in key,
    clamp min 0, decrement TTLs on serve (or cap cache at 60 s).

16. **DNS-only has no monitor.** After the one validated probe, CONNECTED is
    permanent: resolver death, network change (explicitly ignored) and
    forwarder death never surface; notification/tile stay "connected".
    Fix: periodic probe like startMonitor, demote state on repeated failure.

17. **ByeDPI success bar can pass on an unblocked network.** Strategy passes
    on google+wikipedia HTTPS, then trace success with any exit (IR expected).
    TLS cert validation stops hijack forgery, but if those two sites simply
    aren't blocked, light mode claims CONNECTED while other blocked sites
    still fail; monitor only re-probes 1.1.1.1 trace. Honest label exists in
    code; ensure UI says "light mode, IP unchanged" at connect time, and
    consider adding a known-blocked probe host. Also ByeDPI best-strategy
    memory (`Prefs.byeDpiBest`) has no expiry and isn't cleared on failure —
    a dead winner is retried first on every connect forever.

18. **Reconnect backoff is cosmetic vs ladder cost; no jitter; loop flag can
    stick.** Backoffs 0.4–120 s precede full ladders (minutes each), 6
    attempts, no jitter — fine for one phone, but "backoff" doesn't bound
    total time. Early `return@launch` paths (userStopped/epoch supersede)
    skip `reconnectLoopActive = false`; stopTunnel(userInitiated=true) clears
    it, epoch-supersede via gateSwitch does not — a later failed stopTunnel
    may then refuse stopSelf. Fix: finally-block reset owned by epoch.

### P3

19. SSTP HTTP check `contains(" 200")` (:190) matches any header containing
    that substring; parse status line. readHttpHeader can block ~6 s past
    deadline per byte-gap. PPP config length field ignored when parsing
    options. Post-connect IPCP Nak changes localIp/DNS but TUN is never
    updated. `stop()`'s disconnect write after socket close is dead code
    (intentional, documented).
20. Tun2Socks: UDP reader 60 s timeout is receive-based — send-only flows
    die at 60 s despite activity; inbound direct-UDP >1372 B written oversize
    to TUN (dropped); SOCKS UDP reply source not checked against flow dst;
    dup-ACK counting treats window updates as dup ACKs (spurious fast
    retransmit); retransmit never gives up (12 s RTO forever while client
    ACKs); bytesUp counts dropped/Tor-dropped UDP and pre-write bytes, so
    notification speed/totals are payload-approx and method-inconsistent
    (SSTP counts IP bytes). Counters never go negative (coerceAtLeast guards
    present) — verified.
21. ByeDPI strategy allowlist is solid (desync-only, file/daemon/listen flags
    rejected, remote list capped 24, 200-char cap). Dead entries: long
    `"timeout"` doesn't exist in ciadpi (tcp-timeout/tls-timeout; -T short is
    allowed). Attached-value long flags skip the `/` check (e.g.
    `--fake-sni=/x`) — harmless, no file flag is allowlisted. Bundled 10
    strategies are sane ByeByeDPI-style presets; 9/10 rely on fake TTL 8
    default — on short-TTL Iranian paths fakes may reach the server (RST);
    prober correctly rejects those per-network. Probe budget handling
    (deadline-split, cancellation, process-identity token) is correct.
22. Notification speed: 1 s EMA (3 s battery), dedup by text key, reconnect
    notification not overwritten by stats — good. EMA resets to raw whenever
    it hits exactly 0.0 (minor flicker). Tile: observes state while
    listening, CONNECTING=active+subtitle, click toggles; requestRefresh
    only wired from MainActivity lifecycle — state changes while app process
    is dead rely on tile rebind. Tile always starts full tunnel, never
    DNS-only/config restore.
23. Learning persistence: history 30 d/200 records, failure penalty 24 h,
    remembered-best eligibility 7 d, ranking keeps longer retention —
    coherent. `recordSuccess` also overwrites legacy best: entry every time
    (rememberedBest prefers history anyway). SSTP pins + ByeDPI best cleared
    with connection memory — good.
24. IranRoutes: asset verified sorted, non-overlapping, no host-bits
    (1750 prefixes); binary search correct. load() is racy-benign; ranges
    never refresh (stale RIPE data, documented). Direct-bypass is per-IP
    only — Iranian CDN IPs for foreign names go direct (inherent).
25. Socks5 client: total-deadline handshake, strict IPv4 parsing, greeting/
    reply validation — clean. `channelOf` dead helper.

## What's already right (verified, don't regress)

- ByeDPI lifecycle: stop-then-verify-dead before start, identity token,
  allowlist, budget/cancel threading, winner left running only on pass.
- SSTP: protect() before connect, public-IP-only dial, crypto-binding
  required, PAP refused (no cleartext downgrade), CHAP-success-without-
  challenge refused, PFC/ACFC rejected, partial-packet framing loss fails,
  generation-guarded teardown, TUN-write barrier, foreign-exit proof with
  counters moving before CONNECTED.
- TUN: IPv6 fast-reject (RST/ICMPv6) in Tun2Socks, bounded queues/pools,
  flow caps, RTO+dup-ACK retransmit, DNS fit+TC, sinkhole validation in
  DNS-only/ping/racer, Electro/Shecan iranOnly substitution inside tunnel
  and never auto-picked, smart-routing snapshot per session.
- Monitor/failover: generation-guarded, hysteresis + cooldown, foreign-exit
  escape detection, failover deadline cap, honest CONNECTING on exhaustion.
