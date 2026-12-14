package app.wallweb.vpn.configs

import android.content.Context
import app.wallweb.vpn.DiagLog
import app.wallweb.vpn.ExitPolicy
import app.wallweb.vpn.NetworkIdentity
import app.wallweb.vpn.vpn.TunnelProber
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.concurrent.Callable
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger

/** Validation state of one config link (Farham: «لینکا رو هم چک کن»). */
data class CheckedConfig(
    val config: V2RayConfig,
    /** Resolved server IP (null = DNS failed). */
    val serverIp: String? = null,
    /** TCP connect time to server:port; null = unreachable/dead.
     *  A reachability metric only — never "ping", never green. */
    val tcpPingMs: Long? = null,
    val tcpPingAtMs: Long = 0,
    /** Median HTTPS real delay through the config; null = untested. */
    val realDelayMs: Long? = null,
    val realDelayAtMs: Long = 0,
    val realDelayFailed: Boolean = false,
    /** Short real-download sample through the config
     *  (kbps; 0 = proof passed but ~zero bytes moved —
     *  the throttled pattern). Null = unmeasured. This,
     *  not ping, is the primary ranking measure. */
    val throughputKbps: Long? = null,
    val throughputAtMs: Long = 0,
    val ipInfo: IpInfo? = null,
    /** False = the check deadline cut this config off untested. */
    val checked: Boolean = true,
    /**
     * Exit country PROVEN by an in-tunnel trace (race /
     * connect / real-ping), null = never proven. This is
     * NOT the server-IP country: CDN/anycast-fronted WS
     * rows geolocate to the edge (US) while the origin
     * exits elsewhere (v0.7.63 US log: the one race-proven
     * row exited DE, yet every later connect re-offered
     * it as a US candidate because only the server-IP
     * country was stored). Proven exit wins grouping and
     * pinned-candidate matching over server geo.
     */
    val provenExitCountry: String? = null,
    val provenExitAtMs: Long = 0,
) {
    /** Why Xray cannot use this config (see V2RayConfig), if any. */
    val unsupportedReason: String? get() = config.unsupportedReason

    /**
     * Alive = reachable AND usable. An unsupported config (removed
     * transport, no TLS, bad cipher…) is never counted alive and
     * never offered as connectable, however fast its TCP connect is.
     */
    /**
     * UDP transports (kcp, hysteria2/QUIC): a TCP connect ping
     * says nothing about them, so they are never TCP-pinged.
     * Resolved + usable = pingable (included in the real-delay
     * batch); the real delay decides alive/dead. A UDP-blocked
     * network therefore shows real-ping-failed, never a fake
     * TCP-alive, and connect proof falls through to the next
     * candidate.
     */
    val pingable: Boolean
        get() = checked && config.isUsable && serverIp != null &&
            (tcpPingMs != null || config.isUdpTransport)

    val alive: Boolean
        get() = pingable &&
            !(config.isUdpTransport && realDelayFailed)
    val countryCode: String? get() = ipInfo?.countryCode

    /** Real delay only while fresh enough to rank/pick by;
     *  older values display with their age, never as current. */
    fun freshRealDelayMs(
        nowMs: Long = System.currentTimeMillis(),
    ): Long? = if (realDelayFailed) {
        // A failed verdict is never a fresh ping, even
        // when a restored row carries both a delay and
        // the failed flag.
        null
    } else {
        realDelayMs?.takeIf {
            realDelayAtMs > 0 &&
                nowMs - realDelayAtMs in -60_000..FRESH_MS
        }
    }

    fun freshTcpPingMs(
        nowMs: Long = System.currentTimeMillis(),
    ): Long? = tcpPingMs?.takeIf {
        tcpPingAtMs > 0 &&
            nowMs - tcpPingAtMs in -60_000..FRESH_MS
    }

    /** Throughput only while fresh enough to rank by. */
    fun freshThroughputKbps(
        nowMs: Long = System.currentTimeMillis(),
    ): Long? = throughputKbps?.takeIf {
        throughputAtMs > 0 &&
            nowMs - throughputAtMs in -60_000..FRESH_MS
    }

    // Derived caches (see V2RayConfig): endpoint/
    // reputation/hint keys were rebuilt (lowercases,
    // list + distinct, flag scan) on every ranking,
    // filter and comparator access. Benign race.
    @Volatile private var cachedReputationKeys: List<String>? = null
    @Volatile private var cachedEndpointKey: String? = null
    @Volatile private var cachedEndpointKeys: List<String>? = null
    @Volatile private var cachedHint: String? = null
    @Volatile private var hintComputed = false

    /** IP/SNI/domain reputation keys (burnt + rotation). */
    val reputationKeys: List<String>
        get() = cachedReputationKeys
            ?: config.reputationKeys(serverIp)
                .also { cachedReputationKeys = it }

    companion object {
        /** Ranking freshness for config measures. */
        const val FRESH_MS: Long = 6L * 60 * 60 * 1000
        /** A direct-failed verdict is cached for auto
         *  entry: re-probing every failure on every app
         *  start was the long real-delay tail Farham saw.
         *  Manual refresh / manual real-ping bypass it. */
        const val FAILED_FRESH_MS: Long = 2L * 60 * 60 * 1000
    }

    /** Auto real-delay only for unmeasured/stale rows:
     *  fresh success (6 h) and fresh failure (2 h) are
     *  both cached results, shown instantly on entry. */
    fun needsAutoRealDelay(
        nowMs: Long = System.currentTimeMillis(),
        forceFailed: Boolean = false,
    ): Boolean = when {
        freshRealDelayMs(nowMs) != null -> false
        realDelayFailed && !forceFailed ->
            realDelayAtMs <= 0 ||
                nowMs - realDelayAtMs !in -60_000..FAILED_FRESH_MS
        // Mass-failure/inconclusive attempt: no number
        // and no failed verdict, but a timestamp. It is
        // a cached attempt for 2 h, not "untested" on
        // every entry (code 127; existing catalogs
        // already carry this shape).
        realDelayMs == null && !realDelayFailed &&
            realDelayAtMs > 0 && !forceFailed ->
            nowMs - realDelayAtMs !in -60_000..FAILED_FRESH_MS
        else -> true
    }

    /** Real-delay probe identity (v0.7.31): endpoint +
     *  credential fingerprint. Endpoint-only dedupe let a
     *  dead credential's failure (or success) be inherited
     *  by a different credential on the same server. */
    val probeKey: String
        get() = endpointKey + "|" +
            (config.uuid + config.password).hashCode()

    /** Endpoint by resolved IP when known (v0.7.22). */
    val endpointKey: String
        get() = cachedEndpointKey ?: config.endpointKeyFor(
            serverIp ?: config.server.lowercase(),
        ).also { cachedEndpointKey = it }

    /**
     * Canonical proof-failed forms (v0.7.23): BOTH the
     * resolved-IP form and the hostname form. Recording
     * only the IP form while a manual tap recorded only
     * the hostname form meant neither path ever matched
     * the other's memory.
     */
    val endpointKeys: List<String>
        get() = cachedEndpointKeys ?: listOf(
            endpointKey, config.endpointKey,
        ).distinct().also { cachedEndpointKeys = it }

    /** Flag-hint country from the config name (provisional). */
    val hintCountryCode: String?
        get() {
            if (hintComputed) return cachedHint
            val hint = ConfigSources.hintCountry(config.name)
            cachedHint = hint
            hintComputed = true
            return hint
        }

    /**
     * Grouping key: PROVEN exit country first (the only
     * country a pinned connect actually gets), then
     * verified server-IP country, else the name-flag
     * hint as a provisional group so a config is never
     * dumped in Unknown while lookup is pending.
     */
    /** Proven exit expires after 7 days: a reassigned
     *  exit must not group/match as the old country
     *  forever (audit). Invalid/future stamps expire. */
    val freshProvenExitCountry: String?
        get() {
            val age = System.currentTimeMillis() -
                provenExitAtMs
            return provenExitCountry?.takeIf {
                provenExitAtMs > 0 &&
                    age in -86_400_000L..604_800_000L
            }
        }

    val groupCountryCode: String?
        get() = freshProvenExitCountry ?: countryCode
            ?: hintCountryCode

    /**
     * Pinned-country match: a proven exit must equal the
     * pin exactly (a US-edge/DE-exit row is a DE config,
     * never a US candidate again); without proof the
     * verified server-IP country is the best available
     * signal and exit proof at connect still decides.
     * Hint-only rows never match a pin.
     */
    fun matchesPinnedCountry(country: String): Boolean =
        if (freshProvenExitCountry != null) {
            freshProvenExitCountry.equals(country, ignoreCase = true)
        } else {
            countryCode.equals(country, ignoreCase = true)
        }

    /**
     * RU/CN exit (ExitPolicy): proven exit wins, then
     * verified IP country — a DE exit with an RU name
     * flag is a DE config and stays; with neither yet,
     * an RU/CN flag hint is already excluded. Such
     * rows are dropped at catalog publish, never
     * grouped, pinged as candidates or connected.
     */
    val excludedExit: Boolean
        get() = ExitPolicy.isExcluded(freshProvenExitCountry) ||
            (freshProvenExitCountry == null &&
                (ExitPolicy.isExcluded(countryCode) ||
                    (countryCode == null &&
                        ExitPolicy.isExcluded(hintCountryCode))))

    /** Honest dead/alive reason for diagnostics (v0.6.4). */
    val deadReason: String
        get() = when {
            alive &&
                (throughputKbps ?: Long.MAX_VALUE) <
                ConfigRanking.USABLE_KBPS ->
                "alive-throttled-${throughputKbps}kbps"
            alive && throughputKbps != null ->
                "alive-throughput-${throughputKbps}kbps"
            alive && realDelayMs != null -> "alive-real-ping"
            // UDP transport: never TCP-pinged, so "alive-tcp"
            // was a lie for it (v0.6.5) — label untested UDP.
            alive && config.isUdpTransport -> "alive-udp-untested"
            alive && realDelayFailed -> "alive-tcp-real-ping-failed"
            alive -> "alive-tcp"
            unsupportedReason != null ->
                "unsupported:$unsupportedReason"
            // Private/reserved IP literal (v0.6.7): never a
            // real exit, and not a DNS failure either.
            serverIp == null &&
                IpInfoLookup.isPrivateIpLiteral(config.server) ->
                "private-ip"
            !checked -> "check-deadline"
            serverIp == null -> "dns-failed"
            realDelayFailed -> "real-ping-failed"
            config.isUdpTransport -> "udp-untested"
            else -> "tcp-unreachable"
        }
}

object ConfigChecker {

    private const val TCP_TIMEOUT_MS = 2_500
    // v0.7.19: catalog cap 1500 -> 3000; TCP checks are
    // endpoint-deduped below (~2650 distinct ip:port of
    // 3000 in live sim) and run 48-wide so the tail
    // finishes inside the load deadline. Sockets are
    // short-lived connects, ~100 B each on the wire.
    private const val PARALLEL = 96
    private const val BATCH_CHUNK = 20
    private const val BATCH_WAVES = 2

    /**
     * Screen-off stop (ACTIONABLE rank 7): catalog
     * checks and real-ping batches are thousands of
     * sockets nobody watches with the screen off.
     * Cached 2 s — PowerManager is a binder IPC and
     * checkAll workers ask per config. No context =
     * never stop (caller cannot know).
     */
    private class ScreenOffGate(
        private val context: Context?,
    ) {
        @Volatile private var cached = false
        @Volatile private var cachedAtMs = 0L

        fun stopped(): Boolean {
            val ctx = context ?: return false
            val now = System.currentTimeMillis()
            if (now - cachedAtMs < 2_000) return cached
            cached = NetworkIdentity.screenOff(ctx)
            cachedAtMs = now
            return cached
        }
    }

    /**
     * Validate every link: resolve + TCP ping in parallel. Dead and
     * unsupported links stay in the list marked (UI filters by
     * default), counts honest. Unsupported links are resolved (so
     * country/IP info can still show) but never TCP-pinged.
     * Blocking — IO dispatcher. [onProgress] called with done/total.
     */
    fun checkAll(
        configs: List<V2RayConfig>,
        context: Context? = null,
        onProgress: (Int, Int) -> Unit = { _, _ -> },
        onPartial: (List<CheckedConfig>) -> Unit = {},
        deadlineMs: Long = System.currentTimeMillis() + 180_000,
    ): List<CheckedConfig> {
        val screenGate = ScreenOffGate(context)
        if (screenGate.stopped()) {
            // Screen off: do not even resolve. Rows stay
            // unchecked (honest), never dead/dns-failed.
            DiagLog.log(
                "config check skipped: screen off",
                "total=${configs.size}",
            )
            return configs.map {
                CheckedConfig(it, checked = false)
            }
        }
        // Resolve each distinct host once, IN PARALLEL,
        // and ping each config as soon as ITS host
        // resolves — no resolve-all barrier. The old
        // barrier collected every host future before
        // the first TCP ping/partial publish: ~800
        // hosts on a 64-wide pool with dead-host races
        // at 6-20 s meant a 32 s connect refresh spent
        // its whole budget resolving, then deadline-cut
        // 651 rows unchecked (v0.7.63 log) even though
        // the target country's rows were ordered first.
        // Host order follows config order, so the
        // caller's target-first ordering now actually
        // completes first. Resolve and ping pools are
        // separate: ping threads waiting on a host
        // future never starve the resolvers.
        val hosts = configs.map { it.server }.distinct()
        val resolvePool = Executors.newFixedThreadPool(64)
        val hostFutures = hosts.associateWith { host ->
            resolvePool.submit(Callable {
                // Phase-capped by the check deadline
                // (v0.7.4), not just future.get-capped:
                // pool threads no longer linger past
                // it in SOCKS/system phases.
                IpInfoLookup.resolveServerIp(
                    context, host,
                    deadlineMs = minOf(
                        deadlineMs,
                        System.currentTimeMillis() + 20_000,
                    ),
                )
            })
        }
        // (ip, deadlineCut): a host the deadline cut off
        // mid-resolve is unchecked/check-deadline, never
        // mislabelled dns-failed/dead (v0.6.6).
        fun awaitHostIp(host: String): Pair<String?, Boolean> {
            val future = hostFutures[host]
                ?: return null to false
            if (future.isDone) {
                return try {
                    future.get() to false
                } catch (_: Throwable) {
                    null to false
                }
            }
            val remaining = deadlineMs -
                System.currentTimeMillis()
            if (remaining <= 0) return null to true
            return try {
                future.get(
                    minOf(20_000L, remaining),
                    TimeUnit.MILLISECONDS,
                ) to false
            } catch (_: java.util.concurrent.TimeoutException) {
                // Timeout because the deadline (not the
                // 20 s cap) ran out = deadline-cut.
                null to (System.currentTimeMillis() >= deadlineMs)
            } catch (_: Throwable) {
                null to false
            }
        }
        fun peekHostIp(host: String): String? {
            val future = hostFutures[host] ?: return null
            if (!future.isDone) return null
            return try {
                future.get()
            } catch (_: Throwable) {
                null
            }
        }
        // Endpoint ping cache (v0.7.19): configs sharing
        // ip:port (same server, different uuid/path)
        // share ONE TCP connect instead of one each —
        // first thread pings, the rest wait on its
        // future. Bounded by the same deadline handling
        // as every other check row.
        val pingCache = java.util.concurrent.ConcurrentHashMap<
            String,
            java.util.concurrent.CompletableFuture<
                Pair<Long?, Long>>,
            >()
        val pool = Executors.newFixedThreadPool(PARALLEL)
        val done = AtomicInteger(0)
        // Late-partial guard (v0.6.9): workers still
        // running after the deadline/results collection
        // must not publish partials over the final list.
        val finished =
            java.util.concurrent.atomic.AtomicBoolean(false)
        try {
            val partial = java.util.Collections
                .synchronizedList(mutableListOf<CheckedConfig>())
            // Partial-publish throttle: every 25 rows
            // copied the growing list and re-ran the
            // whole catalog publish (trim+rank) — 60
            // publishes for 1500 rows. At most ~4/s
            // still renders progressively.
            val lastPartialAtMs =
                java.util.concurrent.atomic.AtomicLong(0)
            val futures = configs.map { config ->
                pool.submit(Callable {
                    val checked = if (screenGate.stopped()) {
                        // Screen went off mid-check: stop
                        // pinging, row stays unchecked.
                        CheckedConfig(
                            config,
                            serverIp = peekHostIp(config.server),
                            checked = false,
                        )
                    } else {
                        val (ip, deadlineCut) =
                            awaitHostIp(config.server)
                        if (deadlineCut && ip == null) {
                            CheckedConfig(
                                config, checked = false,
                            )
                        } else {
                            checkOne(config, ip, pingCache)
                        }
                    }
                    partial += checked
                    val doneNow = done.incrementAndGet()
                    if (!finished.get() &&
                        System.currentTimeMillis() < deadlineMs
                    ) {
                        onProgress(doneNow, configs.size)
                        // Progressive render: first cards/
                        // countries appear while the rest
                        // still check — never after the
                        // deadline or the final publish.
                        val nowMs = System.currentTimeMillis()
                        if ((doneNow % 25 == 0 &&
                                nowMs - lastPartialAtMs.get() >= 250) ||
                            doneNow == configs.size
                        ) {
                            lastPartialAtMs.set(nowMs)
                            onPartial(synchronized(partial) {
                                partial.toList()
                            })
                        }
                    }
                    checked
                })
            }
            // Deadline-aware (v0.6.5): configs the deadline cut
            // off stay in the list marked unchecked, never
            // silently dropped or counted alive/dead.
            val results = configs.mapIndexed { index, config ->
                val future = futures[index]
                try {
                    // isDone first (v0.7.23): a finished
                    // check counts even if collection
                    // reached it after the deadline.
                    if (future.isDone) {
                        future.get()
                    } else {
                        val remaining = deadlineMs -
                            System.currentTimeMillis()
                        if (remaining <= 0) {
                            throw java.util.concurrent
                                .TimeoutException()
                        }
                        future.get(
                            minOf(30_000L, remaining),
                            TimeUnit.MILLISECONDS,
                        )
                    }
                } catch (_: Throwable) {
                    CheckedConfig(
                        config,
                        serverIp = peekHostIp(config.server),
                        checked = false,
                    )
                }
            }
            finished.set(true)
            val alive = results.count { it.alive }
            val unsupported = results.count { !it.config.isUsable }
            val unchecked = results.count { !it.checked }
            DiagLog.log(
                "config hosts resolved",
                "hosts=${hosts.size} resolved=" +
                    "${hosts.count { peekHostIp(it) != null }}",
            )
            DiagLog.log(
                "config links checked",
                "total=${configs.size} alive=$alive " +
                    "dead=${results.count {
                        !it.alive && it.checked &&
                            it.config.isUsable
                    }} unchecked=$unchecked " +
                    "unsupported=$unsupported",
            )
            // Hoisted: comparator() inside the then{}
            // built a fresh IdentityHashMap + rank rows
            // on EVERY comparison.
            val ranking = ConfigRanking.comparator()
            return results.sortedWith(
                compareBy<CheckedConfig> { if (it.alive) 0 else 1 }
                    .thenBy { if (it.config.isUsable) 0 else 1 }
                    .then { a, b -> ranking.compare(a, b) },
            )
        } finally {
            pool.shutdownNow()
            resolvePool.shutdownNow()
        }
    }

    fun checkOne(
        config: V2RayConfig,
        resolvedIp: String? = IpInfoLookup.resolveServerIp(config.server),
        pingCache: java.util.concurrent.ConcurrentHashMap<
            String,
            java.util.concurrent.CompletableFuture<
                Pair<Long?, Long>>,
            >? = null,
    ): CheckedConfig {
        val ip = resolvedIp ?: return CheckedConfig(config)
        if (!config.isUsable) {
            // Keep the IP for country/risk display; no ping, never alive.
            return CheckedConfig(config, serverIp = ip)
        }
        if (config.isUdpTransport) {
            // UDP transport: skip the meaningless TCP ping; resolved
            // + usable is pingable and real delay decides (audit).
            return CheckedConfig(config, serverIp = ip)
        }
        fun tcpPing(): Long? {
            val started = System.currentTimeMillis()
            return try {
                Socket().use { socket ->
                    socket.connect(
                        InetSocketAddress(ip, config.port),
                        TCP_TIMEOUT_MS,
                    )
                    System.currentTimeMillis() - started
                }
            } catch (_: Throwable) {
                null
            }
        }
        // (value, measuredAt): rows sharing one endpoint
        // share the SAME TCP connect, so they share its
        // timestamp too — labelled TCP with its age.
        val ping: Pair<Long?, Long> = if (pingCache == null) {
            tcpPing() to System.currentTimeMillis()
        } else {
            // Wait at most the ping timeout + slack for
            // the owning thread; on timeout this row is
            // unreachable-null like a failed connect
            // (the owner's own row still records truth).
            // Owner pings on its own pool thread (never
            // supplyAsync: the common pool is far
            // narrower than PARALLEL and would serialize
            // every endpoint ping behind ~cores threads).
            val mine = java.util.concurrent
                .CompletableFuture<Pair<Long?, Long>>()
            val existing = pingCache.putIfAbsent(
                "$ip:${config.port}", mine,
            )
            if (existing == null) {
                val own = tcpPing() to
                    System.currentTimeMillis()
                mine.complete(own)
                own
            } else {
                try {
                    existing.get(
                        TCP_TIMEOUT_MS + 2_000L,
                        TimeUnit.MILLISECONDS,
                    )
                } catch (_: Throwable) {
                    null to System.currentTimeMillis()
                }
            }
        }
        return CheckedConfig(
            config, serverIp = ip,
            tcpPingMs = ping.first, tcpPingAtMs = ping.second,
        )
    }

    /**
     * Single real-delay outcome (v0.7.6): [Tested]
     * carries the delay (null = tested and failed,
     * record it); [Untested] means no test ran
     * (missing core, deadline cut before the probe,
     * no free port) and must be OMITTED — the caller
     * used to record every null as realDelayFailed,
     * so a missing xray binary marked the config
     * dead, the single-test twin of the batch omit
     * fixed in v0.7.5.
     */
    sealed class RealDelayResult {
        data class Tested(
            val delayMs: Long?,
            val measuredAtMs: Long = System.currentTimeMillis(),
            /** Download sample kbps (null = unmeasured). */
            val throughputKbps: Long? = null,
            val throughputAtMs: Long = 0,
        ) : RealDelayResult()
        data class Untested(val reason: String) :
            RealDelayResult()
    }

    /**
     * Real delay: run a throwaway Xray instance for this one config
     * and time a real HTTPS request through its SOCKS5. Ephemeral
     * port + unique process tag, so it can run beside a batch test
     * without port/file collisions. [serverIp]: already-checked IP
     * to reuse (null = resolve here). Blocking.
     */
    fun realDelay(
        context: Context,
        config: V2RayConfig,
        timeoutMs: Int = 15_000,
        serverIp: String? = null,
    ): RealDelayResult {
        config.unsupportedReason?.let { reason ->
            DiagLog.log(
                "config real delay skipped",
                "name=${config.name} unsupported=$reason",
            )
            // Unsupported = proven unusable, same as
            // the batch pre-filter recording null.
            return RealDelayResult.Tested(null)
        }
        val xray = XrayProcess(context)
        if (!xray.binaryPresent()) {
            DiagLog.log(
                "config real delay untested",
                "name=${config.name} xray binary missing, omitted",
            )
            return RealDelayResult.Untested(
                "xray binary missing",
            )
        }
        // timeoutMs is the TOTAL budget (v0.7.5):
        // resolve + SOCKS wait + both probes share
        // one deadline — each used to get its own
        // full timeout (15 s x2 probes + 5 s wait +
        // unbounded resolve).
        val deadlineMs = System.currentTimeMillis() + timeoutMs
        fun remainingMs(): Long =
            deadlineMs - System.currentTimeMillis()
        val ip = serverIp ?: IpInfoLookup.resolveServerIp(
            context, config.server, deadlineMs = deadlineMs,
        )
        if (ip == null) {
            // Direct Xray with a hostname falls back to
            // Android's system resolver (core audit P1:
            // leak/filter/rebinding). DoH resolution
            // failing = tested failure, never dial by name.
            DiagLog.log(
                "config real delay dns failed",
                "name=${config.name} server=${config.server}",
            )
            return RealDelayResult.Tested(null)
        }
        if (remainingMs() < 300) {
            return RealDelayResult.Untested(
                "deadline before probe",
            )
        }
        val port = allocateFreePorts(1)
            ?: return RealDelayResult.Untested(
                "no free port",
            )
        val json = XrayConfigBuilder.build(
            config, port, serverIpOverride = ip,
        )
        if (!xray.start(json, tag = "test-${System.nanoTime()}")) {
            // Core refused this config: tested, failed
            // (batch single-bind-failed parity).
            return RealDelayResult.Tested(null)
        }
        try {
            if (!waitForSocks(xray, port, deadlineMs)) {
                // Deadline cut while binding/waiting is
                // untested (batch parity); a core that
                // died / never bound inside the budget
                // is a tested failure.
                return if (remainingMs() < 300) {
                    RealDelayResult.Untested(
                        "deadline while binding",
                    )
                } else {
                    RealDelayResult.Tested(null)
                }
            }
            // Real delay = median of 3 timed HTTPS
            // traces, same definition as batch and as
            // the live tunnel ping. One sample (or a
            // retry's lucky sample) is not a ping.
            // Proof + short download sample: ping alone
            // ranks throttled tunnels first (rank 2).
            val delay = TunnelProber.measureRealDelayMs(
                port = port, deadlineMs = deadlineMs,
                sampleThroughput = true,
            )
            DiagLog.log(
                "config real delay",
                "name=${config.name} protocol=${config.protocol} " +
                    "ok=${delay != null} delay=${delay?.ms}ms " +
                    "throughput=${delay?.throughputKbps}kbps " +
                    "samples=${delay?.samples ?: 0}",
            )
            return RealDelayResult.Tested(
                delay?.ms,
                delay?.measuredAtMs
                    ?: System.currentTimeMillis(),
                throughputKbps = delay?.throughputKbps,
                throughputAtMs = delay?.throughputAtMs ?: 0,
            )
        } finally {
            xray.stop()
        }
    }

    /** Wait until the SOCKS inbound accepts, core
     *  dies, 5 s pass, or [deadlineMs] hits. */
    private fun waitForSocks(
        xray: XrayProcess,
        port: Int,
        deadlineMs: Long = Long.MAX_VALUE,
    ): Boolean {
        val deadline = minOf(
            System.currentTimeMillis() + 5_000, deadlineMs,
        )
        while (System.currentTimeMillis() < deadline) {
            if (!xray.isRunning) return false
            try {
                Socket().use {
                    it.connect(
                        InetSocketAddress("127.0.0.1", port),
                        minOf(
                            800L,
                            (deadline -
                                System.currentTimeMillis())
                                .coerceAtLeast(50),
                        ).toInt(),
                    )
                }
                return true
            } catch (_: Throwable) {
                Thread.sleep(
                    minOf(
                        50L,
                        (deadline -
                            System.currentTimeMillis())
                            .coerceAtLeast(0),
                    ),
                )
            }
        }
        return false
    }

    /**
     * Allocate [count] consecutive free localhost ports (ephemeral
     * base instead of a fixed 21000 that collides with a concurrent
     * single test / leftover instance). Returns the base port.
     * There is an inherent close-then-bind race; the batch
     * bisect-retry absorbs a lost race.
     */
    private fun allocateFreePorts(count: Int): Int? {
        repeat(20) {
            val base = try {
                ServerSocket(
                    0, 1,
                    java.net.InetAddress.getByName("127.0.0.1"),
                ).use { it.localPort }
            } catch (_: Throwable) {
                return null
            }
            if (base + count - 1 > 65535) return@repeat
            val sockets = mutableListOf<ServerSocket>()
            try {
                for (offset in 0 until count) {
                    sockets += ServerSocket(
                        base + offset, 1,
                        java.net.InetAddress
                            .getByName("127.0.0.1"),
                    )
                }
                return base
            } catch (_: Throwable) {
                // Some port in the range is taken; try another base.
            } finally {
                sockets.forEach { runCatching { it.close() } }
            }
        }
        return null
    }

    /**
     * Batch real delay, v2rayNG-style (Farham order): ONE Xray
     * instance with an inbound+outbound per config, HTTPS request
     * timed through each config in parallel. No TUN / VPN
     * permission needed. Chunks of 20 to bound ports/sockets.
     * Unsupported configs are pre-filtered (one load-invalid
     * outbound would fail the whole chunk instance) and reported
     * as failed without entering Xray. A chunk whose instance
     * fails to bind is bisected and retried, isolating the bad
     * config / lost port race instead of failing all 20.
     * Returns dedupeKey -> median real delay (null value =
     * tested and failed; absent = untested/omitted).
     * Blocking — IO dispatcher.
     */
    fun realDelayBatch(
        context: Context,
        items: List<CheckedConfig>,
        deadlineMs: Long = System.currentTimeMillis() + 240_000,
        // Fast-proof race (v0.7.63): ONE trace proof per
        // config in parallel (exit country read), 6 s
        // cap, no median/throughput. The v0.7.62 US log
        // spent 11 s on the median head race (ok=1,
        // omitted=7) then proved 21 configs one by one
        // at ~4 s each = 117 s, all dead. A race failure
        // is connect-local evidence only: callers must
        // NOT persist it as realDelayFailed (16 parallel
        // tunnels can congest each other).
        fastProof: Boolean = false,
        // Chain race (v1.0.4): batch outbounds dial through
        // the live first hop; unresolved rows stay usable
        // (hop resolves), proof cap gets hop headroom.
        chainSocksPort: Int? = null,
        // Gentle mode (code 124): a live tunnel (above
        // all a chain, whose first hop shares the same
        // radio) must not be starved by the catalog
        // test — one chunk at a time, half-size chunks,
        // no download sample. Throwaway cores on
        // ephemeral ports already cannot kill the live
        // core; this keeps them from congesting it into
        // a false "quality weak" auto-switch.
        gentle: Boolean = false,
        // Incremental chunk results (v1.0.14): labels
        // flip TCP -> real ping as each chunk lands,
        // not after the whole catalog batch.
        onChunkResults: (Map<String, TunnelProber.RealDelay?>) -> Unit = {},
        onProgress: (Int, Int) -> Unit = { _, _ -> },
    ): Map<String, TunnelProber.RealDelay?> {
        val result =
            mutableMapOf<String, TunnelProber.RealDelay?>()
        val done = AtomicInteger(0)
        fun reportProgress() = onProgress(done.get(), items.size)

        val usable = items.filter { item ->
            val reason = item.config.unsupportedReason
            if (reason == null && item.serverIp == null &&
                chainSocksPort == null
            ) {
                // No DoH-resolved IP: batch Xray would
                // system-resolve the hostname (core audit
                // P1). Record failed, never enter the chunk.
                result[item.config.dedupeKey] = null
                done.incrementAndGet()
                false
            } else if (reason != null) {
                result[item.config.dedupeKey] = null
                done.incrementAndGet()
                false
            } else {
                true
            }
        }
        if (usable.size < items.size) {
            DiagLog.log(
                "config real ping batch",
                "unsupported pre-filtered=${items.size - usable.size}",
            )
            reportProgress()
            onChunkResults(result.toMap())
        }
        if (usable.isEmpty()) return result
        // Endpoint dedupe (v0.7.23): configs sharing an
        // endpoint (protocol+IP+port+transport+security)
        // share ONE probe; duplicates inherit the result
        // instead of burning chunk slots re-probing the
        // same server under other credentials.
        val endpointOwners = mutableMapOf<String, CheckedConfig>()
        // Dupes are only counted (never inherited, see
        // below): retaining per-owner lists was a
        // duplicate of the usable list for a log line.
        var endpointDupeCount = 0
        for (item in usable) {
            if (endpointOwners.putIfAbsent(
                    item.probeKey, item,
                ) != null
            ) {
                endpointDupeCount++
            }
        }
        val probeItems = endpointOwners.values.toList()
        if (probeItems.size < usable.size) {
            DiagLog.log(
                "config real ping batch",
                "endpoint dedupe probes=${probeItems.size} " +
                    "shared=${usable.size - probeItems.size}",
            )
        }

        val probe = XrayProcess(context)
        if (!probe.binaryPresent()) {
            // Missing core = untested, not failed
            // (v0.7.5): omit usable configs from the
            // result like a deadline cut, so they are
            // not marked realDelayFailed / dead.
            DiagLog.log(
                "config real ping batch",
                "xray binary missing, omitted=${usable.size}",
            )
            return result
        }

        fun runChunk(
            chunk: List<CheckedConfig>,
            coreDeathRetried: Boolean = false,
        ) {
            // Bisect recursion re-enters here (v0.6.8): a
            // chunk reached at/after the deadline is omitted
            // untested, never started or marked failed.
            if (System.currentTimeMillis() >= deadlineMs) return
            val basePort = allocateFreePorts(chunk.size)
            val xray = XrayProcess(context)
            val started = basePort != null && xray.start(
                XrayConfigBuilder.buildBatch(
                    chunk.map { it.config },
                    chunk.map { it.serverIp },
                    basePort,
                    chainSocksPort = chainSocksPort,
                ),
                tag = "batch-${System.nanoTime()}",
            )
            // Every inbound must accept, not just the base
            // (v0.7.8): a non-base inbound that lost its
            // bind race left the core running, and that
            // config's probe failure was recorded as dead
            // without any retry. Treat a missing inbound
            // like a bind failure below (bisect/retry).
            fun allInboundsUp(): Boolean {
                val base = basePort ?: return false
                val pending = (0 until chunk.size).toMutableSet()
                val bindDeadline = minOf(
                    deadlineMs,
                    System.currentTimeMillis() + 3_000,
                )
                while (pending.isNotEmpty() &&
                    System.currentTimeMillis() < bindDeadline
                ) {
                    if (!xray.isRunning) return false
                    val iterator = pending.iterator()
                    while (iterator.hasNext()) {
                        val offset = iterator.next()
                        try {
                            Socket().use {
                                it.connect(
                                    InetSocketAddress(
                                        "127.0.0.1",
                                        base + offset,
                                    ),
                                    250,
                                )
                            }
                            iterator.remove()
                        } catch (_: Throwable) {
                        }
                    }
                    if (pending.isNotEmpty()) {
                        try {
                            Thread.sleep(100)
                        } catch (_: InterruptedException) {
                            return false
                        }
                    }
                }
                return pending.isEmpty() && xray.isRunning
            }
            val up = started && basePort != null &&
                waitForSocks(xray, basePort, deadlineMs) &&
                allInboundsUp()
            if (!up) {
                val tail = xray.logTail().takeLast(2)
                xray.stop()
                if (System.currentTimeMillis() >= deadlineMs) {
                    // Deadline passed while binding/waiting
                    // (v0.6.8): bisecting now would only
                    // start doomed instances, and marking
                    // the chunk failed would lie — omit it
                    // untested like every other deadline cut.
                    DiagLog.log(
                        "config real ping batch",
                        "chunk bind deadline-cut " +
                            "size=${chunk.size}, omitted",
                    )
                    return
                }
                if (chunk.size > 1) {
                    // Bisect: one bad outbound (or a lost port race)
                    // must not fail the whole chunk.
                    DiagLog.log(
                        "config real ping batch",
                        "chunk bind failed size=${chunk.size}, " +
                            "bisecting tail=$tail",
                    )
                    val mid = chunk.size / 2
                    runChunk(
                        chunk.subList(0, mid), coreDeathRetried,
                    )
                    runChunk(
                        chunk.subList(mid, chunk.size),
                        coreDeathRetried,
                    )
                } else {
                    DiagLog.log(
                        "config real ping batch",
                        "single bind failed " +
                            "name=${chunk[0].config.name} tail=$tail",
                    )
                    synchronized(result) {
                        result[chunk[0].config.dedupeKey] = null
                    }
                    done.incrementAndGet()
                    reportProgress()
                    onChunkResults(
                        mapOf(chunk[0].config.dedupeKey to null),
                    )
                }
                return
            }
            // Batch poisoning guard (v0.7.8): outcomes are
            // collected, not recorded, until the core is
            // known to have survived the chunk. If it died
            // mid-chunk, every failure is untested (the
            // probe hit a dead SOCKS port, not a dead
            // config) — successes still count, failures
            // are bisected/retried once, then omitted.
            val outcomes = mutableListOf<
                Pair<CheckedConfig, TunnelProber.RealDelay?>>()
            val suspect = mutableListOf<CheckedConfig>()
            try {
                val pool = Executors.newFixedThreadPool(chunk.size)
                try {
                    // 12 s: median traces + the short
                    // download sample that ranks (rank 2).
                    // Fast proof cap (v1.0.4): 7.5 s made
                    // every all-dead wave cost ~7.8 s and
                    // CA direct needed 4 waves = 39 s.
                    // Working configs prove in 1-2 s;
                    // 4.5 s direct / 6 s through the hop
                    // is ample and halves dead waves.
                    val probeCapMs = when {
                        !fastProof -> 9_000L
                        chainSocksPort != null -> 6_000L
                        else -> 4_500L
                    }
                    val probeTimeout = minOf(
                        probeCapMs,
                        (deadlineMs -
                            System.currentTimeMillis())
                            .coerceAtLeast(500),
                    ).toInt()
                    val futures = chunk.mapIndexed { index, item ->
                        item to pool.submit(Callable {
                            if (fastProof) {
                                val t0 =
                                    System.currentTimeMillis()
                                val probe =
                                    TunnelProber.probeOnce(
                                        timeoutMs = probeTimeout,
                                        port = basePort!! + index,
                                        fastAccept = true,
                                        configProof = true,
                                    )
                                if (probe.success) {
                                    TunnelProber.RealDelay(
                                        ms = (System
                                            .currentTimeMillis() -
                                            t0).coerceAtLeast(1),
                                        measuredAtMs = System
                                            .currentTimeMillis(),
                                        samples = 1,
                                        exitCountry =
                                            probe.exitCountry,
                                        exitIp = probe.exitIp,
                                    )
                                } else {
                                    null
                                }
                            } else {
                                // Median of 3 HTTPS traces
                                // (proof+ping) then a capped
                                // download sample
                                // (throughput), one shared
                                // cap per config.
                                TunnelProber.measureRealDelayMs(
                                    port = basePort!! + index,
                                    deadlineMs =
                                        System.currentTimeMillis() +
                                            probeTimeout,
                                    sampleThroughput = !gentle,
                                )
                            }
                        })
                    }
                    // Early exit (v1.0.8): fast-proof race
                    // returns ~700 ms after the first
                    // proven row instead of waiting for
                    // every dead row's 4.5/6 s cap. The
                    // grace lets a lower-risk proven row
                    // landing right behind still count;
                    // unfinished rows stay omitted
                    // (untested), never marked failed.
                    if (fastProof) {
                        val pending = futures.toMutableList()
                        var firstSuccessAt = 0L
                        while (pending.isNotEmpty()) {
                            val iter = pending.iterator()
                            while (iter.hasNext()) {
                                val (item, future) = iter.next()
                                if (!future.isDone) continue
                                iter.remove()
                                val delay = try {
                                    future.get()
                                } catch (_: Throwable) {
                                    null
                                }
                                if (delay == null &&
                                    probeTimeout < probeCapMs
                                ) {
                                    continue
                                }
                                outcomes += item to delay
                                if (delay != null &&
                                    firstSuccessAt == 0L
                                ) {
                                    firstSuccessAt =
                                        System.currentTimeMillis()
                                }
                            }
                            if (pending.isEmpty()) break
                            if (!xray.isRunning) {
                                for ((item, future) in pending) {
                                    future.cancel(true)
                                    suspect += item
                                }
                                pending.clear()
                                break
                            }
                            val now = System.currentTimeMillis()
                            if (firstSuccessAt > 0 &&
                                now - firstSuccessAt >= 700
                            ) {
                                for ((_, future) in pending) {
                                    future.cancel(true)
                                }
                                DiagLog.log(
                                    "config proof race early exit",
                                    "proven=" +
                                        outcomes.count {
                                            it.second != null
                                        } +
                                        " omitted=${pending.size}",
                                )
                                pending.clear()
                                break
                            }
                            if (now >= deadlineMs) {
                                for ((_, future) in pending) {
                                    future.cancel(true)
                                }
                                pending.clear()
                                break
                            }
                            Thread.sleep(50)
                        }
                    }
                    for ((item, future) in if (fastProof) {
                        emptyList()
                    } else {
                        futures
                    }) {
                        // isDone first (v0.7.23): a probe
                        // that already finished counts even
                        // if the core died / deadline passed
                        // before collection reached it.
                        if (future.isDone) {
                            val delay = try {
                                future.get()
                            } catch (_: Throwable) {
                                null
                            }
                            if (delay == null &&
                                probeTimeout < probeCapMs
                            ) {
                                continue
                            }
                            outcomes += item to delay
                            continue
                        }
                        if (!xray.isRunning) {
                            // Core died mid-chunk: this
                            // config was never tested.
                            future.cancel(true)
                            suspect += item
                            continue
                        }
                        val remaining = deadlineMs -
                            System.currentTimeMillis()
                        if (remaining <= 0) {
                            // Deadline-cut: leave untested
                            // (absent from result), never mark
                            // real-ping-failed for no test.
                            future.cancel(true)
                            continue
                        }
                        // A get() timeout bounded by the
                        // deadline (v0.6.7) is untested, not
                        // failed: omit from result like the
                        // remaining<=0 cut above. A 16 s
                        // timeout well before the deadline is
                        // a genuine real-ping failure (null).
                        val waitMs = minOf(16_000L, remaining)
                        val deadlineBound = remaining <= 16_000L
                        var omit = false
                        val delay = try {
                            future.get(
                                waitMs,
                                TimeUnit.MILLISECONDS,
                            )
                        } catch (
                            _: java.util.concurrent.TimeoutException
                        ) {
                            if (deadlineBound) {
                                future.cancel(true)
                                omit = true
                            }
                            null
                        } catch (_: Throwable) {
                            null
                        }
                        // A null under a deadline-truncated
                        // probe timeout (v0.6.8) is untested,
                        // not failed: the probe got less than
                        // its normal 9 s, so its silence proves
                        // nothing. A success still counts, and
                        // a null at the full 9 s is a genuine
                        // real-ping failure.
                        if (delay == null &&
                            probeTimeout < probeCapMs
                        ) {
                            omit = true
                        }
                        if (omit) continue
                        outcomes += item to delay
                    }
                } finally {
                    pool.shutdownNow()
                }
                if (xray.isRunning) {
                    for ((item, delay) in outcomes) {
                        synchronized(result) {
                            result[item.config.dedupeKey] = delay
                        }
                        done.incrementAndGet()
                        reportProgress()
                    }
                    if (outcomes.isNotEmpty()) {
                        onChunkResults(outcomes.associate {
                            it.first.config.dedupeKey to it.second
                        })
                    }
                } else {
                    // Core died during/after the probes:
                    // successes are real, failures prove
                    // nothing about their configs.
                    for ((item, delay) in outcomes) {
                        if (delay != null) {
                            synchronized(result) {
                                result[item.config.dedupeKey] = delay
                            }
                            done.incrementAndGet()
                            reportProgress()
                        } else {
                            suspect += item
                        }
                    }
                    val successes = outcomes.filter {
                        it.second != null
                    }
                    if (successes.isNotEmpty()) {
                        onChunkResults(successes.associate {
                            it.first.config.dedupeKey to it.second
                        })
                    }
                    DiagLog.log(
                        "config real ping batch",
                        "core died mid-chunk size=${chunk.size} " +
                            "suspect=${suspect.size} " +
                            "retried=$coreDeathRetried",
                    )
                }
            } finally {
                xray.stop()
            }
            if (suspect.isNotEmpty()) {
                if (!coreDeathRetried &&
                    System.currentTimeMillis() < deadlineMs
                ) {
                    // Bisect/retry the untested remainder
                    // once, inside the same deadline.
                    if (suspect.size > 1) {
                        val mid = suspect.size / 2
                        runChunk(suspect.subList(0, mid), true)
                        runChunk(
                            suspect.subList(mid, suspect.size),
                            true,
                        )
                    } else {
                        runChunk(suspect, true)
                    }
                } else {
                    DiagLog.log(
                        "config real ping batch",
                        "core-death suspect omitted=" +
                            "${suspect.size} (not recorded dead)",
                    )
                }
            }
        }

        val screenGate = ScreenOffGate(context)
        val chunks = probeItems.chunked(
            if (gentle) BATCH_CHUNK / 2 else BATCH_CHUNK,
        )
        // Two Xray chunks in parallel (40 tunnels): the
        // old strictly-sequential chunks made a 364-row
        // catalog ~19 x up-to-12 s waves. Fast-proof
        // races stay single-chunk (early exit semantics).
        val waveSize = if (fastProof || gentle) 1 else BATCH_WAVES
        for (wave in chunks.chunked(waveSize)) {
          val wavePool = if (wave.size > 1) {
              Executors.newFixedThreadPool(wave.size)
          } else null
          val waveFutures = wave.map { chunk ->
            val task = Callable {
            // chunk body below (indentation kept)
            if (screenGate.stopped()) {
                // Screen off: remaining configs stay
                // UNTESTED (absent from result), never
                // recorded as real-ping failures.
                DiagLog.log(
                    "config real ping stopped: screen off",
                    "tested=${result.size}/${items.size}",
                )
                return@Callable
            }
            if (System.currentTimeMillis() >= deadlineMs) {
                DiagLog.log(
                    "config real ping batch deadline",
                    "tested=${result.size}/${items.size}",
                )
                return@Callable
            }
            runChunk(chunk)
            }
            wavePool?.submit(task) ?: run { task.call(); null }
          }
          waveFutures.forEach { it?.get() }
          wavePool?.shutdownNow()
        }
        // Duplicates do NOT inherit (v0.7.25): endpoint
        // key excludes credentials, so a bad-uuid sibling
        // must not earn a green real ping (or a failure)
        // it never proved. Dupes stay omitted = untested;
        // endpoint dedupe only saves probe slots.
        val ok = result.values.count { it != null }
        // Dead excludes omitted/untested (v0.6.8): only a
        // recorded null was actually tested and failed.
        val dead = result.values.count { it == null }
        val omitted = items.size - result.size
        DiagLog.log(
            "config real ping batch",
            "total=${items.size} ok=$ok dead=$dead " +
                "omitted=$omitted",
        )
        // Progress completes honestly (v0.7.23): omitted
        // rows count toward done so the bar reaches the
        // total instead of freezing short; the omitted
        // count itself is in the log line above.
        onProgress(items.size, items.size)
        return result
    }
}
