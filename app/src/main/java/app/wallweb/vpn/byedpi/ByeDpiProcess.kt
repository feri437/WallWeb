package app.wallweb.vpn.byedpi

import android.content.Context
import android.util.Log
import app.wallweb.vpn.Config
import app.wallweb.vpn.CrashLog
import app.wallweb.vpn.DiagLog
import app.wallweb.vpn.HttpBody
import app.wallweb.vpn.NetworkIdentity
import app.wallweb.vpn.Prefs
import java.io.File
import java.net.HttpURLConnection
import java.net.Socket
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.URL

/**
 * Runs the ciadpi binary (jniLibs libbyedpi.so, exec from nativeLibraryDir)
 * as a local SOCKS5 proxy and probes strategies on the user's network:
 * a strategy passes when real HTTPS requests succeed through it.
 */
class ByeDpiProcess(private val context: Context) {

    @Volatile
    private var process: Process? = null

    val isRunning: Boolean get() = process?.isAlive == true

    /** Identity of the current core, for proof re-checks (audit). */
    val processToken: Any? get() = process

    // Bounded stderr/stdout tail (PART B): output was
    // drained and discarded, so a strategy ciadpi itself
    // refused (bad flag value, bind failure) looked
    // exactly like a network failure in every log.
    private val logLines = ArrayDeque<String>()

    // Log-drain generation (all-cores audit): a stopped
    // ciadpi's buffered lines must not pollute the next
    // strategy's tail.
    @Volatile
    private var logGeneration = 0

    fun logTail(): List<String> =
        synchronized(logLines) { logLines.toList() }

    fun start(strategy: String, port: Int = Config.BYEDPI_SOCKS_PORT): Boolean {
        val started = synchronized(this) {
            startLocked(strategy, port)
        } ?: return false
        // Readiness poll OUTSIDE the lock (v0.7.13): the
        // old fixed 400 ms sleep inside @Synchronized
        // blocked stop() and every strategy switch.
        val deadline = System.currentTimeMillis() + 1_500
        while (System.currentTimeMillis() < deadline) {
            if (process !== started || !started.isAlive) {
                return false
            }
            if (app.wallweb.vpn.CorePidFile.portBound(port)) {
                // Settle re-check (PART B): a foreign owner
                // that grabbed the port between reapOrphan
                // and exec makes OUR ciadpi bind-fail and
                // exit, but portBound alone answered true
                // while it was still dying — the probe was
                // then answered by the foreign SOCKS.
                Thread.sleep(120)
                return process === started && started.isAlive &&
                    app.wallweb.vpn.CorePidFile.portBound(port)
            }
            Thread.sleep(50)
        }
        return process === started && isRunning
    }

    private fun startLocked(strategy: String, port: Int): Process? {
        if (!ByeDpiStrategies.isAllowedStrategy(strategy)) {
            Log.w(TAG, "ciadpi strategy rejected by allowlist")
            return null
        }
        stop()
        if (isRunning) {
            // Previous ciadpi survived the stop: a second core on
            // the same port would bind-fail and the old strategy
            // would answer this strategy's probe (audit).
            Log.w(TAG, "ciadpi start aborted: previous core still running")
            return null
        }
        if (!app.wallweb.vpn.CorePidFile.reapOrphan(
                context, "byedpi", port, "libbyedpi.so",
            )
        ) {
            Log.w(TAG, "ciadpi port held by unknown owner")
            return null
        }
        val binary = File(context.applicationInfo.nativeLibraryDir, "libbyedpi.so")
        if (!binary.exists()) {
            Log.w(TAG, "libbyedpi.so missing for this ABI")
            return null
        }
        val args = mutableListOf(binary.absolutePath, "-i", "127.0.0.1", "-p", port.toString())
        val strategyArgv = ByeDpiStrategies.argv(strategy).toMutableList()
        // Auto-trigger timeouts (v0.7.45 root cause):
        // every preset's strong desync sits behind
        // -Ar/-At/-As auto groups, but ciadpi's defaults
        // are timeout=0 / tls_timeout=0 — on a blackhole
        // DPI (drop, no RST, the common Iranian mobile
        // behaviour) the torst trigger NEVER fires, the
        // fallback groups are never reached, and the
        // probe judged only each preset's weakest first
        // group. -T is TCP_USER_TIMEOUT (ClientHello
        // unacked for 3 s = dropped; cleared after 8 KiB
        // received, so live downloads are unaffected),
        // -W is the partial-TLS-record stall timer.
        // Appended here, not baked into the strategy
        // string, so learner/winner identity is stable
        // and remote lists gain the fix too.
        if (strategyArgv.none {
                it.startsWith("-T") ||
                    it.startsWith("--tcp-timeout")
            }
        ) {
            strategyArgv += listOf("-T", "3:8192")
        }
        if (strategyArgv.none {
                it.startsWith("-W") ||
                    it.startsWith("--tls-timeout")
            }
        ) {
            strategyArgv += listOf("-W", "2:1:8192")
        }
        args.addAll(strategyArgv)
        return try {
            process = ProcessBuilder(args)
                .redirectErrorStream(true)
                .start()
            try {
                process?.outputStream?.close()
            } catch (_: Throwable) {}
            process?.let {
                app.wallweb.vpn.CorePidFile.record(
                    context, "byedpi", it, port, "libbyedpi.so",
                )
            }
            // Drain output so the pipe never blocks the core;
            // keep a bounded tail for diagnostics (PART B).
            // Bounded lines + generation guard (all-cores
            // audit): forEachLine let one endless line OOM
            // the supervisor, and a previous strategy's
            // buffered lines landed in this tail.
            logGeneration++
            val generation = logGeneration
            synchronized(logLines) { logLines.clear() }
            val started = process
            Thread {
                try {
                    started?.inputStream?.let { input ->
                        app.wallweb.vpn.boundedLines(input) { line ->
                            if (generation != logGeneration) {
                                return@boundedLines
                            }
                            synchronized(logLines) {
                                logLines.addLast(line.take(200))
                                while (logLines.size > 20) {
                                    logLines.removeFirst()
                                }
                            }
                        }
                    }
                } catch (_: Throwable) {
                }
            }.apply { isDaemon = true }.start()
            started
        } catch (t: Throwable) {
            Log.w(TAG, "ciadpi start failed", t)
            CrashLog.record("ByeDPI exec", t)
            null
        }
    }

    @Synchronized
    fun stop() {
        val current = process ?: return
        try {
            current.destroy()
            // Wait briefly so the next core can bind the same port.
            if (!current.waitFor(500, java.util.concurrent.TimeUnit.MILLISECONDS)) {
                current.destroyForcibly()
                current.waitFor(500, java.util.concurrent.TimeUnit.MILLISECONDS)
            }
        } catch (_: Throwable) {
        }
        // Drop the reference only once exit is confirmed, so
        // isRunning never lies about a core still holding the port.
        if (process === current && !current.isAlive) process = null
    }

    companion object {
        private const val TAG = "ByeDpiProcess"

        /** Endpoints a working strategy should reach over HTTPS. */
        // Filtered targets first (v0.7.32): google/
        // wikipedia pass direct on many networks, so a
        // useless strategy "won". youtube/telegram are
        // actually filtered in Iran.
        // Per-service probe targets (v0.7.38): judged
        // profiles (YouTube/Telegram/general) decide the
        // strategy; Cloudflare is probed for honesty but
        // tunnel-only — its failure never fails a
        // strategy (fragmenting CF breaks it).
        // Judged only (v0.7.39): the Cloudflare probe
        // was pure cost/exposure and its verdict was
        // discarded; CF never decides a strategy.
        private val TEST_PROFILES =
            ServiceProfiles.judgedProfiles

        /**
         * Detailed probe outcome (v0.7.10): [process]/[strategy]
         * non-null only on a pass (ciadpi left running);
         * [triedStrategies] is what was ACTUALLY attempted, in
         * order, and [budgetExpired] marks a run cut short by
         * the budget — between strategies or mid-test on the
         * last one. Diagnostics needs both to tell a proven
         * FAIL from a partial: the planned list size alone
         * misses budget expiry and a forced winner pushing a
         * refreshed strategy out of the tried set.
         */
        data class ProbeOutcome(
            val process: ByeDpiProcess?,
            val strategy: String?,
            val triedStrategies: List<String>,
            val budgetExpired: Boolean,
            // True when the probe was skipped because the
            // same network+strategies fully failed minutes
            // ago (PART B): not a fresh failure, callers
            // must not record it as one again.
            val skippedRecentFailure: Boolean = false,
            // Per-service probe verdicts of the winning
            // strategy (v0.7.38); empty when none passed.
            val serviceResults:
                Map<ServiceProfiles.Profile, Boolean> =
                emptyMap(),
            /** Median judged-probe HTTPS delay of the
             *  winner; Long.MAX_VALUE = unmeasured. */
            val latencyMs: Long = Long.MAX_VALUE,
            val measuredAtMs: Long = 0,
            val elapsedMs: Long = 0,
            // Partial winner (YouTube passes, Telegram
            // does not): light mode still works for
            // what desync can reach; callers log it
            // honestly instead of claiming Telegram.
            val partial: Boolean = false,
            // Telegram proved IP-unreachable (upstream
            // TCP connect blackholed on every target IP
            // while YouTube connected): no desync can
            // fix that, so the search stopped early.
            val telegramIpBlocked: Boolean = false,
        )

        // Full-probe failure cache (PART B residual):
        // every Auto connect re-probed all strategies for
        // up to 60 s before the Aether ladder, even on the
        // same network minutes after a complete failure.
        // A complete (not budget-cut, not cancelled)
        // failure is remembered per network+strategy-set
        // for 15 min; diagnostics passes no networkKey
        // and always probes for real. In-memory only:
        // process death or a network change re-probes.
        @Volatile private var lastFailureKey: String? = null
        @Volatile private var lastFailureAtMs: Long = 0L
        private const val FAILURE_CACHE_MS = 15L * 60_000

        // Telegram IP-block memory per network
        // (2026-12-13 MCI log): once every Telegram
        // target IP blackholed the upstream TCP
        // connect while YouTube connected, re-proving
        // it on every strategy of every connect burns
        // the whole budget for a verdict desync cannot
        // change. Remembered 30 min per network key;
        // after that Telegram is confirmed again (the
        // block may lift, and a FULL winner beats a
        // partial one). In-memory only.
        private val telegramIpBlockedAt =
            java.util.concurrent.ConcurrentHashMap<String, Long>()
        private const val TELEGRAM_IP_BLOCK_CACHE_MS =
            30L * 60_000

        // Judged profiles the current winner actually
        // passed: the monitor/re-proof must probe only
        // those. Rotating in Telegram after a partial
        // (YouTube-only) win killed a working light
        // mode on an IP block it never claimed to fix.
        @Volatile
        private var lastWinningProfiles:
            Set<ServiceProfiles.Profile> = setOf(
                ServiceProfiles.Profile.YOUTUBE,
                ServiceProfiles.Profile.TELEGRAM,
            )

        /**
         * Probe strategies in order (cached winner first when given).
         * Returns the first strategy passing all tests, or null.
         * Blocking — call on IO dispatcher. Leaves ciadpi running with the
         * winning strategy on success; stopped on failure.
         */
        fun probe(
            context: Context,
            strategies: List<String>,
            cachedWinner: String?,
            onProgress: (Int, Int) -> Unit = { _, _ -> },
            budgetMs: Long = 60_000,
            cancelled: java.util.concurrent.atomic.AtomicBoolean? = null,
        ): Pair<ByeDpiProcess, String>? {
            val outcome = probeDetailed(
                context, strategies, cachedWinner,
                onProgress, budgetMs, cancelled,
            )
            val process = outcome.process ?: return null
            val strategy = outcome.strategy ?: return null
            return process to strategy
        }

        fun probeDetailed(
            context: Context,
            strategies: List<String>,
            cachedWinner: String?,
            onProgress: (Int, Int) -> Unit = { _, _ -> },
            budgetMs: Long = 60_000,
            cancelled: java.util.concurrent.atomic.AtomicBoolean? = null,
            networkKey: String? = null,
        ): ProbeOutcome {
            // Operator prior (Patt tips): OOB leads
            // only on MCI with IPv6 available and is
            // deprioritized otherwise; fragment+fake
            // leads on Irancell. Carrier comes from
            // the network key the stats are keyed by
            // (cell:<carrier>); IPv6/operator-code
            // only count when the live snapshot is
            // that same network — a network switch
            // mid-connect must not lend the old key
            // the new network's IPv6. Diagnostics
            // (no key) reads the live snapshot.
            val snapshot = try {
                NetworkIdentity.snapshot(context)
            } catch (_: Throwable) {
                null
            }
            val sameNetwork = networkKey == null ||
                snapshot?.key == networkKey
            val carrierHint = when {
                networkKey?.startsWith("cell:") == true ->
                    networkKey.removePrefix("cell:")
                sameNetwork &&
                    snapshot?.transport == "cellular" ->
                    snapshot?.label
                else -> null
            }
            val operatorContext =
                ByeDpiLearner.OperatorContext(
                    operator = ByeDpiLearner.operatorOf(
                        carrierHint,
                        if (sameNetwork) {
                            snapshot?.operatorCode
                        } else {
                            null
                        },
                    ),
                    ipv6Available = sameNetwork &&
                        snapshot?.ipv6Available == true,
                )
            DiagLog.log(
                "ByeDPI operator order",
                "operator=${operatorContext.operator} " +
                    "ipv6=${operatorContext.ipv6Available} " +
                    "oobPreferred=" +
                    "${operatorContext.oobPreferred}",
            )
            val failureKey = networkKey?.let { key ->
                // Operator/IPv6 in the key: a complete
                // failure with OOB deprioritized out
                // of the search must not skip the
                // probe once IPv6 appears (OOB then
                // leads, untried) on the same key.
                key + "|" + strategies.hashCode() + "|" +
                    (cachedWinner?.hashCode() ?: 0) + "|" +
                    operatorContext.operator + "|" +
                    operatorContext.ipv6Available
            }
            if (failureKey != null &&
                failureKey == lastFailureKey &&
                System.currentTimeMillis() - lastFailureAtMs <
                FAILURE_CACHE_MS
            ) {
                DiagLog.log(
                    "ByeDPI probe skipped",
                    "same network fully failed " +
                        "${(System.currentTimeMillis() - lastFailureAtMs) / 1000}s ago",
                )
                return ProbeOutcome(
                    null, null, emptyList(),
                    budgetExpired = false,
                    skippedRecentFailure = true,
                )
            }
            val deadline = System.currentTimeMillis() + budgetMs
            // Diversity learning (v0.7.38): with a network
            // key, order by Thompson sampling with niche
            // round-robin, cap the search, and when the
            // champion is fresh re-prove it alone — search
            // only on degradation. Diagnostics (no key)
            // keeps the full list, operator-tier sorted
            // (proven cached winner still first).
            val learnerStats = networkKey?.let {
                ByeDpiLearner.decode(Prefs.byeDpiStatsJson(it))
            }
            val distinctStrategies = strategies.distinct()
            val ordered = when {
                learnerStats != null &&
                    !ByeDpiLearner.needsSearch(
                        distinctStrategies, learnerStats,
                        System.currentTimeMillis(),
                    ) -> {
                    // Champion first, diverse search right
                    // behind it (v0.7.39): champion-only
                    // failure used to cache a complete
                    // failure and block search for 15 min
                    // instead of searching on degradation.
                    val champ = ByeDpiLearner.champion(
                        distinctStrategies, learnerStats,
                    ) ?: cachedWinner
                    (listOfNotNull(champ) +
                        ByeDpiLearner.order(
                            distinctStrategies, learnerStats,
                            preferredNiches =
                                ServiceProfiles.searchNiches(),
                            operator = operatorContext,
                        )).distinct()
                        .take(
                            ByeDpiLearner.MAX_PROBES_PER_SEARCH,
                        )
                }
                learnerStats != null -> ByeDpiLearner.order(
                    distinctStrategies, learnerStats,
                    preferredNiches =
                        ServiceProfiles.searchNiches(),
                    operator = operatorContext,
                )
                cachedWinner != null &&
                    cachedWinner in distinctStrategies ->
                    listOf(cachedWinner) +
                        ByeDpiLearner.operatorOrder(
                            distinctStrategies - cachedWinner,
                            operatorContext,
                        )
                else -> ByeDpiLearner.operatorOrder(
                    distinctStrategies, operatorContext,
                )
            }
            if (learnerStats != null) {
                DiagLog.log(
                    "ByeDPI learner order",
                    "probes=${ordered.size} " +
                        "niches=${ordered.map {
                            ByeDpiLearner.nicheOf(it)
                        }.distinct()}",
                )
            }
            // Resolve judged hosts via DoH once, in
            // parallel, bounded: the probe then dials IPs
            // through ciadpi exactly like live TUN traffic
            // does (see probeHttps). Failure = hostname
            // fallback per profile, never a probe abort.
            resolveJudgedHosts(
                minOf(deadline, System.currentTimeMillis() + 4_000),
            )
            val runner = ByeDpiProcess(context)
            val tried = mutableListOf<String>()
            var budgetExpired = false
            // Best YouTube-only (partial) candidate and
            // Telegram IP-block evidence for this run.
            // A remembered IP block from a recent probe
            // on this network counts from the start:
            // the first partial winner is accepted
            // without re-burning the search.
            var bestPartial: PartialCandidate? = null
            var telegramIpBlocked = networkKey != null &&
                System.currentTimeMillis() -
                (telegramIpBlockedAt[networkKey] ?: 0L) <
                TELEGRAM_IP_BLOCK_CACHE_MS
            if (telegramIpBlocked) {
                DiagLog.log(
                    "ByeDPI Telegram IP-blocked",
                    "remembered for this network; " +
                        "partial winner accepted",
                )
            }
            ordered.forEachIndexed { index, strategy ->
                // Bounded: 10 strategies x ~24 s worst case must not
                // block the Aether ladder for minutes (v0.3.8 audit).
                if (cancelled?.get() == true ||
                    System.currentTimeMillis() > deadline
                ) {
                    if (cancelled?.get() != true) {
                        budgetExpired = true
                    }
                    runner.stop()
                    return ProbeOutcome(
                        null, null, tried.toList(), budgetExpired,
                    )
                }
                onProgress(index + 1, ordered.size)
                tried += strategy
                if (!runner.start(strategy)) {
                    DiagLog.log(
                        "ByeDPI strategy start failed",
                        "index=${index + 1} " +
                            "tail=${runner.logTail().takeLast(2)}",
                    )
                    if (System.currentTimeMillis() >= deadline) {
                        budgetExpired = true
                    }
                    return@forEachIndexed
                }
                val token = runner.processToken
                // Two-phase probe (v0.7.45): the old slice
                // split the remaining budget over ALL
                // strategies and then split each slice
                // over 3 profiles — ~0.9 s per HTTPS
                // attempt on a 12-strategy search, less
                // than one mobile TLS handshake, let alone
                // an auto-trigger reconnect. Now: screen
                // on YouTube alone (the hardest filtered
                // target; a strategy that cannot open it
                // cannot pass) with a real slice, and only
                // survivors spend confirm time on
                // Telegram. Fast RST failures still fail
                // fast; blackhole failures get the
                // -T/-W trigger window plus reconnect.
                val remainingStrategies =
                    ordered.size - index
                val screenSliceMs = if (index == 0) {
                    7_000L
                } else {
                    ((deadline - System.currentTimeMillis()) /
                        remainingStrategies)
                        .coerceIn(3_500L, 7_000L)
                }
                val probeStartedMs =
                    System.currentTimeMillis()
                val probes = testThroughSocks(
                    minOf(
                        deadline,
                        probeStartedMs + screenSliceMs,
                    ),
                    cancelled,
                    listOf(ServiceProfiles.Profile.YOUTUBE),
                ).toMutableMap()
                val youtubeOk = probes[
                    ServiceProfiles.Profile.YOUTUBE
                ]?.ok == true
                if (youtubeOk &&
                    cancelled?.get() != true &&
                    System.currentTimeMillis() < deadline
                ) {
                    // Telegram confirm slice (2026-12-13
                    // fix): the old confirm gave Telegram
                    // 60% of 8 s = 4.8 s — less than one
                    // -T 3 s auto-trigger plus reconnect
                    // handshake on mobile, so a strategy
                    // whose strong group sits behind
                    // -Ar/-At could never prove Telegram
                    // even when live traffic (ciadpi
                    // cache + browser retry) would work.
                    // Telegram now gets its own slice
                    // sized for two trigger escalations;
                    // GENERAL is advisory and only spends
                    // leftover time after a Telegram pass.
                    if (telegramIpBlocked) {
                        // Remembered IP block: do not
                        // spend the confirm slice
                        // re-proving it; record Telegram
                        // as not passing (honest partial).
                        probes[
                            ServiceProfiles.Profile.TELEGRAM
                        ] = ProfileProbe(
                            ok = false,
                            stage = ProbeStage.CONNECT_FAIL,
                            targetsTried = 0,
                        )
                    } else {
                        val tgSliceMs = (
                            (deadline -
                                System.currentTimeMillis()) /
                                remainingStrategies
                            ).coerceIn(6_000L, 11_000L)
                        probes += testThroughSocks(
                            minOf(
                                deadline,
                                System.currentTimeMillis() +
                                    tgSliceMs,
                            ),
                            cancelled,
                            listOf(
                                ServiceProfiles.Profile.TELEGRAM,
                            ),
                        )
                    }
                    if (probes[
                            ServiceProfiles.Profile.TELEGRAM
                        ]?.ok == true &&
                        cancelled?.get() != true &&
                        System.currentTimeMillis() < deadline
                    ) {
                        probes += testThroughSocks(
                            minOf(
                                deadline,
                                System.currentTimeMillis() +
                                    2_500L,
                            ),
                            cancelled,
                            listOf(
                                ServiceProfiles.Profile.GENERAL,
                            ),
                        )
                    }
                }
                val serviceResults = probes.mapValues {
                    it.value.ok
                }
                val probeElapsedMs =
                    System.currentTimeMillis() - probeStartedMs
                DiagLog.log(
                    "ByeDPI strategy result",
                    "index=${index + 1}/${ordered.size} " +
                        "niche=${ByeDpiLearner.nicheOf(strategy)} " +
                        "results=$serviceResults " +
                        "stages=${probes.mapValues {
                            it.value.stage
                        }} " +
                        "elapsedMs=$probeElapsedMs " +
                        "sliceMs=$screenSliceMs",
                )
                val verdict = ServiceProfiles
                    .verdict(serviceResults)
                val passed =
                    verdict == ServiceProfiles.Verdict.FULL
                // Telegram IP-block evidence: upstream
                // TCP connect blackholed/refused on the
                // Telegram targets while YouTube
                // connected through the same ciadpi.
                // Desync never touches the SYN, so this
                // is strategy-independent — no later
                // strategy can pass Telegram either.
                val telegramProbe = probes[
                    ServiceProfiles.Profile.TELEGRAM
                ]
                if (youtubeOk && telegramProbe != null &&
                    !telegramProbe.ok &&
                    telegramProbe.stage ==
                    ProbeStage.CONNECT_FAIL &&
                    telegramProbe.targetsTried >= 2
                ) {
                    telegramIpBlocked = true
                    if (networkKey != null) {
                        telegramIpBlockedAt[networkKey] =
                            System.currentTimeMillis()
                    }
                    DiagLog.log(
                        "ByeDPI Telegram IP-blocked",
                        "connect failed on " +
                            "${telegramProbe.targetsTried} " +
                            "targets, YouTube ok; " +
                            "desync cannot fix an IP block",
                    )
                }
                // Learner record (2026-12-13 fix): a
                // YouTube-passing strategy is not a
                // failure just because Telegram is
                // IP-blocked — recording it as one
                // poisoned every stat, no champion ever
                // formed, and the smart gate eventually
                // skipped ByeDPI entirely. Record FULL
                // as success, YouTube failure as
                // failure, partial as neutral here (the
                // accepted partial winner is recorded
                // as success when it is chosen).
                // Conclusive only (v0.7.39): cancelled or
                // slice-truncated tests must not poison
                // failStreak.
                val conclusive =
                    cancelled?.get() != true &&
                        (passed ||
                            verdict ==
                            ServiceProfiles.Verdict.FAIL &&
                            serviceResults.values.any { !it })
                if (conclusive &&
                    learnerStats != null && networkKey != null
                ) {
                    ByeDpiLearner.record(
                        learnerStats, strategy, passed,
                        System.currentTimeMillis(),
                    )
                    Prefs.saveByeDpiStatsJson(
                        networkKey,
                        ByeDpiLearner.encode(learnerStats),
                    )
                }
                if (passed &&
                    runner.isRunning &&
                    runner.processToken === token
                ) {
                    Log.i(TAG, "strategy ${index + 1}/${ordered.size} passed")
                    lastFailureKey = null
                    lastFailureAtMs = 0L
                    lastWinningProfiles = setOf(
                        ServiceProfiles.Profile.YOUTUBE,
                        ServiceProfiles.Profile.TELEGRAM,
                    )
                    return ProbeOutcome(
                        runner, strategy, tried.toList(),
                        budgetExpired = false,
                        serviceResults = serviceResults,
                        latencyMs = lastProbeLatencyMs,
                        measuredAtMs =
                            if (lastProbeLatencyMs in
                                1..600_000
                            ) {
                                System.currentTimeMillis()
                            } else {
                                0
                            },
                        elapsedMs = probeElapsedMs,
                    )
                }
                if (verdict ==
                    ServiceProfiles.Verdict.PARTIAL_YOUTUBE &&
                    runner.isRunning &&
                    runner.processToken === token
                ) {
                    // Remember the first partial winner;
                    // the search continues for a FULL
                    // one unless Telegram is proven
                    // IP-unreachable, when continuing
                    // cannot change the verdict and only
                    // burns the connect budget.
                    if (bestPartial == null) {
                        bestPartial = PartialCandidate(
                            strategy, serviceResults,
                            lastProbeLatencyMs, probeElapsedMs,
                        )
                    }
                    if (telegramIpBlocked) {
                        lastFailureKey = null
                        lastFailureAtMs = 0L
                        lastWinningProfiles = setOf(
                            ServiceProfiles.Profile.YOUTUBE,
                        )
                        recordPartialWin(
                            learnerStats, networkKey, strategy,
                        )
                        DiagLog.log(
                            "ByeDPI partial winner",
                            "index=${index + 1} YouTube ok, " +
                                "Telegram IP-blocked",
                        )
                        return ProbeOutcome(
                            runner, strategy, tried.toList(),
                            budgetExpired = false,
                            serviceResults = serviceResults,
                            latencyMs = lastProbeLatencyMs,
                            measuredAtMs =
                                if (lastProbeLatencyMs in
                                    1..600_000
                                ) {
                                    System.currentTimeMillis()
                                } else {
                                    0
                                },
                            elapsedMs = probeElapsedMs,
                            partial = true,
                            telegramIpBlocked = true,
                        )
                    }
                }
                // A failure landing at/past the deadline may
                // be a truncated test, not a proven fail of
                // this strategy (v0.7.10) — even on the last
                // strategy, where no next iteration would
                // notice the expiry.
                if (cancelled?.get() != true &&
                    System.currentTimeMillis() >= deadline
                ) {
                    budgetExpired = true
                }
                runner.stop()
            }
            // Partial fallback: no FULL winner, but a
            // strategy proved YouTube. Restart ciadpi
            // with it and re-verify YouTube quickly
            // instead of discarding proven light mode
            // and falling through to the tunnel ladder
            // (the 2026-12-13 MCI outcome on every
            // connect). Runs even if the search budget
            // expired — a few seconds for a proven
            // winner beats a certain failure — but
            // never when cancelled.
            val partial = bestPartial
            if (partial != null &&
                cancelled?.get() != true &&
                runner.start(partial.strategy)
            ) {
                val verify = testThroughSocks(
                    System.currentTimeMillis() + 6_000L,
                    cancelled,
                    listOf(ServiceProfiles.Profile.YOUTUBE),
                )
                if (verify[
                        ServiceProfiles.Profile.YOUTUBE
                    ]?.ok == true && runner.isRunning
                ) {
                    lastFailureKey = null
                    lastFailureAtMs = 0L
                    lastWinningProfiles = setOf(
                        ServiceProfiles.Profile.YOUTUBE,
                    )
                    recordPartialWin(
                        learnerStats, networkKey,
                        partial.strategy,
                    )
                    DiagLog.log(
                        "ByeDPI partial winner",
                        "YouTube ok, Telegram not; " +
                            "telegramIpBlocked=" +
                            "$telegramIpBlocked tried=" +
                            "${tried.size}",
                    )
                    return ProbeOutcome(
                        runner, partial.strategy,
                        tried.toList(),
                        budgetExpired = budgetExpired,
                        serviceResults =
                            partial.serviceResults,
                        latencyMs = partial.latencyMs,
                        measuredAtMs =
                            if (partial.latencyMs in
                                1..600_000
                            ) {
                                System.currentTimeMillis()
                            } else {
                                0
                            },
                        elapsedMs = partial.elapsedMs,
                        partial = true,
                        telegramIpBlocked =
                            telegramIpBlocked,
                    )
                }
                runner.stop()
            }
            // Remember only a COMPLETE failure (every
            // strategy tried, budget intact, not
            // cancelled): a partial run proves nothing
            // about the untried strategies.
            if (failureKey != null && !budgetExpired &&
                cancelled?.get() != true &&
                // A partial candidate existed: YouTube
                // unblocking was proven this run even if
                // the restart re-verify flaked — do not
                // cache a complete failure over it.
                bestPartial == null &&
                // Complete = every ORDERED strategy tried
                // (learner caps the search at 12 of 18+;
                // comparing to the full list meant the
                // failure cache never stored and every
                // connect re-probed from scratch).
                tried.toSet().size >= ordered.size
            ) {
                lastFailureKey = failureKey
                lastFailureAtMs = System.currentTimeMillis()
            }
            return ProbeOutcome(
                null, null, tried.toList(), budgetExpired,
            )
        }

        @Volatile
        private var lastProbeLatencyMs: Long =
            Long.MAX_VALUE

        /** A YouTube-passing, Telegram-failing candidate. */
        private data class PartialCandidate(
            val strategy: String,
            val serviceResults:
                Map<ServiceProfiles.Profile, Boolean>,
            val latencyMs: Long,
            val elapsedMs: Long,
        )

        /**
         * Where a probe attempt died. CONNECT_FAIL is
         * the IP-block signature: ciadpi could not
         * even open the upstream TCP connection
         * (SYN blackholed/refused) — desync, which
         * only rewrites the first data packets, cannot
         * affect it. TLS_FAIL means the IP answered
         * and the ClientHello was killed (SNI DPI —
         * exactly what desync is for).
         */
        enum class ProbeStage {
            OK, CONNECT_FAIL, TLS_FAIL, HTTP_FAIL,
            SOCKS_FAIL, UNKNOWN_FAIL,
        }

        /** One profile's probe outcome across its targets. */
        data class ProfileProbe(
            val ok: Boolean,
            val stage: ProbeStage,
            val targetsTried: Int = 1,
            val host: String? = null,
        )

        /** Record an accepted partial winner as a win. */
        private fun recordPartialWin(
            learnerStats: MutableMap<
                String, ByeDpiLearner.Stat,
            >?,
            networkKey: String?,
            strategy: String,
        ) {
            if (learnerStats == null || networkKey == null) {
                return
            }
            ByeDpiLearner.record(
                learnerStats, strategy, true,
                System.currentTimeMillis(),
            )
            Prefs.saveByeDpiStatsJson(
                networkKey,
                ByeDpiLearner.encode(learnerStats),
            )
        }

        /**
         * One judged-profile HTTPS probe through the
         * running ciadpi (v0.7.39): ByeDPI proof/monitor
         * must not be Cloudflare-trace based — CF is
         * tunnel-only and its failure must not fail a
         * strategy. Rotates YouTube/Telegram/general.
         * Returns success to median delay ms.
         */
        fun judgedProbe(
            timeoutMs: Long,
        ): Pair<Boolean, Long> {
            // Only services the winner actually passed:
            // GENERAL never vetoes (see verdict), and a
            // partial (YouTube-only) winner must not be
            // killed by the monitor rotating in the
            // IP-blocked Telegram it never claimed.
            val profiles = lastWinningProfiles.toList()
                .ifEmpty {
                    listOf(ServiceProfiles.Profile.YOUTUBE)
                }
            if (profiles.isEmpty()) {
                return false to Long.MAX_VALUE
            }
            val profile = profiles[
                ((System.currentTimeMillis() / 30_000) %
                    profiles.size).toInt()
            ]
            val deadline =
                System.currentTimeMillis() + timeoutMs
            resolveJudgedHosts(
                minOf(
                    deadline,
                    System.currentTimeMillis() + 2_000,
                ),
                listOf(profile),
            )
            val results = testThroughSocks(
                deadline, null, listOf(profile),
            )
            return (results[profile]?.ok == true) to
                lastProbeLatencyMs
        }

        private fun testThroughSocks(
            deadlineMs: Long,
            cancelled: java.util.concurrent.atomic.AtomicBoolean?,
            profiles: List<ServiceProfiles.Profile> =
                TEST_PROFILES,
        ): Map<ServiceProfiles.Profile, ProfileProbe> {
            val latencies = mutableListOf<Long>()
            val results = mutableMapOf<
                ServiceProfiles.Profile, ProfileProbe,
            >()
            for ((index, profile) in
                profiles.withIndex()) {
                if (profile.probeUrls.isEmpty()) continue
                // Cancellation checked between probes too
                // (v0.7.8), not only between strategies.
                if (cancelled?.get() == true) return results
                val remaining = deadlineMs -
                    System.currentTimeMillis()
                if (remaining < 300) return results
                // Split what remains across the probes
                // still to run: the set can never
                // overshoot the budget. Tunnel-only
                // (Cloudflare) gets a short slice: it is
                // recorded, never judged.
                val shareMs = if (index == 0 &&
                    profiles.size > 1
                ) {
                    remaining * 3 / 5
                } else {
                    remaining / (profiles.size - index)
                }
                val timeoutMs = minOf(
                    if (profile.tunnelOnly) {
                        2_500L
                    } else {
                        // Sized for ciadpi auto-trigger
                        // escalation (-T/-W window plus
                        // reconnect, twice), not one
                        // bare handshake.
                        11_000L
                    },
                    shareMs,
                )
                val startedMs = System.currentTimeMillis()
                val probe = probeProfile(
                    profile,
                    minOf(
                        deadlineMs,
                        startedMs + timeoutMs,
                    ),
                    cancelled,
                )
                if (probe.ok) {
                    latencies +=
                        System.currentTimeMillis() - startedMs
                }
                lastProbeLatencyMs = if (latencies.isEmpty()) {
                    Long.MAX_VALUE
                } else {
                    latencies.sorted()[latencies.size / 2]
                }
                results[profile] = probe
                // Judged failure ends the strategy early;
                // tunnel-only failure is only recorded.
                if (!probe.ok && !profile.tunnelOnly) {
                    return results
                }
            }
            return results
        }

        /**
         * Probe one profile across its targets until
         * one answers or the slice ends. The first
         * target is capped at ~55% of the slice when
         * more targets remain, so a blackholed first
         * IP cannot starve the diverse second target;
         * fast failures hand their time over. Stage
         * aggregation: CONNECT_FAIL only when EVERY
         * tried target died at upstream connect (the
         * IP-block signature); any target that got
         * further proves the IP answers and its stage
         * wins.
         */
        private fun probeProfile(
            profile: ServiceProfiles.Profile,
            deadlineMs: Long,
            cancelled: java.util.concurrent.atomic.AtomicBoolean?,
        ): ProfileProbe {
            var tried = 0
            var stage = ProbeStage.UNKNOWN_FAIL
            var host: String? = null
            for ((index, url) in
                profile.probeUrls.withIndex()) {
                if (cancelled?.get() == true) break
                val remaining = deadlineMs -
                    System.currentTimeMillis()
                if (remaining < 400) break
                val targetsLeft =
                    profile.probeUrls.size - index
                // First target gets the largest share
                // but never starves the diverse second
                // target (Telegram api.* is the other
                // IP); later targets mostly matter when
                // earlier ones failed fast and handed
                // their time over. Same-host fallbacks
                // (YouTube) keep most of the slice on
                // the primary target.
                val attemptMs = when {
                    targetsLeft == 1 -> remaining
                    index == 0 &&
                        profile ==
                        ServiceProfiles.Profile.YOUTUBE ->
                        remaining * 75 / 100
                    index == 0 -> remaining * 55 / 100
                    else -> remaining * 80 / 100
                }
                val attemptDeadline = minOf(
                    deadlineMs,
                    System.currentTimeMillis() + attemptMs,
                )
                val startedMs = System.currentTimeMillis()
                val attempt = probeHttps(
                    url, attemptDeadline,
                )
                tried++
                host = runCatching { URL(url).host }
                    .getOrNull()
                DiagLog.log(
                    "ByeDPI probe attempt",
                    "profile=$profile host=$host " +
                        "stage=${attempt.stage} " +
                        "elapsedMs=" +
                        "${System.currentTimeMillis() - startedMs}",
                )
                if (attempt.stage == ProbeStage.OK) {
                    return ProfileProbe(
                        ok = true, stage = ProbeStage.OK,
                        targetsTried = tried, host = host,
                    )
                }
                stage = when {
                    tried == 1 -> attempt.stage
                    stage == ProbeStage.CONNECT_FAIL &&
                        attempt.stage ==
                        ProbeStage.CONNECT_FAIL ->
                        ProbeStage.CONNECT_FAIL
                    attempt.stage ==
                        ProbeStage.CONNECT_FAIL -> stage
                    else -> attempt.stage
                }
            }
            return ProfileProbe(
                ok = false, stage = stage,
                targetsTried = tried, host = host,
            )
        }

        // --- DoH-resolved raw probe (v0.7.45) ---
        //
        // The old probe was HttpURLConnection via SOCKS
        // with a HOSTNAME destination: ciadpi resolved
        // it synchronously through the carrier's DNS —
        // poisoned/slow for youtube/telegram in Iran —
        // so every strategy could fail on DNS before
        // desync was even tested, and the probe path did
        // not match live traffic (TUN forwards IP
        // destinations; ciadpi never resolves there).
        // HttpURLConnection also pools connections by
        // proxy route, so a pooled socket from a previous
        // ciadpi process could contaminate the next
        // strategy's verdict. Now: resolve via DoH
        // (cached 10 min), dial the IP through a raw
        // SOCKS5 handshake, TLS with SNI + hostname
        // verification for the real host. Hostname
        // HttpURLConnection remains only as the fallback
        // when DoH itself is unreachable.

        private val dohCache =
            java.util.concurrent.ConcurrentHashMap<
                String, Pair<String, Long>,
            >()

        // Negative DoH cache (idle audit): a failed
        // resolve was retried on EVERY judged probe
        // (monitor cycle) and every strategy — three
        // DoH endpoint attempts each time on a network
        // where DoH is filtered, exactly where ByeDPI
        // runs. The hostname-SOCKS fallback still
        // probes meanwhile; DoH is retried after 5 min
        // (same order as the 10 min positive cache).
        private val dohFailCache =
            java.util.concurrent.ConcurrentHashMap<String, Long>()

        private fun resolveJudgedHosts(
            deadlineMs: Long,
            profiles: List<ServiceProfiles.Profile> =
                TEST_PROFILES,
        ) {
            val hosts = profiles.flatMap { profile ->
                profile.probeUrls.mapNotNull {
                    runCatching { URL(it).host }.getOrNull()
                }
            }.distinct().filter { host ->
                val cached = dohCache[host]
                val stale = cached == null ||
                    System.currentTimeMillis() - cached.second >
                    10 * 60_000L
                val recentlyFailed =
                    System.currentTimeMillis() -
                        (dohFailCache[host] ?: 0L) < 5 * 60_000L
                stale && !recentlyFailed
            }
            if (hosts.isEmpty()) return
            val threads = hosts.map { host ->
                Thread {
                    val ip = resolveViaDoh(host, deadlineMs)
                    if (ip != null) {
                        dohCache[host] =
                            ip to System.currentTimeMillis()
                        dohFailCache.remove(host)
                    } else {
                        dohFailCache[host] =
                            System.currentTimeMillis()
                    }
                }.apply { isDaemon = true; start() }
            }
            for (thread in threads) {
                val wait = deadlineMs -
                    System.currentTimeMillis()
                if (wait <= 0) break
                try {
                    thread.join(wait)
                } catch (_: InterruptedException) {
                    break
                }
            }
            DiagLog.log(
                "ByeDPI probe DNS",
                "resolved=${hosts.count { dohCache.containsKey(it) }}" +
                    "/${hosts.size} via DoH",
            )
        }

        private fun resolveViaDoh(
            host: String,
            deadlineMs: Long,
        ): String? {
            // IP-literal DoH endpoints first (no DNS
            // needed to reach them); dns.google last.
            val endpoints = listOf(
                "https://1.1.1.1/dns-query",
                "https://8.8.8.8/dns-query",
                "https://dns.google/resolve",
            )
            for (endpoint in endpoints) {
                val remaining = deadlineMs -
                    System.currentTimeMillis()
                if (remaining < 400) return null
                try {
                    val conn = URL(
                        "$endpoint?name=$host&type=A",
                    ).openConnection() as HttpURLConnection
                    val timeout = minOf(2_000L, remaining)
                        .toInt()
                    conn.connectTimeout = timeout
                    conn.readTimeout = timeout
                    conn.setRequestProperty(
                        "Accept", "application/dns-json",
                    )
                    conn.setRequestProperty(
                        "User-Agent", "WallWeb-Android",
                    )
                    val body = HttpBody.withDeadline(
                        conn,
                        System.currentTimeMillis() + timeout,
                    ) {
                        if (conn.responseCode != 200) {
                            null
                        } else {
                            HttpBody.readText(
                                conn,
                                System.currentTimeMillis() +
                                    timeout,
                                65_536,
                            )
                        }
                    } ?: continue
                    val answers = org.json.JSONObject(body)
                        .optJSONArray("Answer") ?: continue
                    for (i in 0 until answers.length()) {
                        val answer = answers.optJSONObject(i)
                            ?: continue
                        if (answer.optInt("type") != 1) continue
                        val ip = answer.optString("data")
                        if (ip.matches(
                                Regex(
                                    "\\d+\\.\\d+\\.\\d+\\.\\d+",
                                ),
                            )
                        ) {
                            return ip
                        }
                    }
                } catch (_: Throwable) {
                    // Next endpoint.
                }
            }
            return null
        }

        /** One target attempt: outcome stage only. */
        private data class Attempt(val stage: ProbeStage)

        private fun probeHttps(
            url: String,
            deadlineMs: Long,
        ): Attempt {
            val parsed = runCatching { URL(url) }
                .getOrNull()
                ?: return Attempt(ProbeStage.UNKNOWN_FAIL)
            val host = parsed.host
            val ip = dohCache[host]?.first
            if (ip != null) {
                return probeHttpsRaw(
                    host,
                    parsed.path.ifEmpty { "/" },
                    ip,
                    deadlineMs,
                )
            }
            // DoH unreachable: hostname SOCKS fallback
            // (ciadpi resolves; better than no probe).
            // Stage is UNKNOWN on failure: without a
            // known IP this must never count as
            // IP-block evidence.
            val remaining = deadlineMs -
                System.currentTimeMillis()
            if (remaining < 300) {
                return Attempt(ProbeStage.UNKNOWN_FAIL)
            }
            return try {
                val proxy = Proxy(
                    Proxy.Type.SOCKS,
                    InetSocketAddress(
                        "127.0.0.1",
                        Config.BYEDPI_SOCKS_PORT,
                    ),
                )
                val conn = URL(url).openConnection(proxy)
                    as HttpURLConnection
                conn.connectTimeout = remaining.toInt()
                conn.readTimeout = remaining.toInt()
                conn.instanceFollowRedirects = false
                val code = HttpBody.withDeadline(
                    conn, deadlineMs,
                ) {
                    conn.responseCode
                }
                conn.disconnect()
                Attempt(
                    if (code in 200..399) {
                        ProbeStage.OK
                    } else {
                        ProbeStage.HTTP_FAIL
                    },
                )
            } catch (e: Throwable) {
                Log.d(TAG, "probe $url failed: ${e.message}")
                Attempt(ProbeStage.UNKNOWN_FAIL)
            }
        }

        /**
         * Raw SOCKS5 (no auth) to [ip]:443 + verified
         * TLS, reporting where it died. ciadpi sends
         * the SOCKS reply only after the upstream TCP
         * connect completes or errors (on_connect),
         * so waiting on the reply IS waiting on the
         * SYN: a reply timeout/error is an IP-level
         * block, while a TLS failure after a success
         * reply is SNI DPI.
         */
        private fun probeHttpsRaw(
            host: String,
            path: String,
            ip: String,
            deadlineMs: Long,
        ): Attempt {
            var socket: Socket? = null
            var tls: SSLSocket? = null
            var stage = ProbeStage.SOCKS_FAIL
            // Hard-deadline watchdog (all-cores audit):
            // soTimeout bounds ONE read, so a trickling
            // peer (greeting/reply/status byte every
            // timeout-1 ms, or a slow-drip TLS handshake)
            // held a strategy probe far past its deadline.
            // Closing the socket at the deadline fails
            // whichever phase is parked; interrupted on
            // normal return so no thread lingers.
            val watchdog = Thread {
                try {
                    val waitMs = deadlineMs -
                        System.currentTimeMillis()
                    if (waitMs > 0) Thread.sleep(waitMs)
                    try { socket?.close() } catch (_: Throwable) {}
                } catch (_: InterruptedException) {
                }
            }.apply { isDaemon = true; start() }
            try {
                fun remainingMs(): Long =
                    deadlineMs - System.currentTimeMillis()
                if (remainingMs() < 300) {
                    return Attempt(stage)
                }
                socket = Socket()
                socket.connect(
                    InetSocketAddress(
                        "127.0.0.1",
                        Config.BYEDPI_SOCKS_PORT,
                    ),
                    minOf(1_000L, remainingMs()).toInt(),
                )
                val out = socket.getOutputStream()
                val input = socket.getInputStream()
                socket.soTimeout =
                    remainingMs().coerceAtLeast(1).toInt()
                out.write(byteArrayOf(5, 1, 0))
                out.flush()
                val greeting = ByteArray(2)
                if (!readFully(input, greeting) ||
                    greeting[0] != 5.toByte() ||
                    greeting[1] != 0.toByte()
                ) {
                    return Attempt(stage)
                }
                val ipBytes = ip.split(".")
                    .map { it.toInt().toByte() }
                if (ipBytes.size != 4) {
                    return Attempt(ProbeStage.UNKNOWN_FAIL)
                }
                stage = ProbeStage.CONNECT_FAIL
                socket.soTimeout =
                    remainingMs().coerceAtLeast(1).toInt()
                out.write(
                    byteArrayOf(
                        5, 1, 0, 1,
                        ipBytes[0], ipBytes[1],
                        ipBytes[2], ipBytes[3],
                        (443 shr 8).toByte(),
                        (443 and 0xff).toByte(),
                    ),
                )
                out.flush()
                val reply = ByteArray(4)
                if (!readFully(input, reply) ||
                    reply[0] != 5.toByte() ||
                    reply[1] != 0.toByte()
                ) {
                    return Attempt(stage)
                }
                // Bound address: atyp-dependent length + port.
                val boundLen = when (reply[3].toInt()) {
                    1 -> 4
                    3 -> {
                        val lenByte = ByteArray(1)
                        if (!readFully(input, lenByte)) {
                            return Attempt(stage)
                        }
                        lenByte[0].toInt() and 0xff
                    }
                    4 -> 16
                    else -> return Attempt(stage)
                }
                if (!readFully(
                        input, ByteArray(boundLen + 2),
                    )
                ) {
                    return Attempt(stage)
                }
                // Upstream TCP is open: from here a
                // failure is TLS/SNI, not IP block.
                stage = ProbeStage.TLS_FAIL
                if (remainingMs() < 300) {
                    return Attempt(stage)
                }
                tls = (SSLSocketFactory.getDefault() as SSLSocketFactory)
                    .createSocket(socket, host, 443, true)
                    as SSLSocket
                tls.sslParameters = tls.sslParameters.apply {
                    serverNames = listOf(SNIHostName(host))
                    endpointIdentificationAlgorithm = "HTTPS"
                }
                tls.soTimeout =
                    remainingMs().coerceAtLeast(1).toInt()
                tls.startHandshake()
                stage = ProbeStage.HTTP_FAIL
                if (remainingMs() < 200) {
                    return Attempt(stage)
                }
                tls.soTimeout =
                    remainingMs().coerceAtLeast(1).toInt()
                val request = "GET $path HTTP/1.1\r\n" +
                    "Host: $host\r\n" +
                    "User-Agent: WallWeb-Android\r\n" +
                    "Connection: close\r\n\r\n"
                tls.outputStream.write(
                    request.toByteArray(Charsets.US_ASCII),
                )
                tls.outputStream.flush()
                // Status line only, bounded.
                val line = StringBuilder()
                val tlsInput = tls.inputStream
                while (line.length < 1_024) {
                    val byte = tlsInput.read()
                    if (byte < 0 || byte == '\n'.code) break
                    if (byte != '\r'.code) {
                        line.append(byte.toChar())
                    }
                }
                val code = line.toString()
                    .split(" ").getOrNull(1)?.toIntOrNull()
                return Attempt(
                    if (code in 200..399) {
                        ProbeStage.OK
                    } else {
                        ProbeStage.HTTP_FAIL
                    },
                )
            } catch (e: Throwable) {
                Log.d(
                    TAG,
                    "raw probe $host failed " +
                        "stage=$stage: ${e.message}",
                )
                return Attempt(stage)
            } finally {
                watchdog.interrupt()
                try { tls?.close() } catch (_: Throwable) {}
                try { socket?.close() } catch (_: Throwable) {}
            }
        }

        private fun readFully(
            input: java.io.InputStream,
            buffer: ByteArray,
        ): Boolean {
            var offset = 0
            while (offset < buffer.size) {
                val read = input.read(
                    buffer, offset, buffer.size - offset,
                )
                if (read < 0) return false
                offset += read
            }
            return true
        }
    }
}
