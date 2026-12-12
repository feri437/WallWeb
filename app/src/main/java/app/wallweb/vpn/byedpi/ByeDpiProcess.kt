package app.wallweb.vpn.byedpi

import android.content.Context
import android.util.Log
import app.wallweb.vpn.Config
import app.wallweb.vpn.CrashLog
import app.wallweb.vpn.DiagLog
import app.wallweb.vpn.HttpBody
import app.wallweb.vpn.Prefs
import java.io.File
import java.net.HttpURLConnection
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
        args.addAll(ByeDpiStrategies.argv(strategy))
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
            synchronized(logLines) { logLines.clear() }
            val started = process
            Thread {
                try {
                    started?.inputStream?.bufferedReader()
                        ?.forEachLine { line ->
                            synchronized(logLines) {
                                logLines.addLast(line.take(200))
                                while (logLines.size > 20) {
                                    logLines.removeFirst()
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
            val failureKey = networkKey?.let { key ->
                key + "|" + strategies.hashCode() + "|" +
                    (cachedWinner?.hashCode() ?: 0)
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
            // keeps the plain full list.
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
                        )).distinct()
                        .take(
                            ByeDpiLearner.MAX_PROBES_PER_SEARCH,
                        )
                }
                learnerStats != null -> ByeDpiLearner.order(
                    distinctStrategies, learnerStats,
                    preferredNiches =
                        ServiceProfiles.searchNiches(),
                )
                cachedWinner != null &&
                    cachedWinner in distinctStrategies ->
                    listOf(cachedWinner) +
                        (distinctStrategies - cachedWinner)
                else -> distinctStrategies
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
            val runner = ByeDpiProcess(context)
            val tried = mutableListOf<String>()
            var budgetExpired = false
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
                // Deadline + cancellation threaded into the
                // per-strategy probes (v0.7.8): each probe
                // used to get a fresh 6 s x2 regardless of
                // the remaining budget, overshooting it by
                // up to ~12 s per strategy.
                // Fair-share slice (2026-12-12, 18
                // strategies): remaining budget split over
                // the strategies still to try, capped at
                // 8 s, so the tail of the list is actually
                // auto-tested on this network instead of
                // starved by the head. The cached winner
                // (first) keeps the full slice cap.
                val remainingStrategies =
                    ordered.size - index
                val sliceMs = if (index == 0) {
                    8_000L
                } else {
                    ((deadline - System.currentTimeMillis()) /
                        remainingStrategies)
                        .coerceIn(2_500L, 8_000L)
                }
                val strategyDeadline = minOf(
                    deadline,
                    System.currentTimeMillis() + sliceMs,
                )
                val probeStartedMs =
                    System.currentTimeMillis()
                val serviceResults = testThroughSocks(
                    strategyDeadline, cancelled,
                )
                val probeElapsedMs =
                    System.currentTimeMillis() - probeStartedMs
                val passed = ServiceProfiles
                    .strategyPasses(serviceResults)
                // Conclusive only (v0.7.39): cancelled or
                // slice-truncated tests must not poison
                // failStreak.
                val conclusive =
                    cancelled?.get() != true &&
                        (passed ||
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
            // Remember only a COMPLETE failure (every
            // strategy tried, budget intact, not
            // cancelled): a partial run proves nothing
            // about the untried strategies.
            if (failureKey != null && !budgetExpired &&
                cancelled?.get() != true &&
                tried.toSet().size >=
                distinctStrategies.size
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
            val profiles = ServiceProfiles.judgedProfiles
                .filter { it.probeUrl != null }
            if (profiles.isEmpty()) {
                return false to Long.MAX_VALUE
            }
            val profile = profiles[
                ((System.currentTimeMillis() / 30_000) %
                    profiles.size).toInt()
            ]
            val deadline =
                System.currentTimeMillis() + timeoutMs
            val results = testThroughSocks(
                deadline, null, listOf(profile),
            )
            return (results[profile] == true) to
                lastProbeLatencyMs
        }

        private fun testThroughSocks(
            deadlineMs: Long,
            cancelled: java.util.concurrent.atomic.AtomicBoolean?,
            profiles: List<ServiceProfiles.Profile> =
                TEST_PROFILES,
        ): Map<ServiceProfiles.Profile, Boolean> {
            val latencies = mutableListOf<Long>()
            val results = mutableMapOf<
                ServiceProfiles.Profile, Boolean,
            >()
            val proxy = Proxy(
                Proxy.Type.SOCKS,
                InetSocketAddress("127.0.0.1", Config.BYEDPI_SOCKS_PORT)
            )
            for ((index, profile) in
                profiles.withIndex()) {
                val url = profile.probeUrl ?: continue
                // Cancellation checked between probes too
                // (v0.7.8), not only between strategies.
                if (cancelled?.get() == true) return results
                val remaining = deadlineMs -
                    System.currentTimeMillis()
                if (remaining < 300) return results
                // Split what remains across the probes
                // still to run, capped at the usual 6 s:
                // the set can never overshoot the budget.
                // Tunnel-only (Cloudflare) gets a short
                // slice: it is recorded, never judged.
                val timeoutMs = minOf(
                    if (profile.tunnelOnly) 2_500L else 6_000L,
                    remaining / (profiles.size - index),
                ).toInt().coerceAtLeast(1)
                val startedMs = System.currentTimeMillis()
                val ok = try {
                    val conn = URL(url).openConnection(proxy) as HttpURLConnection
                    conn.connectTimeout = timeoutMs
                    conn.readTimeout = timeoutMs
                    conn.instanceFollowRedirects = false
                    // Watchdog at the probe deadline
                    // covers connect+headers; no body is
                    // read on this probe.
                    val code = HttpBody.withDeadline(
                        conn,
                        minOf(
                            deadlineMs,
                            System.currentTimeMillis() + timeoutMs,
                        ),
                    ) {
                        conn.responseCode
                    }
                    conn.disconnect()
                    code in 200..399
                } catch (e: Throwable) {
                    Log.d(TAG, "probe $url failed: ${e.message}")
                    false
                }
                if (ok) {
                    latencies +=
                        System.currentTimeMillis() - startedMs
                }
                lastProbeLatencyMs = if (latencies.isEmpty()) {
                    Long.MAX_VALUE
                } else {
                    latencies.sorted()[latencies.size / 2]
                }
                results[profile] = ok
                // Judged failure ends the strategy early;
                // tunnel-only failure is only recorded.
                if (!ok && !profile.tunnelOnly) {
                    return results
                }
            }
            return results
        }
    }
}
