package app.wallweb.vpn.byedpi

import android.content.Context
import android.util.Log
import app.wallweb.vpn.Config
import app.wallweb.vpn.CrashLog
import app.wallweb.vpn.HttpBody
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

    @Synchronized
    fun start(strategy: String, port: Int = Config.BYEDPI_SOCKS_PORT): Boolean {
        if (!ByeDpiStrategies.isAllowedStrategy(strategy)) {
            Log.w(TAG, "ciadpi strategy rejected by allowlist")
            return false
        }
        stop()
        if (isRunning) {
            // Previous ciadpi survived the stop: a second core on
            // the same port would bind-fail and the old strategy
            // would answer this strategy's probe (audit).
            Log.w(TAG, "ciadpi start aborted: previous core still running")
            return false
        }
        val binary = File(context.applicationInfo.nativeLibraryDir, "libbyedpi.so")
        if (!binary.exists()) {
            Log.w(TAG, "libbyedpi.so missing for this ABI")
            return false
        }
        val args = mutableListOf(binary.absolutePath, "-i", "127.0.0.1", "-p", port.toString())
        args.addAll(ByeDpiStrategies.argv(strategy))
        return try {
            process = ProcessBuilder(args)
                .redirectErrorStream(true)
                .start()
            // Drain output so the pipe never blocks the core.
            val started = process
            Thread {
                try {
                    started?.inputStream?.bufferedReader()?.forEachLine {
                        Log.d(TAG, it)
                    }
                } catch (_: Throwable) {
                }
            }.apply { isDaemon = true }.start()
            Thread.sleep(400)
            // The process we started, still alive — not a leftover.
            process === started && isRunning
        } catch (t: Throwable) {
            Log.w(TAG, "ciadpi start failed", t)
            CrashLog.record("ByeDPI exec", t)
            false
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
        private val TEST_URLS = listOf(
            "https://www.google.com/generate_204",
            "https://en.wikipedia.org/",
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
            val deadline = System.currentTimeMillis() + budgetMs
            val ordered = if (cachedWinner != null && cachedWinner in strategies) {
                listOf(cachedWinner) + (strategies - cachedWinner)
            } else {
                strategies
            }
            val runner = ByeDpiProcess(context)
            ordered.forEachIndexed { index, strategy ->
                // Bounded: 10 strategies x ~24 s worst case must not
                // block the Aether ladder for minutes (v0.3.8 audit).
                if (cancelled?.get() == true ||
                    System.currentTimeMillis() > deadline
                ) {
                    runner.stop()
                    return null
                }
                onProgress(index + 1, ordered.size)
                if (!runner.start(strategy)) return@forEachIndexed
                val token = runner.processToken
                // Deadline + cancellation threaded into the
                // per-strategy probes (v0.7.8): each probe
                // used to get a fresh 6 s x2 regardless of
                // the remaining budget, overshooting it by
                // up to ~12 s per strategy.
                if (testThroughSocks(deadline, cancelled) &&
                    runner.isRunning &&
                    runner.processToken === token
                ) {
                    Log.i(TAG, "strategy ${index + 1}/${ordered.size} passed")
                    return runner to strategy
                }
                runner.stop()
            }
            return null
        }

        private fun testThroughSocks(
            deadlineMs: Long,
            cancelled: java.util.concurrent.atomic.AtomicBoolean?,
        ): Boolean {
            val proxy = Proxy(
                Proxy.Type.SOCKS,
                InetSocketAddress("127.0.0.1", Config.BYEDPI_SOCKS_PORT)
            )
            for ((index, url) in TEST_URLS.withIndex()) {
                // Cancellation checked between the two
                // probes too (v0.7.8), not only between
                // strategies.
                if (cancelled?.get() == true) return false
                val remaining = deadlineMs -
                    System.currentTimeMillis()
                if (remaining < 300) return false
                // Split what remains across the probes
                // still to run, capped at the usual 6 s:
                // the pair can never overshoot the budget.
                val timeoutMs = minOf(
                    6_000L,
                    remaining / (TEST_URLS.size - index),
                ).toInt().coerceAtLeast(1)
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
                if (!ok) return false
            }
            return true
        }
    }
}
