package app.wallweb.vpn.vpn

import android.content.Context
import android.util.Log
import app.wallweb.vpn.Config
import app.wallweb.vpn.DiagLog
import app.wallweb.vpn.boundedLines
import app.wallweb.vpn.HttpBody
import app.wallweb.vpn.CrashLog
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext
import java.io.File
import java.net.HttpURLConnection
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.URL
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Runs the Aether core (WARP: MASQUE / WireGuard / nested foreign exit) as a
 * child process, PattNG-style: the binary ships as jniLibs/<abi>/libaether.so
 * and is exec'd from nativeLibraryDir (the only exec-allowed location).
 *
 * Identity files live in filesDir/aether/ and are NEVER wiped (Cloudflare
 * rate-limits re-registration). Readiness = a real HTTPS request through the
 * SOCKS5 listener succeeds (v2.5.0 binds the port before the tunnel is up,
 * so port-open proves nothing).
 */
class AetherProcess(private val context: Context) {

    @Volatile
    private var process: Process? = null

    // v0.7.16: processes we stopped on purpose. The old
    // expected=(process!==proc) check failed because
    // stop() keeps the reference until exit is confirmed,
    // so every user disconnect logged "exited
    // unexpectedly" in the error log.
    // Thread-safe (cores audit PART A): stopAsync's
    // thread, stop() and the log-drain thread all touch
    // this set; a plain WeakHashMap set can corrupt
    // under that race.
    private val intentionalStops: MutableSet<Process> =
        java.util.concurrent.ConcurrentHashMap.newKeySet()

    private val logLock = Any()
    private val recentLog = ArrayDeque<String>()

    val isRunning: Boolean
        get() = process?.let { runCatching { it.exitValue() }.isFailure } ?: false

    /** Identity of the current core process, for proof re-checks:
     *  a probe that succeeded against a previous core on the same
     *  SOCKS port must not prove the new candidate (audit). */
    val processToken: Any? get() = process

    /** Last log lines from the core, for diagnostics. */
    fun logTail(): List<String> = synchronized(logLock) { recentLog.toList() }

    fun binaryFile(): File = File(context.applicationInfo.nativeLibraryDir, "libaether.so")

    fun identityDir(): File = File(context.filesDir, "aether").apply { mkdirs() }

    /**
     * Start the core with [modeArgs] (e.g. --masque --h3). Returns false if the
     * binary is missing/not executable. Does not wait for tunnel readiness.
     */
    @Synchronized
    fun start(
        modeArgs: List<String>,
        exitLoc: String? = null,
        scanMode: String = "turbo",
    ): Boolean {
        stop()
        if (isRunning) {
            // Old core survived destroy+destroyForcibly: starting a
            // second core on the same SOCKS port would bind-fail or,
            // worse, the old core would answer the new candidate's
            // proof probe. Fail honestly instead.
            DiagLog.log("aether start aborted", "previous core still running")
            return false
        }
        // Fresh log per core (v0.7.7): recentLog was never
        // cleared, so a failed candidate's tail (shown in
        // diagnostics / "all routes failed") mixed lines
        // from every previous core and misled the read.
        synchronized(logLock) { recentLog.clear() }
        // Shared port with AmneziaWG: reap either orphan.
        if (!app.wallweb.vpn.CorePidFile.reapOrphanAny(
                context, Config.AETHER_SOCKS_PORT,
                listOf(
                    "aether" to "libaether.so",
                    "amneziawg" to "libamneziawg.so",
                ),
            )
        ) {
            DiagLog.log(
                "aether start aborted",
                "SOCKS port held by unknown owner",
            )
            return false
        }
        val binary = binaryFile()
        if (!binary.exists()) {
            Log.e(TAG, "Aether binary missing at ${binary.absolutePath}")
            CrashLog.note(
                "libaether.so missing at ${binary.absolutePath} " +
                    "abis=${android.os.Build.SUPPORTED_ABIS.joinToString(",")}"
            )
            return false
        }
        CrashLog.note(
            "starting Aether ${modeArgs.joinToString(" ")} exitLoc=$exitLoc " +
                "binary=${binary.length()}B exec=${binary.canExecute()}"
        )
        val dir = identityDir()
        // Endpoint cache: core persists last-good gateway ring in
        // aether-lastconn.toml and --quick-reconnect verifies+reuses it
        // (skipping the scan). One file is shared by all carriers and
        // a carrier mismatch is ignored/overwritten, so masque and
        // wireguard would clobber each other's cache. Keep a per-carrier
        // copy and restore it before start; snapshot on stop.
        val carrier = carrierOf(modeArgs)
        lastCarrier = carrier
        lastExitLoc = exitLoc
        restoreLastConn(dir, carrier, exitLoc)
        val args = mutableListOf(
            binary.absolutePath,
        )
        args += modeArgs
        args += listOf(
            "--bind", "127.0.0.1:${Config.AETHER_SOCKS_PORT}",
            "--config", File(dir, "aether.toml").absolutePath,
            "--scan", scanMode,
            // IPv4 default (ACTIONABLE rank 1): announced
            // Iranian IPv6 collapsed ~98.5% and stayed near
            // zero; --dual wasted scan probes on dead v6
            // gateways. -4 is scan/connect family only —
            // gool's NAT64 hop still uses the tunnel's own
            // assigned IPv6 inside MASQUE.
            "-4",
            "--quick-reconnect",
            // Chosen DNS service (v0.7.13), not hardcoded
            // Cloudflare; Iranian services fall back to
            // Cloudflare inside the tunnel.
            "--dns", chosenDnsArg(),
            // warning, not info (v0.7.13): info logging
            // costs CPU/battery and floods the ring.
            "--log-level", "warning",
        )
        if (exitLoc != null) {
            args += listOf("--exit-loc", exitLoc)
        }
        Log.i(TAG, "starting Aether: ${args.drop(1).joinToString(" ")}")
        return try {
            val builder = ProcessBuilder(args)
                .directory(dir)
                .redirectErrorStream(true)
            builder.environment()["HOME"] = dir.absolutePath
            builder.environment()["TMPDIR"] = context.cacheDir.absolutePath
            // Idle data/battery (v0.7.19 cores pass, core
            // defaults audited in third_party/aether):
            // h2 PING keepalive 15 s -> 45 s (timeout
            // 20 -> 30 s; app monitor probes on top, TCP
            // NAT outlives 45 s), WG persistent keepalive
            // 5 s -> 25 s (the core's own 3 s dataplane
            // health probe already holds NAT/rx; that
            // probe has no env knob — see
            // docs/cores-battery-2026-12-12.md), WG stale
            // 10 s -> 30 s (tolerates lost health-probe
            // replies instead of a reconnect+rescan
            // storm), exit-loc re-check trace 60 s ->
            // 300 s (only when an exit policy is set;
            // app monitor trace catches IR escape at
            // its own cadence meanwhile).
            builder.environment()["AETHER_MASQUE_H2_KEEPALIVE_SECS"] = "45"
            builder.environment()["AETHER_MASQUE_H2_KEEPALIVE_TIMEOUT_SECS"] = "30"
            builder.environment()["AETHER_WG_KEEPALIVE"] = "25"
            builder.environment()["AETHER_WG_STALE_SECS"] = "30"
            builder.environment()["AETHER_EXIT_LOC_SECS"] = "300"
            val started = builder.start()
            try { started.outputStream.close() } catch (_: Throwable) {}
            process = started
            app.wallweb.vpn.CorePidFile.record(
                context, "aether", started,
                Config.AETHER_SOCKS_PORT, "libaether.so",
            )
            Thread({
                try { drainLog(started) } catch (_: Throwable) {}
            }, "aether-log").apply { isDaemon = true }.start()
            true
        } catch (t: Throwable) {
            // IOException (SELinux/noexec) or Error: show in-app error, no crash.
            Log.e(TAG, "failed to exec Aether", t)
            CrashLog.record("Aether exec ${modeArgs.joinToString(" ")}", t)
            false
        }
    }

    private fun chosenDnsArg(): String = try {
        // Session snapshot + in-tunnel rule
        // (v0.7.23): an encrypted-only pick falls
        // back to Cloudflare here instead of silently
        // downgrading to its plain primary IP.
        val svc = app.wallweb.vpn.dns.DnsServices.inTunnel(
            app.wallweb.vpn.dns.DnsServices
                .effectiveSession(
                    app.wallweb.vpn.Prefs.dnsServiceId,
                    app.wallweb.vpn.Prefs.dnsAutoPickedId,
                ),
        )
        "${svc.primary},${svc.secondary}"
    } catch (_: Throwable) {
        "1.1.1.1,1.0.0.1"
    }

    @Volatile
    private var lastCarrier: String? = null

    /** Exit-loc policy of the current/last core: part of the
     *  gateway cache key (core audit P1). A nearest/IR gateway
     *  cached by a plain connect must not be quick-reconnected
     *  by a Foreign hunt (rejected in-core, budget burned),
     *  and vice versa. */
    @Volatile
    private var lastExitLoc: String? = null

    private fun lastConnCacheFile(
        dir: File, carrier: String, exitLoc: String?,
    ): File = File(
        dir,
        "lastconn-cache-$carrier-" +
            (exitLoc?.let { Integer.toHexString(it.hashCode()) }
                ?: "any") + ".toml",
    )

    // Core lastconn files (vendored source): MASQUE/gool/mim identity
    // is aether-masque.toml -> aether-masque-lastconn.toml; WireGuard
    // identity is aether.toml -> aether-lastconn.toml. mim/gool-classic
    // keep no lastconn. Carrier tag inside the file separates h2/h3.
    private fun carrierOf(modeArgs: List<String>): String = when {
        "--mim" in modeArgs || "--gool-classic" in modeArgs -> "none"
        "--wg" in modeArgs -> "wireguard"
        "--h2" in modeArgs -> "masque-h2"
        else -> "masque-h3"
    }

    private fun liveLastConnFile(dir: File, carrier: String): File =
        if (carrier == "wireguard") File(dir, "aether-lastconn.toml")
        else File(dir, "aether-masque-lastconn.toml")

    private fun lastConnCarrier(file: File): String? = try {
        if (!file.exists()) null
        else Regex("carrier\\s*=\\s*\"([^\"]*)\"")
            .find(file.readText())?.groupValues?.get(1)
    } catch (_: Throwable) {
        null
    }

    private fun restoreLastConn(
        dir: File, carrier: String, exitLoc: String?,
    ) {
        if (carrier == "none") return
        try {
            val live = liveLastConnFile(dir, carrier)
            var cache = lastConnCacheFile(dir, carrier, exitLoc)
            if (!cache.exists() && exitLoc == null) {
                // Pre-v0.7.12 carrier-only cache: policy
                // unknown, only safe for a nearest connect.
                val legacy = File(dir, "lastconn-cache-$carrier.toml")
                if (legacy.exists()) cache = legacy
            }
            if (cache.exists()) {
                cache.copyTo(live, overwrite = true)
                CrashLog.note("restored cached $carrier gateway, quick-reconnect")
                DiagLog.log(
                    "aether gateway cache hit",
                    "carrier=$carrier exitLoc=${exitLoc ?: "any"}",
                )
            } else {
                // No gateway proven under THIS exit-loc
                // policy: drop the live file too, or the
                // core quick-reconnects to the previous
                // policy's gateway (e.g. IR exit on a
                // Foreign hunt) and burns the budget
                // re-rejecting it.
                if (lastConnCarrier(live) == carrier) live.delete()
                DiagLog.log(
                    "aether gateway cache miss",
                    "carrier=$carrier exitLoc=${exitLoc ?: "any"} (full scan)",
                )
            }
        } catch (t: Throwable) {
            Log.w(TAG, "lastconn restore failed", t)
        }
    }

    private fun snapshotLastConn() {
        val carrier = lastCarrier ?: return
        if (carrier == "none") return
        try {
            val dir = identityDir()
            val live = liveLastConnFile(dir, carrier)
            if (lastConnCarrier(live) == carrier) {
                live.copyTo(
                    lastConnCacheFile(dir, carrier, lastExitLoc),
                    overwrite = true,
                )
            }
        } catch (t: Throwable) {
            Log.w(TAG, "lastconn snapshot failed", t)
        }
    }

    /** Capture the current process now, stop it on a daemon thread.
     *  Safe against an immediate reconnect starting a new core. */
    @Synchronized
    fun stopAsync() {
        snapshotLastConn()
        val current = process ?: return
        // Keep the reference until exit is confirmed: dropping it
        // first made isRunning lie (false while the old core still
        // held the SOCKS port) and let a new candidate be "proven"
        // by the old core (audit).
        Thread({ stopProcess(current) }, "aether-stop")
            .apply { isDaemon = true }.start()
    }

    @Synchronized
    fun stop() {
        snapshotLastConn()
        val current = process ?: return
        stopProcess(current)
    }

    // Synchronized with start()/stop() (cores audit
    // PART A): stopAsync's thread raced a fresh start's
    // stop()/exec on the same process reference.
    @Synchronized
    private fun stopProcess(current: Process) {
        intentionalStops += current
        try {
            current.destroy()
            // Wait for actual exit so the next core can bind the SOCKS
            // port (audit M3: no waitFor -> bind failure counted as a
            // route failure).
            if (!current.waitFor(800, java.util.concurrent.TimeUnit.MILLISECONDS)) {
                current.destroyForcibly()
                current.waitFor(800, java.util.concurrent.TimeUnit.MILLISECONDS)
            }
        } catch (t: Throwable) {
            Log.w(TAG, "error stopping Aether", t)
        }
        // Only drop the reference once exit is confirmed; if the
        // core is somehow still alive, isRunning stays truthful and
        // the next start() retries the stop instead of double-binding.
        if (process === current &&
            runCatching { current.exitValue() }.isSuccess
        ) {
            process = null
        }
    }

    /** Drop cached last-connection gateways (after a failed scan, the
     *  cached gateway is likely the one that just failed). */
    fun invalidateLastConnCache() {
        try {
            // Only the current carrier's cache: invalidating h3 must
            // not delete the WireGuard gateway cache (v0.3.8 audit).
            val carrier = lastCarrier
            if (carrier != null && carrier != "none") {
                lastConnCacheFile(
                    identityDir(), carrier, lastExitLoc,
                ).delete()
                liveLastConnFile(identityDir(), carrier).delete()
            }
            DiagLog.log("aether lastconn cache invalidated")
        } catch (_: Throwable) {
        }
    }

    private fun drainLog(proc: Process) {
        try {
            // Bounded lines (cores audit PART A): a core
            // printing one endless line must not OOM the
            // app through readLine.
            boundedLines(proc.inputStream) { line ->
                // No logcat mirror (core audit): ring buffer
                // + DiagLog only; core stdout can carry
                // gateway/endpoint detail any adb reader sees.
                synchronized(logLock) {
                    recentLog.addLast(line)
                    while (recentLog.size > MAX_LOG_LINES) recentLog.removeFirst()
                }
            }
        } catch (_: Throwable) {
            // stream closed on process exit
        }
        val code = runCatching { proc.exitValue() }.getOrNull()
        val expected = process !== proc ||
            intentionalStops.remove(proc)
        if (code != null && process === proc) process = null
        // Normal restart/stop is not an error (v0.7.14):
        // only an exit of the CURRENT process is noted.
        Log.i(TAG, "Aether exited (code=$code expected=$expected)")
        if (!expected) {
            CrashLog.note(
                "Aether exited unexpectedly code=$code " +
                    "tail=${logTail().takeLast(3)}",
            )
        }
    }

    companion object {
        private const val TAG = "AetherProcess"
        private const val MAX_LOG_LINES = 200
    }
}

/** Result of probing the tunnel through the local SOCKS5. */
data class TunnelProbe(
    val success: Boolean,
    /**
     * Median in-tunnel HTTPS real delay (see TunnelProber).
     * [Long.MAX_VALUE] = proven but ping UNMEASURED — never
     * display it; surfaces show — until a measure lands.
     */
    val latencyMs: Long = Long.MAX_VALUE,
    val throughputKbps: Long = 0,
    val exitCountry: String? = null,
    val warpOn: Boolean = false,
    /** Exit IP from the trace (diagnostics/proof), if present. */
    val exitIp: String? = null,
    /** When [latencyMs] was measured; 0 = unmeasured. */
    val measuredAtMs: Long = 0,
    /** HTTPS samples behind the median; 0 = unmeasured. */
    val samples: Int = 0,
) {
    val pingMeasured: Boolean
        get() = latencyMs in 1..600_000 && measuredAtMs > 0
}

/**
 * Probes the tunnel with real HTTPS requests: cloudflare
 * trace (proof + exit country + warp flag), then the ping.
 *
 * PING DEFINITION (one metric, everywhere): the median of
 * [SAMPLES] timed HTTPS trace requests through the tunnel,
 * each timed on its own. It is never:
 * - a TCP-connect RTT (that read 46-156 ms on tunnels whose
 *   real HTTPS delay was 575-1601 ms, and alternating the
 *   two under one "ping" label is why the number looked
 *   fake), nor
 * - the cold proof trace (first request through a fresh
 *   tunnel + endpoint-fallback wait inflated it to 1601 ms
 *   on a 156 ms tunnel), nor
 * - best-of-N (a lucky minimum, not the delay apps feel).
 * Our own process is excluded from the VPN on SOCKS routes,
 * so these requests only succeed if the tunnel itself works.
 */
object TunnelProber {

    /** HTTPS samples per ping measure (median). */
    const val SAMPLES: Int = 3

    /** One median real-delay measure. */
    data class RealDelay(
        val ms: Long,
        val measuredAtMs: Long,
        val samples: Int,
        /** Short download sample kbps after proof
         *  (null = unmeasured; 0 = ~zero bytes moved). */
        val throughputKbps: Long? = null,
        val throughputAtMs: Long = 0,
    )

    /** Download-sample caps: small + short (data/battery). */
    const val SAMPLE_BYTES: Int = 65_536
    const val SAMPLE_MAX_MS: Long = 3_500

    private val TRACE_ENDPOINTS = listOf(
        "https://1.1.1.1/cdn-cgi/trace",
        "https://1.0.0.1/cdn-cgi/trace",
        "https://www.cloudflare.com/cdn-cgi/trace",
    )

    private fun socksProxy(port: Int = Config.AETHER_SOCKS_PORT): Proxy =
        Proxy(Proxy.Type.SOCKS, InetSocketAddress("127.0.0.1", port))

    /** Median of [values] (mean of the middle two when even). */
    fun medianMs(values: List<Long>): Long? {
        if (values.isEmpty()) return null
        val sorted = values.sorted()
        val mid = sorted.size / 2
        return if (sorted.size % 2 == 1) {
            sorted[mid]
        } else {
            (sorted[mid - 1] + sorted[mid]) / 2
        }
    }

    /**
     * One HTTPS trace attempt against ONE endpoint, timed on
     * its own: returns (elapsedMs, body) on HTTP 200, else
     * null. Timing per attempt is the honesty fix — a failed
     * first endpoint's wait must not inflate the number the
     * successful endpoint reports.
     */
    private fun traceAttempt(
        endpoint: String,
        proxy: Proxy?,
        deadlineMs: Long,
    ): Pair<Long, String>? {
        val remaining = deadlineMs - System.currentTimeMillis()
        if (remaining < 200) return null
        val started = System.currentTimeMillis()
        return try {
            val conn = if (proxy != null) {
                URL(endpoint).openConnection(proxy)
            } else {
                URL(endpoint).openConnection()
            } as HttpURLConnection
            conn.connectTimeout = remaining.toInt()
            conn.readTimeout = remaining.toInt()
            conn.setRequestProperty("User-Agent", "WallWeb-Android")
            val (code, body) = HttpBody.withDeadline(
                conn, deadlineMs,
            ) {
                conn.connect()
                val c = conn.responseCode
                c to HttpBody.readText(conn, deadlineMs, 65_536)
            }
            if (code == 200 && body != null) {
                (System.currentTimeMillis() - started) to body
            } else {
                null
            }
        } catch (_: Throwable) {
            null
        }
    }

    /**
     * Proof trace with endpoint fallback (a filtered 1.1.1.1
     * must not fail a working tunnel). The first endpoint
     * gets at most 60% of the budget so fallback time
     * remains. Returns the trace body; its duration is
     * proof, never ping. IP-literal endpoints need no DNS
     * (the local filtered resolver broke hostname proof).
     */
    private fun proofTrace(
        proxy: Proxy?,
        deadlineMs: Long,
        startedMs: Long,
        budgetMs: Long,
    ): String? {
        for ((index, endpoint) in TRACE_ENDPOINTS.withIndex()) {
            val remaining = deadlineMs - System.currentTimeMillis()
            if (remaining < 300) break
            // Fair thirds (v0.7.32): endpoint 2 used to
            // consume the whole deadline, starving #3.
            val attemptDeadline = minOf(
                deadlineMs,
                startedMs + budgetMs * (index + 1) / 3,
            )
            val hit = traceAttempt(endpoint, proxy, attemptDeadline)
            if (hit != null) return hit.second
        }
        return null
    }

    private fun parseTrace(body: String): Map<String, String> =
        body.lineSequence()
            .mapNotNull { line ->
                val idx = line.indexOf('=')
                if (idx > 0) {
                    line.substring(0, idx) to line.substring(idx + 1)
                } else {
                    null
                }
            }
            .toMap()

    /**
     * Median real delay through SOCKS [port]: [samples]
     * timed HTTPS traces, each capped by its fair share of
     * what remains before [deadlineMs]. At least 2 samples
     * must land — a single sample is not a median and is
     * reported unmeasured (null), never displayed as ping.
     * Blocking — IO dispatcher.
     */
    fun measureRealDelayMs(
        port: Int = Config.AETHER_SOCKS_PORT,
        deadlineMs: Long = System.currentTimeMillis() + 9_000,
        samples: Int = SAMPLES,
        sampleThroughput: Boolean = false,
    ): RealDelay? {
        // Reserve the download-sample window up front so
        // slow traces cannot eat it: proof+ping first,
        // then throughput inside the same total deadline.
        val totalMs = deadlineMs - System.currentTimeMillis()
        val traceDeadlineMs = if (
            sampleThroughput && totalMs > 6_000
        ) {
            deadlineMs - SAMPLE_MAX_MS
        } else {
            deadlineMs
        }
        val delay = measureMedian(
            samples, traceDeadlineMs,
        ) { capMs -> timedTraceMs(port, capMs) }
            ?: return null
        if (!sampleThroughput ||
            deadlineMs - System.currentTimeMillis() < 1_200
        ) {
            return delay
        }
        val kbps = measureDownloadKbps(port, deadlineMs)
        return if (kbps == null) {
            delay
        } else {
            delay.copy(
                throughputKbps = kbps,
                throughputAtMs = System.currentTimeMillis(),
            )
        }
    }

    /**
     * Short real-download sample through SOCKS [port]:
     * up to [SAMPLE_BYTES] from Cloudflare's speed
     * endpoint, hard-capped at [SAMPLE_MAX_MS] and
     * [deadlineMs]. Partial bytes count (a throttled
     * tunnel that moves 8 KiB in the window measured
     * ~19 kbps, honestly). Returns kbps including
     * connect/TLS setup (user-felt short download), 0
     * when HTTP 200 arrived but ~no bytes followed, and
     * null when the sample endpoint itself was
     * unreachable/non-200 — that says nothing about the
     * config and must not punish it. Blocking — IO.
     */
    fun measureDownloadKbps(
        port: Int = Config.AETHER_SOCKS_PORT,
        deadlineMs: Long =
            System.currentTimeMillis() + SAMPLE_MAX_MS,
    ): Long? {
        val started = System.currentTimeMillis()
        val capMs = minOf(
            deadlineMs, started + SAMPLE_MAX_MS,
        )
        if (capMs - started < 300) return null
        return try {
            val conn = URL(
                "https://speed.cloudflare.com/__down" +
                    "?bytes=$SAMPLE_BYTES",
            ).openConnection(socksProxy(port))
                as HttpURLConnection
            conn.connectTimeout = (capMs - started).toInt()
            conn.readTimeout = (capMs - started).toInt()
            conn.setRequestProperty(
                "User-Agent", "WallWeb-Android",
            )
            HttpBody.withDeadline(conn, capMs) {
                conn.connect()
                if (conn.responseCode != 200) {
                    return@withDeadline null
                }
                // Deadline watchdog cuts a trickle at
                // capMs; partial bytes still measure it.
                val total = minOf(
                    HttpBody.read(
                        conn, capMs, SAMPLE_BYTES,
                    ).bytes.size.toLong(),
                    SAMPLE_BYTES.toLong(),
                )
                val elapsedMs = (
                    System.currentTimeMillis() - started
                    ).coerceAtLeast(1)
                if (total == 0L) {
                    // Headers arrived, body never moved:
                    // connected-but-zero, measured 0.
                    0L
                } else {
                    // bits/ms == kbps; cap absurd rates
                    // from a tiny elapsed on fast links.
                    minOf(
                        (total * 8) / elapsedMs, 200_000L,
                    )
                }
            }
        } catch (_: Throwable) {
            null
        }
    }

    /** Median real delay direct (app rides the TUN). IO. */
    fun measureRealDelayDirectMs(
        deadlineMs: Long = System.currentTimeMillis() + 9_000,
        samples: Int = SAMPLES,
    ): RealDelay? = measureMedian(samples, deadlineMs) { capMs ->
        timedTraceDirectMs(capMs)
    }

    private fun measureMedian(
        samples: Int,
        deadlineMs: Long,
        sample: (capMs: Int) -> Long?,
    ): RealDelay? {
        val wanted = samples.coerceAtLeast(2)
        val values = mutableListOf<Long>()
        repeat(wanted) { index ->
            val remaining = deadlineMs - System.currentTimeMillis()
            if (remaining < 300) return@repeat
            // Fair share per remaining sample, floor 1.5 s so
            // a slow-but-real tunnel can still answer; the
            // deadline still bounds the whole measure.
            val cap = maxOf(
                remaining / (wanted - index),
                minOf(1_500L, remaining),
            ).toInt()
            sample(cap)?.takeIf { it in 1..600_000 }
                ?.let { values += it }
        }
        if (values.size < 2) return null
        val median = medianMs(values) ?: return null
        return RealDelay(
            ms = median,
            measuredAtMs = System.currentTimeMillis(),
            samples = values.size,
        )
    }

    /**
     * Single timed HTTPS trace through SOCKS [port] — one
     * sample of the real-delay measure, timed per endpoint
     * attempt. Null on failure. Blocking — IO.
     */
    fun timedTraceMs(port: Int, timeoutMs: Int = 8_000): Long? {
        val started = System.currentTimeMillis()
        val deadlineMs = started + timeoutMs
        for ((index, endpoint) in
            TRACE_ENDPOINTS.take(2).withIndex()) {
            // Fair split (v0.7.35): filtered endpoint 1
            // must not eat the whole sample cap.
            val attemptDeadline = minOf(
                deadlineMs, started + timeoutMs * (index + 1) / 2,
            )
            val hit = traceAttempt(
                endpoint, socksProxy(port), attemptDeadline,
            )
            if (hit != null) return hit.first
        }
        return null
    }

    /** Single timed HTTPS trace direct (through the TUN). */
    fun timedTraceDirectMs(timeoutMs: Int = 8_000): Long? {
        val started = System.currentTimeMillis()
        val deadlineMs = started + timeoutMs
        for ((index, endpoint) in
            TRACE_ENDPOINTS.take(2).withIndex()) {
            val attemptDeadline = minOf(
                deadlineMs, started + timeoutMs * (index + 1) / 2,
            )
            val hit = traceAttempt(endpoint, null, attemptDeadline)
            if (hit != null) return hit.first
        }
        return null
    }

    /** Real exit country only: XX/T1/ZZ/EU/A1/A2 are
     *  placeholders, never foreign-exit proof (v0.7.35). */
    fun validExitCountry(loc: String?): Boolean {
        val c = loc?.trim()?.uppercase() ?: return false
        return c.matches(Regex("[A-Z]{2}")) &&
            c !in setOf("XX", "T1", "ZZ", "EU", "A1", "A2")
    }

    /**
     * Proof + ping through SOCKS [port]. [timeoutMs] is the
     * TOTAL budget (proof + median measure). [fastAccept]
     * returns on proof alone with ping unmeasured — the
     * readiness poll; the caller measures right after
     * (awaitReady) or the monitor fills it in. Blocking — IO.
     */
    fun probeOnce(
        timeoutMs: Int = 12_000,
        port: Int = Config.AETHER_SOCKS_PORT,
        samples: Int = SAMPLES,
        fastAccept: Boolean = false,
    ): TunnelProbe {
        val started = System.currentTimeMillis()
        val deadlineMs = started + timeoutMs
        val body = proofTrace(
            socksProxy(port), deadlineMs, started,
            timeoutMs.toLong(),
        ) ?: return TunnelProbe(success = false)
        val fields = parseTrace(body)
        // Strict proof (v0.7.32): a captive/intercepting
        // 200 without loc+ip is not egress proof.
        if (!validExitCountry(fields["loc"]) ||
            fields["ip"].isNullOrBlank()
        ) return TunnelProbe(success = false)
        val delay = if (fastAccept) {
            null
        } else {
            measureRealDelayMs(port, deadlineMs, samples)
        }
        return TunnelProbe(
            success = true,
            latencyMs = delay?.ms ?: Long.MAX_VALUE,
            exitCountry = fields["loc"],
            warpOn = fields["warp"] == "on" ||
                fields["warp"] == "plus",
            exitIp = fields["ip"],
            measuredAtMs = delay?.measuredAtMs ?: 0,
            samples = delay?.samples ?: 0,
        )
    }

    /**
     * Proof + ping direct (no SOCKS): OpenVPN/SSTP/SoftEther
     * routes where the app rides the TUN, so a direct HTTPS
     * request really travels through the tunnel. Requires
     * real trace fields — a captive/intercepting 200 without
     * loc/ip is not proof of egress. Blocking — IO.
     */
    fun probeDirect(
        timeoutMs: Int = 12_000,
        deadlineMs: Long = Long.MAX_VALUE,
        samples: Int = SAMPLES,
    ): TunnelProbe {
        val started = System.currentTimeMillis()
        val traceDeadlineMs = minOf(
            deadlineMs, started + timeoutMs,
        )
        if (traceDeadlineMs - started < 300) {
            return TunnelProbe(success = false)
        }
        var fields: Map<String, String>? = null
        for ((index, endpoint) in TRACE_ENDPOINTS.withIndex()) {
            val attemptDeadline = if (index == 0) {
                minOf(
                    traceDeadlineMs,
                    started + timeoutMs * 3L / 5,
                )
            } else {
                traceDeadlineMs
            }
            val hit = traceAttempt(endpoint, null, attemptDeadline)
                ?: continue
            val parsed = parseTrace(hit.second)
            if (validExitCountry(parsed["loc"]) &&
                !parsed["ip"].isNullOrBlank()
            ) {
                fields = parsed
                break
            }
        }
        val trace = fields ?: return TunnelProbe(success = false)
        val delay = measureRealDelayDirectMs(
            traceDeadlineMs, samples,
        )
        return TunnelProbe(
            success = true,
            latencyMs = delay?.ms ?: Long.MAX_VALUE,
            exitCountry = trace["loc"],
            warpOn = trace["warp"] == "on" ||
                trace["warp"] == "plus",
            exitIp = trace["ip"],
            measuredAtMs = delay?.measuredAtMs ?: 0,
            samples = delay?.samples ?: 0,
        )
    }

    /** Quick throughput sample (~256 KB). Blocking — call on IO dispatcher. */
    fun probeThroughputKbps(timeoutMs: Int = 20_000): Long {
        val started = System.currentTimeMillis()
        val deadlineMs = started + timeoutMs
        return try {
            val conn = URL("https://speed.cloudflare.com/__down?bytes=262144")
                .openConnection(socksProxy()) as HttpURLConnection
            conn.connectTimeout = timeoutMs
            conn.readTimeout = timeoutMs
            conn.setRequestProperty("User-Agent", "WallWeb-Android")
            // Watchdog at the deadline (v0.7.6): a
            // trickling download is disconnected at the
            // sample window; partial bytes still count
            // toward the rate.
            val total = HttpBody.withDeadline(
                conn, deadlineMs,
            ) {
                conn.connect()
                if (conn.responseCode != 200) return 0
                HttpBody.read(
                    conn, deadlineMs, 262_144 + 65_536,
                ).bytes.size.toLong()
            }
            val elapsedMs = (System.currentTimeMillis() - started).coerceAtLeast(1)
            if (total == 0L) 0 else (total * 8) / elapsedMs // bits/ms == kbps
        } catch (t: Throwable) {
            0
        }
    }

    /**
     * Wait until the tunnel answers through SOCKS5 or
     * [budgetMs] runs out, then measure the real ping
     * (median HTTPS) inside what budget remains, capped at
     * 9 s so Connected is not held hostage by the measure.
     * Too little budget left = ping unmeasured (—), never
     * the cold proof duration dressed up as ping.
     * [stillAlive] lets the caller abort early if the core
     * process died.
     */
    suspend fun awaitReady(
        budgetMs: Long,
        stillAlive: () -> Boolean,
        cancelled: AtomicBoolean,
    ): TunnelProbe = withContext(Dispatchers.IO) {
        val deadline = System.currentTimeMillis() + budgetMs
        var last = TunnelProbe(success = false)
        while (!cancelled.get()) {
            val remaining = deadline - System.currentTimeMillis()
            if (remaining <= 0) break
            if (!stillAlive()) break
            // Never let one probe overshoot the route budget.
            last = probeOnce(
                timeoutMs = minOf(4_000L, remaining)
                    .toInt().coerceAtLeast(500),
                fastAccept = true,
            )
            if (last.success) {
                val measureDeadline = minOf(
                    deadline,
                    System.currentTimeMillis() + 9_000,
                )
                val delay = if (
                    measureDeadline - System.currentTimeMillis() >= 1_500 &&
                    stillAlive() && !cancelled.get()
                ) {
                    measureRealDelayMs(
                        deadlineMs = measureDeadline,
                    )
                } else {
                    null
                }
                return@withContext if (delay != null) {
                    last.copy(
                        latencyMs = delay.ms,
                        measuredAtMs = delay.measuredAtMs,
                        samples = delay.samples,
                    )
                } else {
                    last
                }
            }
            val left = deadline - System.currentTimeMillis()
            if (left <= 0) break
            // Readiness poll 350 ms (data pass): each
            // poll is a full HTTPS trace attempt; at
            // 75 ms a slow scan burned several TLS
            // handshakes a second for no faster win
            // (scan itself takes seconds). +~140 ms
            // average readiness latency, ~5x fewer
            // probe bytes during connect.
            delay(minOf(350L, left))
        }
        last
    }
}
