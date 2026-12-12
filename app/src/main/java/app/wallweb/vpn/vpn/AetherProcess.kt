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
 * SOCKS5 listener succeeds (v2.4.0 binds the port before the tunnel is up,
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
            "--dual",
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
    val latencyMs: Long = Long.MAX_VALUE,
    val throughputKbps: Long = 0,
    val exitCountry: String? = null,
    val warpOn: Boolean = false,
    /** Exit IP from the trace (diagnostics/proof), if present. */
    val exitIp: String? = null,
)

/**
 * Probes the Aether tunnel with real HTTPS requests through its SOCKS5:
 * cloudflare trace (latency + exit country + warp flag) and optionally a
 * small download for throughput. Our own process is excluded from the VPN,
 * so these requests only succeed if the tunnel itself works.
 */
object TunnelProber {

    private fun socksProxy(port: Int = Config.AETHER_SOCKS_PORT): Proxy =
        Proxy(Proxy.Type.SOCKS, InetSocketAddress("127.0.0.1", port))

    /**
     * Single trace probe. Blocking — call on IO dispatcher.
     * IP-literal URL (v0.6.0): www.cloudflare.com was resolved by the
     * local (filtered) resolver before the SOCKS request, so proof
     * failed on working tunnels/configs. 1.1.1.1 serves the same
     * trace with a valid cert and needs no DNS.
     */
    fun probeOnce(
        timeoutMs: Int = 12_000,
        port: Int = Config.AETHER_SOCKS_PORT,
        latencyAttempts: Int = 2,
        // Fast-accept (v0.7.13 speed): trace-200 is the
        // proof; latency RTT measure runs async in the
        // monitor instead of gating the winner.
        fastAccept: Boolean = false,
        // Xray SOCKS accepts locally before the remote
        // leg exists, so a SOCKS connect-RTT read ~10 ms
        // on the phone while the real chain delay was
        // 1016 ms (v0.7.17). For Xray ports the latency
        // IS the timed HTTPS trace, never the local RTT.
        httpsLatency: Boolean = false,
    ): TunnelProbe {
        val started = System.currentTimeMillis()
        // timeoutMs is the TOTAL deadline (v0.7.5),
        // latency measure included: connect, headers,
        // body and the RTT connects used to each get
        // a fresh timeoutMs/6 s, so one probe could
        // run multiples past the caller's budget.
        val deadlineMs = started + timeoutMs
        // Proof endpoint fallback (v0.7.23): 1.1.1.1
        // alone meant one blocked/filtered trace host
        // failed proof on a working tunnel (and fed the
        // 24 h proof-failed memory). Fall back to
        // 1.0.0.1, then the hostname form (remote DNS
        // through the SOCKS). The first endpoint gets at
        // most 60% of the budget so fallback time
        // always remains.
        val endpoints = listOf(
            "https://1.1.1.1/cdn-cgi/trace",
            "https://1.0.0.1/cdn-cgi/trace",
            "https://www.cloudflare.com/cdn-cgi/trace",
        )
        var code = -1
        var body: String? = null
        for ((index, endpoint) in endpoints.withIndex()) {
            val remaining = deadlineMs -
                System.currentTimeMillis()
            if (remaining < 300) break
            val attemptDeadline = if (index == 0 &&
                endpoints.size > 1
            ) {
                minOf(
                    deadlineMs,
                    started + (timeoutMs * 3L / 5),
                )
            } else {
                deadlineMs
            }
            try {
                val conn = URL(endpoint)
                    .openConnection(socksProxy(port))
                    as HttpURLConnection
                conn.connectTimeout = remaining.toInt()
                conn.readTimeout = remaining.toInt()
                conn.setRequestProperty(
                    "User-Agent", "WallWeb-Android",
                )
                val (attemptCode, attemptBody) =
                    HttpBody.withDeadline(
                        conn, attemptDeadline,
                    ) {
                        conn.connect()
                        val c = conn.responseCode
                        c to HttpBody.readText(
                            conn, attemptDeadline, 65_536,
                        )
                    }
                if (attemptBody != null &&
                    attemptCode == 200
                ) {
                    code = attemptCode
                    body = attemptBody
                    break
                }
            } catch (_: Throwable) {
                // next proof endpoint
            }
        }
        return try {
            if (body == null) {
                return TunnelProbe(success = false)
            }
            val httpsMs = System.currentTimeMillis() - started
            // Real tunnel latency, not probe duration: the trace request
            // includes DNS + TLS + HTTP through the tunnel and read
            // 3758 ms in the field while the core reported 497 ms to
            // Cloudflare. TCP-connect RTT through the SOCKS is honest.
            // Capped by what is left of the deadline; a
            // starved measure falls back to httpsMs.
            val latencyRemaining = deadlineMs -
                System.currentTimeMillis()
            val latency = if (!fastAccept && !httpsLatency &&
                latencyRemaining > 300
            ) {
                measureLatencyMs(
                    port, latencyAttempts,
                    deadlineMs = deadlineMs,
                ).takeIf { it > 0 } ?: httpsMs
            } else {
                httpsMs
            }
            val fields = body.orEmpty().lineSequence()
                .mapNotNull { line ->
                    val idx = line.indexOf('=')
                    if (idx > 0) line.substring(0, idx) to line.substring(idx + 1) else null
                }
                .toMap()
            TunnelProbe(
                success = code == 200,
                latencyMs = latency,
                exitCountry = fields["loc"],
                warpOn = fields["warp"] == "on" || fields["warp"] == "plus",
                exitIp = fields["ip"],
            )
        } catch (t: Throwable) {
            TunnelProbe(success = false)
        }
    }

    /**
     * Timed single HTTPS trace through SOCKS [port] — the
     * v2rayNG real-delay measure: elapsed ms of one real request
     * through the config, null on failure. Blocking — IO.
     */
    fun timedTraceMs(port: Int, timeoutMs: Int = 8_000): Long? {
        val started = System.currentTimeMillis()
        val deadlineMs = started + timeoutMs
        // Endpoint fallback (v0.7.23), same as probeOnce:
        // a blocked 1.1.1.1 must not mark every config
        // real-ping-failed. First endpoint capped at 60%
        // of the budget so the fallback keeps time.
        val endpoints = listOf(
            "https://1.1.1.1/cdn-cgi/trace",
            "https://1.0.0.1/cdn-cgi/trace",
        )
        for ((index, endpoint) in endpoints.withIndex()) {
            val remaining = deadlineMs -
                System.currentTimeMillis()
            if (remaining < 300) break
            val attemptDeadline = if (index == 0) {
                minOf(
                    deadlineMs,
                    started + (timeoutMs * 3L / 5),
                )
            } else {
                deadlineMs
            }
            try {
                val conn = URL(endpoint)
                    .openConnection(socksProxy(port))
                    as HttpURLConnection
                conn.connectTimeout = remaining.toInt()
                conn.readTimeout = remaining.toInt()
                conn.setRequestProperty(
                    "User-Agent", "WallWeb-Android",
                )
                val code = HttpBody.withDeadline(
                    conn, attemptDeadline,
                ) {
                    conn.connect()
                    val c = conn.responseCode
                    HttpBody.readText(
                        conn, attemptDeadline, 65_536,
                    ) ?: return@withDeadline -1
                    c
                }
                if (code == 200) {
                    return System.currentTimeMillis() - started
                }
            } catch (_: Throwable) {
                // next proof endpoint
            }
        }
        return null
    }

    /**
     * Direct HTTPS trace probe (no SOCKS). Used on the OpenVPN route,
     * where the app is not excluded from the TUN, so a direct request
     * really travels through the tunnel and proves ping + exit country.
     * Blocking — call on IO dispatcher.
     */
    fun probeDirect(
        timeoutMs: Int = 12_000,
        deadlineMs: Long = Long.MAX_VALUE,
    ): TunnelProbe {
        val started = System.currentTimeMillis()
        // Deadline-capped proof (v0.6.9, v0.7.4):
        // connect gets its cap, the read gets what
        // remains after connect — not half the budget
        // each. The latency measure is capped by what
        // is left after the trace succeeds.
        val remaining0 = deadlineMs - started
        if (remaining0 < 300) return TunnelProbe(success = false)
        // Trace deadline (v0.7.6): the caller's route
        // deadline AND timeoutMs both bound connect+
        // headers+body — with deadlineMs=MAX_VALUE a
        // trickling body used to run past timeoutMs on
        // inactivity timeouts alone.
        val traceDeadlineMs = minOf(
            deadlineMs, started + timeoutMs,
        )
        // v0.7.28: same endpoint fallback as probeOnce —
        // a filtered 1.1.1.1 used to false-fail working
        // route tunnels and sink their hosts.
        for (traceUrl in listOf(
            "https://1.1.1.1/cdn-cgi/trace",
            "https://1.0.0.1/cdn-cgi/trace",
            "https://cloudflare.com/cdn-cgi/trace",
        )) {
        try {
            val conn = URL(traceUrl)
                .openConnection() as HttpURLConnection
            conn.connectTimeout = minOf(
                timeoutMs.toLong(), remaining0,
            ).toInt()
            conn.readTimeout = minOf(
                timeoutMs.toLong(), remaining0,
            ).toInt()
            conn.setRequestProperty("User-Agent", "WallWeb-Android")
            // Watchdog disconnect at the trace deadline
            // (v0.7.6); responseCode captured inside,
            // before any disconnect can race it.
            val (code, body) = HttpBody.withDeadline(
                conn, traceDeadlineMs,
            ) {
                conn.connect()
                val code = conn.responseCode
                code to HttpBody.readText(
                    conn, traceDeadlineMs, 65_536,
                )
            }
            if (body == null) {
                continue
            }
            val httpsMs = System.currentTimeMillis() - started
            // Latency measure capped by the TRACE deadline
            // (v0.7.7), not only the caller's: with
            // deadlineMs=MAX_VALUE the measure added up to
            // 12 s past timeoutMs. timeoutMs is the total
            // probe budget, trace + latency included.
            val latencyRemaining = traceDeadlineMs -
                System.currentTimeMillis()
            val latency = if (latencyRemaining > 300) {
                measureDirectLatencyMs(
                    deadlineMs = traceDeadlineMs,
                ).takeIf { it > 0 } ?: httpsMs
            } else {
                httpsMs
            }
            val fields = body.lineSequence()
                .mapNotNull { line ->
                    val idx = line.indexOf('=')
                    if (idx > 0) line.substring(0, idx) to line.substring(idx + 1) else null
                }
                .toMap()
            // Require real trace fields: a captive or
            // intercepting 200 without loc/ip is not
            // proof of egress.
            if (code != 200 || fields["loc"].isNullOrBlank() ||
                fields["ip"].isNullOrBlank()
            ) {
                continue
            }
            return TunnelProbe(
                success = true,
                latencyMs = latency,
                exitCountry = fields["loc"],
                warpOn = fields["warp"] == "on" || fields["warp"] == "plus",
            )
        } catch (t: Throwable) {
            continue
        }
        }
        return TunnelProbe(success = false)
    }

    /**
     * Tunnel RTT: TCP connect through the SOCKS5 to 1.1.1.1:443,
     * best of 2. Returns -1 when measurement fails. Blocking — IO.
     */
    fun measureLatencyMs(
        port: Int = Config.AETHER_SOCKS_PORT,
        attempts: Int = 2,
        deadlineMs: Long = Long.MAX_VALUE,
    ): Long {
        // Tor field log: ping showed 11881 ms — the first stream pays
        // circuit building, so a cold connect is not RTT. With
        // attempts > 2 the first connect only warms the circuit and
        // is discarded; the best warm connect is the honest RTT.
        var best = Long.MAX_VALUE
        val totalAttempts = attempts.coerceAtLeast(1)
        repeat(totalAttempts) { index ->
            // Fair share of the remaining deadline per
            // attempt (v0.7.5): the measure as a whole
            // cannot outlive the probe budget.
            val remaining = deadlineMs -
                System.currentTimeMillis()
            if (remaining < 100) return@repeat
            val cap = if (attempts > 2) 10_000L else 6_000L
            val attemptTimeout = minOf(
                cap, remaining / (totalAttempts - index),
            ).coerceAtLeast(50).toInt()
            val started = System.currentTimeMillis()
            try {
                Socks5.connectTcp(
                    "127.0.0.1", port, "1.1.1.1", 443,
                    timeoutMs = attemptTimeout,
                ).use { }
                if (attempts <= 2 || index > 0) {
                    best = minOf(best, System.currentTimeMillis() - started)
                }
            } catch (_: Throwable) {
            }
        }
        return if (best == Long.MAX_VALUE) -1 else best
    }

    /** Direct TCP RTT to 1.1.1.1:443 (OpenVPN route, app in TUN). IO.
     *  [timeoutMs] caps the WHOLE measure (v0.7.7): the two
     *  attempts split what remains of it / of [deadlineMs],
     *  instead of each attempt getting the full timeout. */
    fun measureDirectLatencyMs(
        timeoutMs: Int = 6_000,
        deadlineMs: Long = Long.MAX_VALUE,
        // 1 when the session is stable (v0.7.19): the
        // second connect only de-noised the ping display.
        attempts: Int = 2,
    ): Long {
        val measureDeadlineMs = minOf(
            deadlineMs,
            System.currentTimeMillis() + timeoutMs,
        )
        var best = Long.MAX_VALUE
        val totalAttempts = attempts.coerceAtLeast(1)
        repeat(totalAttempts) { index ->
            val remainingMs = measureDeadlineMs -
                System.currentTimeMillis()
            if (remainingMs < 50) return@repeat
            val attemptTimeoutMs = minOf(
                6_000L, remainingMs / (totalAttempts - index),
            ).coerceAtLeast(50).toInt()
            val started = System.currentTimeMillis()
            try {
                java.net.Socket().use { socket ->
                    socket.tcpNoDelay = true
                    socket.connect(
                        InetSocketAddress("1.1.1.1", 443),
                        attemptTimeoutMs,
                    )
                }
                best = minOf(best, System.currentTimeMillis() - started)
            } catch (_: Throwable) {
            }
        }
        return if (best == Long.MAX_VALUE) -1 else best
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
     * Wait until the tunnel answers through SOCKS5 or [budgetMs] runs out.
     * [stillAlive] lets the caller abort early if the core process died.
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
            if (last.success) return@withContext last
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
