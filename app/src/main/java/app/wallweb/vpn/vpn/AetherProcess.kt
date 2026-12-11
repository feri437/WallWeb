package app.wallweb.vpn.vpn

import android.content.Context
import android.util.Log
import app.wallweb.vpn.Config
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

    private val logLock = Any()
    private val recentLog = ArrayDeque<String>()

    val isRunning: Boolean
        get() = process?.let { runCatching { it.exitValue() }.isFailure } ?: false

    /** Last log lines from the core, for diagnostics. */
    fun logTail(): List<String> = synchronized(logLock) { recentLog.toList() }

    fun binaryFile(): File = File(context.applicationInfo.nativeLibraryDir, "libaether.so")

    fun identityDir(): File = File(context.filesDir, "aether").apply { mkdirs() }

    /**
     * Start the core with [modeArgs] (e.g. --masque --h3). Returns false if the
     * binary is missing/not executable. Does not wait for tunnel readiness.
     */
    fun start(
        modeArgs: List<String>,
        exitLoc: String? = null,
        scanMode: String = "turbo",
    ): Boolean {
        stop()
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
        restoreLastConn(dir, carrier)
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
            "--dns", "1.1.1.1,1.0.0.1",
            "--log-level", "info",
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
            val started = builder.start()
            process = started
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

    @Volatile
    private var lastCarrier: String? = null

    private fun carrierOf(modeArgs: List<String>): String = when {
        "--wg" in modeArgs -> "wireguard"
        "--h2" in modeArgs -> "masque-h2"
        else -> "masque-h3"
    }

    private fun lastConnCarrier(file: File): String? = try {
        if (!file.exists()) null
        else Regex("carrier\\s*=\\s*\"([^\"]*)\"")
            .find(file.readText())?.groupValues?.get(1)
    } catch (_: Throwable) {
        null
    }

    private fun restoreLastConn(dir: File, carrier: String) {
        try {
            val live = File(dir, "aether-lastconn.toml")
            val cache = File(dir, "lastconn-cache-$carrier.toml")
            if (lastConnCarrier(live) == carrier) {
                // Newest copy already in place; refresh the cache copy.
                live.copyTo(cache, overwrite = true)
            } else if (cache.exists()) {
                cache.copyTo(live, overwrite = true)
                CrashLog.note("restored cached $carrier gateway, quick-reconnect")
            }
        } catch (t: Throwable) {
            Log.w(TAG, "lastconn restore failed", t)
        }
    }

    private fun snapshotLastConn() {
        val carrier = lastCarrier ?: return
        try {
            val dir = identityDir()
            val live = File(dir, "aether-lastconn.toml")
            if (lastConnCarrier(live) == carrier) {
                live.copyTo(
                    File(dir, "lastconn-cache-$carrier.toml"), overwrite = true
                )
            }
        } catch (t: Throwable) {
            Log.w(TAG, "lastconn snapshot failed", t)
        }
    }

    fun stop() {
        snapshotLastConn()
        val current = process ?: return
        process = null
        try {
            current.destroy()
            // Give it a moment to release the SOCKS port, then force.
            Thread.sleep(300)
            if (runCatching { current.exitValue() }.isFailure) {
                current.destroyForcibly()
            }
        } catch (t: Throwable) {
            Log.w(TAG, "error stopping Aether", t)
        }
    }

    private fun drainLog(proc: Process) {
        try {
            proc.inputStream.bufferedReader().forEachLine { line ->
                Log.i(TAG, line)
                synchronized(logLock) {
                    recentLog.addLast(line)
                    while (recentLog.size > MAX_LOG_LINES) recentLog.removeFirst()
                }
            }
        } catch (_: Throwable) {
            // stream closed on process exit
        }
        val code = runCatching { proc.exitValue() }.getOrNull()
        Log.i(TAG, "Aether exited (code=$code)")
        CrashLog.note("Aether exited code=$code tail=${logTail().takeLast(3)}")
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

    /** Single trace probe. Blocking — call on IO dispatcher. */
    fun probeOnce(timeoutMs: Int = 12_000, port: Int = Config.AETHER_SOCKS_PORT): TunnelProbe {
        val started = System.currentTimeMillis()
        return try {
            val conn = URL("https://www.cloudflare.com/cdn-cgi/trace")
                .openConnection(socksProxy(port)) as HttpURLConnection
            conn.connectTimeout = timeoutMs
            conn.readTimeout = timeoutMs
            conn.setRequestProperty("User-Agent", "WallWeb-Android")
            val body = conn.inputStream.bufferedReader().use { it.readText() }
            val latency = System.currentTimeMillis() - started
            val fields = body.lineSequence()
                .mapNotNull { line ->
                    val idx = line.indexOf('=')
                    if (idx > 0) line.substring(0, idx) to line.substring(idx + 1) else null
                }
                .toMap()
            TunnelProbe(
                success = conn.responseCode == 200,
                latencyMs = latency,
                exitCountry = fields["loc"],
                warpOn = fields["warp"] == "on" || fields["warp"] == "plus",
            )
        } catch (t: Throwable) {
            TunnelProbe(success = false)
        }
    }

    /**
     * Direct HTTPS trace probe (no SOCKS). Used on the OpenVPN route,
     * where the app is not excluded from the TUN, so a direct request
     * really travels through the tunnel and proves ping + exit country.
     * Blocking — call on IO dispatcher.
     */
    fun probeDirect(timeoutMs: Int = 12_000): TunnelProbe {
        val started = System.currentTimeMillis()
        return try {
            val conn = URL("https://www.cloudflare.com/cdn-cgi/trace")
                .openConnection() as HttpURLConnection
            conn.connectTimeout = timeoutMs
            conn.readTimeout = timeoutMs
            conn.setRequestProperty("User-Agent", "WallWeb-Android")
            val body = conn.inputStream.bufferedReader().use { it.readText() }
            val fields = body.lineSequence()
                .mapNotNull { line ->
                    val idx = line.indexOf('=')
                    if (idx > 0) line.substring(0, idx) to line.substring(idx + 1) else null
                }
                .toMap()
            TunnelProbe(
                success = conn.responseCode == 200,
                latencyMs = System.currentTimeMillis() - started,
                exitCountry = fields["loc"],
                warpOn = fields["warp"] == "on" || fields["warp"] == "plus",
            )
        } catch (t: Throwable) {
            TunnelProbe(success = false)
        }
    }

    /** Quick throughput sample (~256 KB). Blocking — call on IO dispatcher. */
    fun probeThroughputKbps(timeoutMs: Int = 20_000): Long {
        val started = System.currentTimeMillis()
        return try {
            val conn = URL("https://speed.cloudflare.com/__down?bytes=262144")
                .openConnection(socksProxy()) as HttpURLConnection
            conn.connectTimeout = timeoutMs
            conn.readTimeout = timeoutMs
            conn.setRequestProperty("User-Agent", "WallWeb-Android")
            var total = 0L
            conn.inputStream.use { input ->
                val buffer = ByteArray(16384)
                while (true) {
                    val read = input.read(buffer)
                    if (read < 0) break
                    total += read
                }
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
            last = probeOnce(timeoutMs = minOf(8_000L, remaining).toInt().coerceAtLeast(500))
            if (last.success) return@withContext last
            val left = deadline - System.currentTimeMillis()
            if (left <= 0) break
            delay(minOf(1_500L, left))
        }
        last
    }
}
