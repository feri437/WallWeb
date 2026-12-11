package app.wallweb.vpn.configs

import android.content.Context
import android.util.Log
import app.wallweb.vpn.CrashLog
import app.wallweb.vpn.DiagLog
import java.io.File
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

/**
 * Xray-core as a separate exec process (same pattern as Aether):
 * binary ships as jniLibs/arm64-v8a/libxray.so, exec'd from
 * nativeLibraryDir, SOCKS5 inbound on 127.0.0.1 fed by Tun2Socks.
 * Separate process because the in-process IPtProxy gomobile AAR
 * already owns libgojni.so / the Go runtime (AAR clash).
 * Build: tools-build-xray.sh (pinned Xray-core tag, MPL-2.0).
 *
 * Each start gets a generation number and a unique config file:
 * a previous instance's log-reader thread hitting EOF must not
 * flip `running` for the new instance, and concurrent test
 * instances (single real-ping vs batch) must not overwrite each
 * other's config file. The config file (contains credentials) is
 * deleted on stop.
 */
class XrayProcess(private val context: Context) {

    @Volatile private var process: Process? = null
    @Volatile private var configFile: File? = null
    private val running = AtomicBoolean(false)
    private val generation = AtomicInteger(0)
    private val logLines = ArrayDeque<String>()

    val isRunning: Boolean
        get() = running.get() && process?.isAlive == true

    fun binaryFile(): File =
        File(context.applicationInfo.nativeLibraryDir, "libxray.so")

    fun binaryPresent(): Boolean =
        binaryFile().let { it.exists() && it.length() > 0 }

    /** Start core with [configJson]. Returns false if exec failed. */
    @Synchronized
    fun start(configJson: String, tag: String = "main"): Boolean {
        stop()
        val binary = binaryFile()
        if (!binaryPresent()) {
            DiagLog.log("xray binary missing", "path=${binary.absolutePath}")
            return false
        }
        val gen = generation.incrementAndGet()
        return try {
            synchronized(logLines) { logLines.clear() }
            val dir = File(context.filesDir, "xray").apply { mkdirs() }
            val safeTag = tag.replace(Regex("[^A-Za-z0-9_-]"), "_")
            // Clean stale config files (they carry credentials and
            // persist after a crash — audit): same-tag leftovers
            // always, any config-*.json older than 10 min. A fresh
            // file from a concurrent test instance is left alone
            // (it may not have been read by its core yet).
            val staleBefore = System.currentTimeMillis() - 600_000
            dir.listFiles()?.forEach { stale ->
                if (stale.name.startsWith("config-") &&
                    stale.name.endsWith(".json") &&
                    (stale.name.startsWith("config-$safeTag-") ||
                        stale.lastModified() < staleBefore)
                ) {
                    runCatching { stale.delete() }
                }
            }
            val file = File(
                dir,
                "config-$safeTag-$gen-${System.nanoTime()}.json",
            )
            file.writeText(configJson)
            configFile = file
            val builder = ProcessBuilder(
                binary.absolutePath, "run", "-c", file.absolutePath,
            )
            builder.directory(dir)
            builder.redirectErrorStream(true)
            builder.environment()["XRAY_LOCATION_ASSET"] = dir.absolutePath
            val proc = builder.start()
            process = proc
            running.set(true)
            Thread({
                try {
                    proc.inputStream.bufferedReader().forEachLine { line ->
                        // Only the current generation writes the log;
                        // a dying predecessor must not pollute it.
                        if (generation.get() == gen) {
                            synchronized(logLines) {
                                logLines.addLast(line)
                                while (logLines.size > 40) {
                                    logLines.removeFirst()
                                }
                            }
                        }
                    }
                } catch (_: Throwable) {
                }
                // EOF of an old instance must not flip running for
                // a newer one started in the meantime.
                if (generation.get() == gen) {
                    running.set(false)
                }
            }, "wallweb-xray-log-$gen").apply { isDaemon = true }.start()
            DiagLog.log(
                "xray started",
                "tag=$tag gen=$gen binary=${binary.length()}B",
            )
            true
        } catch (t: Throwable) {
            Log.e(TAG, "xray exec failed", t)
            CrashLog.record("xray start tag=$tag", t)
            if (generation.get() == gen) {
                running.set(false)
                process = null
                configFile?.let { runCatching { it.delete() } }
                configFile = null
            }
            false
        }
    }

    @Synchronized
    fun stop() {
        // Invalidate the current reader thread first: its EOF (from
        // the destroy below) must not touch a later instance.
        generation.incrementAndGet()
        val proc = process
        process = null
        running.set(false)
        if (proc != null) {
            try {
                proc.destroy()
                if (!proc.waitFor(2, TimeUnit.SECONDS)) {
                    proc.destroyForcibly()
                    // Actually reap it: a zombie still holding the
                    // SOCKS port breaks the next instance's bind.
                    proc.waitFor(2, TimeUnit.SECONDS)
                }
            } catch (_: Throwable) {
            }
        }
        configFile?.let { runCatching { it.delete() } }
        configFile = null
    }

    fun logTail(): List<String> = synchronized(logLines) { logLines.toList() }

    companion object {
        private const val TAG = "XrayProcess"
    }
}
