package app.wallweb.vpn.configs

import android.content.Context
import android.util.Log
import app.wallweb.vpn.CrashLog
import app.wallweb.vpn.DiagLog
import app.wallweb.vpn.boundedLines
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

    // Process identity is the truth (v0.7.8): a predecessor
    // that survived stop()'s waits still holds its SOCKS
    // port, so isRunning must stay true for it even though
    // the running flag was cleared — the gate/checker rely
    // on this to refuse reusing the port.
    val isRunning: Boolean
        get() = process?.isAlive == true

    fun binaryFile(): File =
        File(context.applicationInfo.nativeLibraryDir, "libxray.so")

    fun binaryPresent(): Boolean =
        binaryFile().let { it.exists() && it.length() > 0 }

    /** Start core with [configJson]. Returns false if exec failed. */
    @Synchronized
    fun start(configJson: String, tag: String = "main"): Boolean {
        stop()
        if (process?.isAlive == true) {
            // Predecessor survived destroy+destroyForcibly
            // waits (v0.7.8, ByeDpiProcess guard parity):
            // starting a second core would bind-fail on
            // the SOCKS port and probes would be answered
            // by the OLD config. Abort honestly; the
            // reference is kept so a later stop()/start()
            // can reap it once it finally exits.
            DiagLog.log(
                "xray start aborted",
                "previous core still running tag=$tag",
            )
            return false
        }
        val socksPort = Regex("\"port\"\\s*:\\s*(\\d+)")
            .find(configJson)?.groupValues?.get(1)?.toIntOrNull()
        if (socksPort != null &&
            !app.wallweb.vpn.CorePidFile.reapOrphan(
                context, "xray-$tag", socksPort, "libxray.so",
            )
        ) {
            DiagLog.log(
                "xray start aborted",
                "SOCKS port $socksPort held by unknown owner tag=$tag",
            )
            return false
        }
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
            // Credentials: owner-only even though filesDir
            // is app-private (PART B defense in depth).
            runCatching {
                file.setReadable(false, false)
                file.setReadable(true, true)
                file.setWritable(false, false)
                file.setWritable(true, true)
            }
            configFile = file
            val builder = ProcessBuilder(
                binary.absolutePath, "run", "-c", file.absolutePath,
            )
            builder.directory(dir)
            builder.redirectErrorStream(true)
            builder.environment()["XRAY_LOCATION_ASSET"] = dir.absolutePath
            val proc = builder.start()
            try { proc.outputStream.close() } catch (_: Throwable) {}
            process = proc
            if (socksPort != null) {
                app.wallweb.vpn.CorePidFile.record(
                    context, "xray-$tag", proc, socksPort,
                    "libxray.so",
                )
            }
            running.set(true)
            Thread({
                try {
                    // Bounded lines (all-cores audit): an
                    // endless log line must not OOM the
                    // supervisor; draining continues.
                    boundedLines(proc.inputStream) { line ->
                        // Only the current generation writes the log;
                        // a dying predecessor must not pollute it.
                        if (generation.get() == gen) {
                            synchronized(logLines) {
                                // 40 x 4 KB lines retained
                                // per instance; tail detail
                                // needs the head of a line.
                                logLines.addLast(
                                    line.take(1_024),
                                )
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
                    // Core death was silent in DiagLog
                    // (PART B): callers logged only their
                    // own probe failure. Tail carries the
                    // load error / panic reason.
                    DiagLog.log(
                        "xray exited",
                        "tag=$tag gen=$gen " +
                            "tail=${logTail().takeLast(3)}",
                    )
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

    /** Generation token for stop-if-current (all-cores
     *  audit): an async teardown must not stop the core
     *  a newer session started on this shared object. */
    val sessionToken: Int get() = generation.get()

    @Synchronized
    fun stopIfCurrent(token: Int) {
        if (token != generation.get()) return
        stop()
    }

    @Synchronized
    fun stop() {
        // Invalidate the current reader thread first: its EOF (from
        // the destroy below) must not touch a later instance.
        generation.incrementAndGet()
        val proc = process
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
        // Drop the references only once exit is confirmed
        // (v0.7.8): discarding them while the core still
        // lives made isRunning lie and let start() spawn
        // a second core over the same SOCKS port. The
        // config file (credentials) likewise stays until
        // the core that reads it is actually dead; the
        // next stop() deletes it.
        if (proc == null || !proc.isAlive) {
            if (process === proc) process = null
            configFile?.let { runCatching { it.delete() } }
            configFile = null
        } else {
            DiagLog.log(
                "xray stop: core still alive",
                "keeping reference for later reap",
            )
        }
    }

    fun logTail(): List<String> = synchronized(logLines) { logLines.toList() }

    companion object {
        private const val TAG = "XrayProcess"
    }
}
