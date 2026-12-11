package app.wallweb.vpn.configs

import android.content.Context
import android.util.Log
import app.wallweb.vpn.CrashLog
import app.wallweb.vpn.DiagLog
import java.io.File
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Xray-core as a separate exec process (same pattern as Aether):
 * binary ships as jniLibs/arm64-v8a/libxray.so, exec'd from
 * nativeLibraryDir, SOCKS5 inbound on 127.0.0.1 fed by Tun2Socks.
 * Separate process because the in-process IPtProxy gomobile AAR
 * already owns libgojni.so / the Go runtime (AAR clash).
 * Build: tools-build-xray.sh (pinned Xray-core tag, MPL-2.0).
 */
class XrayProcess(private val context: Context) {

    @Volatile private var process: Process? = null
    private val running = AtomicBoolean(false)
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
        return try {
            val dir = File(context.filesDir, "xray").apply { mkdirs() }
            val configFile = File(dir, "config-$tag.json")
            configFile.writeText(configJson)
            val builder = ProcessBuilder(
                binary.absolutePath, "run", "-c", configFile.absolutePath,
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
                        synchronized(logLines) {
                            logLines.addLast(line)
                            while (logLines.size > 40) logLines.removeFirst()
                        }
                    }
                } catch (_: Throwable) {
                }
                running.set(false)
            }, "wallweb-xray-log").apply { isDaemon = true }.start()
            DiagLog.log(
                "xray started",
                "tag=$tag binary=${binary.length()}B",
            )
            true
        } catch (t: Throwable) {
            Log.e(TAG, "xray exec failed", t)
            CrashLog.record("xray start tag=$tag", t)
            running.set(false)
            false
        }
    }

    @Synchronized
    fun stop() {
        val proc = process
        process = null
        running.set(false)
        if (proc != null) {
            try {
                proc.destroy()
                if (!proc.waitFor(2, java.util.concurrent.TimeUnit.SECONDS)) {
                    proc.destroyForcibly()
                }
            } catch (_: Throwable) {
            }
        }
    }

    fun stopAsync() {
        Thread({ stop() }, "wallweb-xray-stop")
            .apply { isDaemon = true }.start()
    }

    fun logTail(): List<String> = synchronized(logLines) { logLines.toList() }

    companion object {
        private const val TAG = "XrayProcess"
    }
}
