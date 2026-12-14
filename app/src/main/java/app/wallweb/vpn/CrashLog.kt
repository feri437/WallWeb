package app.wallweb.vpn

import android.content.Context
import android.os.Build
import android.util.Log
import java.io.File
import java.io.PrintWriter
import java.io.StringWriter
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/**
 * Crash + error log kept on-device (filesDir/crash.log) so Farham can send
 * the exact stack trace from Settings → «گزارش خطا» (copy/share) instead of
 * guessing. Installed as the global uncaught-exception handler in
 * [WallWebApp]; also used to record non-fatal connect-path failures
 * (Aether exec, TUN establish, foreground-service start) so even a
 * "connect failed" toast leaves a diagnosable trace.
 *
 * Never throws: every operation is guarded, logging must not crash the app.
 */
object CrashLog {

    private const val TAG = "CrashLog"
    private const val FILE_NAME = "crash.log"
    private const val MAX_BYTES = 256 * 1024
    /** Per-record cap: a deep cause chain / core tail
     *  must not write (and later read back) megabytes
     *  in one record past the file cap. */
    private const val MAX_RECORD_CHARS = 32 * 1024

    @Volatile
    private var appContext: Context? = null
    @Volatile
    private var installed = false

    fun install(context: Context) {
        // Idempotent (audit code 127): a second
        // install would capture our own handler as
        // "previous" and recurse on every crash.
        if (installed) return
        try {
            appContext = context.applicationContext
            installed = true
            val previous = Thread.getDefaultUncaughtExceptionHandler()
            Thread.setDefaultUncaughtExceptionHandler { thread, error ->
                try {
                    record("CRASH on thread ${thread.name}", error)
                } catch (_: Throwable) {
                    // Logging must never mask the original crash.
                }
                // Delegate so Android still shows its dialog / kills the process.
                if (previous != null) {
                    previous.uncaughtException(thread, error)
                } else {
                    android.os.Process.killProcess(android.os.Process.myPid())
                }
            }
        } catch (t: Throwable) {
            Log.w(TAG, "install failed", t)
        }
    }

    /** Record a non-fatal error with its stack trace. Safe from any thread. */
    fun record(where: String, error: Throwable? = null) {
        try {
            val ctx = appContext ?: return
            val stamp = SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.US).format(Date())
            val sb = StringBuilder()
            sb.append("\n==== ").append(stamp).append("  ")
                .append(where.take(512)).append(" ====\n")
            sb.append(deviceInfo(ctx)).append('\n')
            if (error != null) {
                val sw = StringWriter()
                error.printStackTrace(PrintWriter(sw))
                sb.append(sw.toString().take(MAX_RECORD_CHARS))
            }
            append(ctx, sb.toString())
        } catch (_: Throwable) {
            // Never throw from logging.
        }
    }

    /** Record a plain diagnostic line (no stack trace). */
    fun note(message: String) {
        try {
            val ctx = appContext ?: return
            val stamp = SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.US).format(Date())
            append(ctx, "\n[$stamp] ${message.take(2_048)}\n")
        } catch (_: Throwable) {
        }
    }

    fun read(context: Context): String = try {
        // Synchronized with append/clear (v0.7.8).
        synchronized(this) {
            val file = File(context.filesDir, FILE_NAME)
            if (file.exists()) {
                DiagLog.readTailText(file, MAX_BYTES)
            } else {
                ""
            }
        }
    } catch (_: Throwable) {
        ""
    }

    fun clear(context: Context) {
        try {
            // Same lock append() holds (v0.7.8): an
            // unsynchronized delete racing an append
            // could resurrect or half-clear the log.
            synchronized(this) {
                File(context.filesDir, FILE_NAME).delete()
            }
        } catch (_: Throwable) {
        }
    }

    private fun append(context: Context, rawText: String) {
        // Central secret redaction (v0.7.23 H2): core
        // tails / stack messages can carry config links
        // or tokens; they never reach disk.
        // Code 125: redaction ran BEFORE the try, so
        // if redaction itself was the thrower (the
        // diag-copy failure), record() swallowed it
        // and NO stack was ever saved — the error log
        // stayed empty and the bug was invisible.
        // Fallback keeps only the header line (where +
        // exception class live there), never raw text.
        val text = try {
            DiagLog.redactSecrets(
                rawText.take(MAX_RECORD_CHARS),
            )
        } catch (_: Throwable) {
            // Code 126: keep header + exception line
            // (first line alone hid the crash class).
            rawText.lineSequence()
                .filter { it.isNotBlank() }
                .take(3)
                .joinToString("\n") { line ->
                    line.take(200).replace(
                        Regex("[^A-Za-z0-9 _\\-.:=]"), " ",
                    )
                }
                .ifBlank { "[record redacted]" }
        }
        synchronized(this) {
            try {
                val file = File(context.filesDir, FILE_NAME)
                // Cap size: keep the newest half when over the limit.
                if (file.exists() && file.length() > MAX_BYTES) {
                    // Bounded tail read, never whole-file.
                    file.writeText(
                        DiagLog.readTailText(
                            file, MAX_BYTES / 2,
                        ),
                    )
                }
                file.appendText(text)
            } catch (_: Throwable) {
            }
        }
    }

    private fun deviceInfo(context: Context): String {
        // Version code too: 1.0 builds differ only
        // by code (same rule as the full report).
        val version = try {
            val pkg = context.packageManager
                .getPackageInfo(context.packageName, 0)
            "${pkg.versionName} (code ${pkg.longVersionCode})"
        } catch (_: Throwable) {
            "?"
        }
        return "WallWeb VPN $version | Android ${Build.VERSION.RELEASE} (API ${Build.VERSION.SDK_INT})" +
            " | ${Build.MANUFACTURER} ${Build.MODEL} | ABI ${Build.SUPPORTED_ABIS.joinToString(",")}"
    }
}
