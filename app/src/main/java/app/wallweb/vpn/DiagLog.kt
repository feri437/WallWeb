package app.wallweb.vpn

import android.content.Context
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/**
 * Timestamped connection-stage log («گزارش اتصال») shown in the
 * diagnostics screen and included in the shareable full report.
 * Plain stages a non-technical user can follow; technical detail is
 * appended after " — " and shown expandable in the UI.
 * Never throws.
 */
object DiagLog {

    private const val FILE_NAME = "diag.log"
    private const val MAX_BYTES = 128 * 1024
    /** Total share/clipboard budget for log text. */
    const val SHARE_LOG_BYTES = 60_000
    private const val MAX_MEMORY_LINES = 300

    @Volatile
    private var appContext: Context? = null

    // Async file writer (v0.7.13): log() did file IO on
    // the caller's thread (often main/connect path).
    private val writeQueue =
        java.util.concurrent.LinkedBlockingQueue<String>(512)
    @Volatile private var writerStarted = false

    private fun ensureWriter() {
        if (writerStarted) return
        synchronized(this) {
            if (writerStarted) return
            writerStarted = true
            Thread({
                while (true) {
                    try {
                        val line = writeQueue.take()
                        val ctx = appContext ?: continue
                        synchronized(this) {
                            val file = File(ctx.filesDir, FILE_NAME)
                            if (file.exists() &&
                                file.length() > MAX_BYTES
                            ) {
                                // Line-safe truncation: drop
                                // to the next newline.
                                val old = file.readText()
                                val half = old.substring(
                                    old.length / 2,
                                )
                                val nl = half.indexOf('\n')
                                file.writeText(
                                    if (nl >= 0) {
                                        half.substring(nl + 1)
                                    } else half,
                                )
                            }
                            file.appendText(line + "\n")
                        }
                    } catch (_: InterruptedException) {
                        break
                    } catch (_: Throwable) {
                    }
                }
            }, "diaglog-writer").apply {
                isDaemon = true
                start()
            }
        }
    }

    private val memory = ArrayDeque<String>()

    fun init(context: Context) {
        try {
            appContext = context.applicationContext
        } catch (_: Throwable) {
        }
    }

    /** Log one stage. [detail] is technical detail (optional). */
    fun log(stage: String, detail: String? = null) {
        try {
            val stamp = SimpleDateFormat("MM-dd HH:mm:ss", Locale.US).format(Date())
            val cleanStage = stage.replace(Regex("[\r\n]+"), " ")
            val cleanDetail = detail?.replace(Regex("[\r\n]+"), " ")
            val line = if (cleanDetail.isNullOrBlank()) "[$stamp] $cleanStage"
            else "[$stamp] $cleanStage — $cleanDetail"
            synchronized(memory) {
                memory.addLast(line)
                while (memory.size > MAX_MEMORY_LINES) memory.removeFirst()
            }
            if (appContext == null) return
            ensureWriter()
            // Bounded queue: drop oldest under flood
            // rather than block the caller.
            if (!writeQueue.offer(line)) {
                writeQueue.poll()
                writeQueue.offer(line)
            }
        } catch (_: Throwable) {
        }
    }

    fun read(context: Context): String {
        // File holds previous sessions too; memory alone would hide the
        // crashed/failed session after a restart (audit). File is the
        // superset (every log() appends), so prefer it when present.
        // Synchronized with append/clear (v0.7.8) so a read
        // never sees a half-truncated file.
        val fromFile = try {
            synchronized(this) {
                val file = File(context.filesDir, FILE_NAME)
                if (file.exists()) file.readText().trim() else ""
            }
        } catch (_: Throwable) {
            ""
        }
        if (fromFile.isNotBlank()) return fromFile
        return synchronized(memory) { memory.joinToString("\n") }
    }

    fun clear(context: Context) {
        try {
            // Same lock as the file append in log()
            // (v0.7.8): clear racing an append could
            // resurrect the deleted file with one line
            // or lose the clear entirely.
            synchronized(this) {
                synchronized(memory) { memory.clear() }
                File(context.filesDir, FILE_NAME).delete()
            }
        } catch (_: Throwable) {
        }
    }

    /**
     * Tail-cap [text] to [maxBytes] UTF-8 bytes for
     * share/clipboard (v0.7.8): the full logs (128 KB
     * diag + 256 KB crash) in one EXTRA_TEXT blew the
     * ~1 MB Binder transaction buffer shared by the
     * whole process (TransactionTooLargeException).
     * Keeps the NEWEST part, prefixed with [note].
     */
    fun capTail(text: String, maxBytes: Int, note: String): String {
        if (text.toByteArray(Charsets.UTF_8).size <= maxBytes) {
            return text
        }
        var tail = text.takeLast(maxBytes)
        // Trim from the front until the byte budget fits
        // (multi-byte scripts), then to a line boundary.
        while (tail.isNotEmpty() &&
            tail.toByteArray(Charsets.UTF_8).size > maxBytes
        ) {
            tail = tail.drop(maxOf(1, tail.length / 8))
        }
        val firstNewline = tail.indexOf('\n')
        if (firstNewline in 0 until tail.length - 1) {
            tail = tail.substring(firstNewline + 1)
        }
        return note + "\n" + tail
    }

    /** Full shareable report: device + connection log + crash/error log. */
    fun fullReport(context: Context): String {
        val version = try {
            context.packageManager.getPackageInfo(context.packageName, 0).versionName
        } catch (_: Throwable) {
            "?"
        }
        val sb = StringBuilder()
        sb.append("WallWeb ").append(version).append(" — diagnostic report\n")
        sb.append(
            "WARNING: this report can contain IP addresses " +
                "and server hostnames. Share only with " +
                "someone you trust.\n",
        )
        sb.append(
            "Android ${android.os.Build.VERSION.RELEASE} (API ${android.os.Build.VERSION.SDK_INT})" +
                " | ${android.os.Build.MANUFACTURER} ${android.os.Build.MODEL}" +
                " | ABI ${android.os.Build.SUPPORTED_ABIS.joinToString(",")}\n"
        )
        // Each log tail-capped (v0.7.8) so the whole
        // report stays far under the Binder limit:
        // ~30 KB + ~30 KB + header.
        val note = try {
            context.getString(R.string.log_truncated_note)
        } catch (_: Throwable) {
            "[... earlier log truncated ...]"
        }
        sb.append("\n--- Connection log ---\n")
        sb.append(
            capTail(
                read(context).ifBlank { "(empty)" },
                SHARE_LOG_BYTES / 2, note,
            ),
        )
        sb.append("\n\n--- Error log ---\n")
        sb.append(
            capTail(
                CrashLog.read(context).ifBlank { "(empty)" },
                SHARE_LOG_BYTES / 2, note,
            ),
        )
        return sb.toString()
    }
}
