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
    private const val MAX_MEMORY_LINES = 300

    @Volatile
    private var appContext: Context? = null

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
            val ctx = appContext ?: return
            synchronized(this) {
                val file = File(ctx.filesDir, FILE_NAME)
                if (file.exists() && file.length() > MAX_BYTES) {
                    val old = file.readText()
                    file.writeText(old.substring(old.length / 2))
                }
                file.appendText(line + "\n")
            }
        } catch (_: Throwable) {
        }
    }

    fun read(context: Context): String {
        // File holds previous sessions too; memory alone would hide the
        // crashed/failed session after a restart (audit). File is the
        // superset (every log() appends), so prefer it when present.
        val fromFile = try {
            val file = File(context.filesDir, FILE_NAME)
            if (file.exists()) file.readText().trim() else ""
        } catch (_: Throwable) {
            ""
        }
        if (fromFile.isNotBlank()) return fromFile
        return synchronized(memory) { memory.joinToString("\n") }
    }

    fun clear(context: Context) {
        try {
            synchronized(memory) { memory.clear() }
            File(context.filesDir, FILE_NAME).delete()
        } catch (_: Throwable) {
        }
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
            "Android ${android.os.Build.VERSION.RELEASE} (API ${android.os.Build.VERSION.SDK_INT})" +
                " | ${android.os.Build.MANUFACTURER} ${android.os.Build.MODEL}" +
                " | ABI ${android.os.Build.SUPPORTED_ABIS.joinToString(",")}\n"
        )
        sb.append("\n--- Connection log ---\n")
        sb.append(read(context).ifBlank { "(empty)" })
        sb.append("\n\n--- Error log ---\n")
        sb.append(CrashLog.read(context).ifBlank { "(empty)" })
        return sb.toString()
    }
}
