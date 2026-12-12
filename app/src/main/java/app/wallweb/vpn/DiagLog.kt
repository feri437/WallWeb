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

    /**
     * Strict IPv6 (full 8-group or ::-compressed, incl.
     * fe80 zone ids and ::ffff:[ip] after the IPv4 pass)
     * plus MAC addresses. The old loose
     * `(?:[0-9a-f]{0,4}:){2,7}...` also matched clock
     * times: every "HH:mm:ss" log timestamp was shared
     * as "[ip6]", destroying the report's timeline. A
     * time/duration is 3 decimal groups with no "::",
     * so it can never match this; a real IPv6 needs
     * "::" or all 8 groups. Single literal so
     * tools/sim_test.py can extract and mirror it.
     */
    private val IPV6_OR_MAC_REGEX = Regex(
        "(?i)(?<![0-9a-z])(?:fe80:(?::[0-9a-f]{0,4}){0,4}%[0-9a-z]+|::(?:ffff(?::0{1,4})?:)?\\[ip\\]|(?:[0-9a-f]{1,4}:){7}[0-9a-f]{1,4}|(?:[0-9a-f]{1,4}:){1,7}:|(?:[0-9a-f]{1,4}:){1,6}:[0-9a-f]{1,4}|(?:[0-9a-f]{1,4}:){1,5}(?::[0-9a-f]{1,4}){1,2}|(?:[0-9a-f]{1,4}:){1,4}(?::[0-9a-f]{1,4}){1,3}|(?:[0-9a-f]{1,4}:){1,3}(?::[0-9a-f]{1,4}){1,4}|(?:[0-9a-f]{1,4}:){1,2}(?::[0-9a-f]{1,4}){1,5}|[0-9a-f]{1,4}:(?:(?::[0-9a-f]{1,4}){1,6})|:(?:(?::[0-9a-f]{1,4}){1,7}|:)|(?:[0-9a-f]{2}:){5}[0-9a-f]{2})(?![0-9a-z])",
    )

    @Volatile
    private var appContext: Context? = null

    // Async file writer (v0.7.13): log() did file IO on
    // the caller's thread (often main/connect path).
    private val writeQueue =
        java.util.concurrent.LinkedBlockingQueue<Pair<Long, String>>(512)
    @Volatile private var writerStarted = false

    private fun ensureWriter() {
        if (writerStarted) return
        synchronized(this) {
            if (writerStarted) return
            writerStarted = true
            Thread({
                while (true) {
                    try {
                        val (gen, line) = writeQueue.take()
                        if (gen != generation) continue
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

    // Clear generation (v0.7.23): lines queued before a
    // clear must not resurrect the deleted file. Each
    // queued line carries the generation it was logged
    // in; the writer drops stale generations.
    @Volatile private var generation = 0L

    // Log dedupe (v0.7.23): identical consecutive lines
    // inside 10 s collapse into one line + repeat count
    // instead of flooding the 128 KB log.
    private var lastLineKey: String? = null
    private var lastLineAtMs = 0L
    private var repeatCount = 0

    /**
     * Central secret redaction (v0.7.23 H2): config
     * links, UUIDs, password/token/secret/key values,
     * SSIDs and emails never reach memory or disk, no
     * matter which caller logged them. Destinations/IPs
     * stay in the LOCAL log (exit proof the user reads
     * on their own phone) and are redacted at share
     * time in [fullReport]/[redactForShare].
     */
    fun redactSecrets(text: String): String {
        var out = text
        out = out.replace(
            Regex(
                "(?i)\\b(vless|vmess|trojan|ss|ssr|tuic|wireguard|hysteria2|hy2|socks5?|https?)://" +
                    "[^\\s\"']+",
            ),
            "\$1://[redacted]",
        )
        out = out.replace(
            Regex(
                "(?i)\\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-" +
                    "[0-9a-f]{4}-[0-9a-f]{12}\\b",
            ),
            "[uuid]",
        )
        out = out.replace(
            Regex(
                "(?i)\\b(password|passwd|pwd|token|secret|auth|" +
                    "cookie|cert|api[_-]?key|private[_-]?key|" +
                    "preshared(?:[_-]?key)?|psk|ssid)" +
                    "\\s*[:=]\\s*(\"[^\"]*\"|'[^']*'|[^\\s,;]+)",
            ),
            "\$1=[redacted]",
        )
        out = out.replace(
            Regex("[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,}"),
            "[email]",
        )
        // Quoted JSON keys, bare key=, Bearer (v0.7.25)
        out = out.replace(
            Regex(
                "(?i)\"(password|privateKey|private_key|token|" +
                    "secret|auth|preshared|cookie|cert|id)\"" +
                    "\\s*:\\s*\"[^\"]*\"",
            ),
            "\"$1\": \"[redacted]\"",
        )
        out = out.replace(
            Regex("(?i)\\bkey\\s*=\\s*[A-Za-z0-9+/=]{20,}"),
            "key=[redacted]",
        )
        out = out.replace(
            Regex("(?i)Bearer\\s+[A-Za-z0-9._-]+"),
            "Bearer [redacted]",
        )
        return out
    }

    /**
     * Share-level redaction (v0.7.23 H2): on top of
     * [redactSecrets], IPv4/IPv6 addresses and hostnames
     * in destinations are masked so a shared report does
     * not carry the user's exit IPs or visited hosts.
     * Country codes and stage names survive.
     */
    fun redactForShare(text: String): String {
        var out = redactSecrets(text)
        out = out.replace(
            Regex("\\b(?:\\d{1,3}\\.){3}\\d{1,3}\\b"),
            "[ip]",
        )
        out = out.replace(IPV6_OR_MAC_REGEX, "[ip6]")
        out = out.replace(
            Regex(
                "(?i)\\b(?:[a-z0-9-]+\\.)+" +
                    "[a-z]{2,24}\\b",
            ),
            "[host]",
        )
        return out
    }

    /**
     * Sensitive clipboard clip (v0.7.23 H2): marks the
     * clip sensitive on API 33+ so the system preview
     * does not show report text.
     */
    fun sensitiveClip(
        label: String,
        text: String,
    ): android.content.ClipData {
        val clip = android.content.ClipData.newPlainText(
            label, text,
        )
        if (android.os.Build.VERSION.SDK_INT >= 33) {
            try {
                clip.description.extras =
                    android.os.PersistableBundle().apply {
                        putBoolean(
                            android.content.ClipDescription
                                .EXTRA_IS_SENSITIVE,
                            true,
                        )
                    }
            } catch (_: Throwable) {
            }
        }
        return clip
    }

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
            val cleanStage = redactSecrets(
                stage.replace(Regex("[\r\n]+"), " "),
            )
            val cleanDetail = detail?.let {
                redactSecrets(it.replace(Regex("[\r\n]+"), " "))
            }
            val body = if (cleanDetail.isNullOrBlank()) cleanStage
            else "$cleanStage — $cleanDetail"
            // Dedupe identical consecutive lines (10 s).
            synchronized(memory) {
                val now = System.currentTimeMillis()
                if (body == lastLineKey &&
                    now - lastLineAtMs < 10_000
                ) {
                    repeatCount++
                    lastLineAtMs = now
                    return
                }
                lastLineKey = body
                lastLineAtMs = now
                repeatCount = 0
            }
            val line = "[$stamp] $body"
            synchronized(memory) {
                memory.addLast(line)
                while (memory.size > MAX_MEMORY_LINES) memory.removeFirst()
            }
            if (appContext == null) return
            ensureWriter()
            // Bounded queue: drop oldest under flood
            // rather than block the caller.
            val item = generation to line
            if (!writeQueue.offer(item)) {
                writeQueue.poll()
                writeQueue.offer(item)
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
            generation++
            writeQueue.clear()
            synchronized(this) {
                synchronized(memory) {
                    memory.clear()
                    lastLineKey = null
                    repeatCount = 0
                }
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
                redactForShare(
                    read(context).ifBlank { "(empty)" },
                ),
                SHARE_LOG_BYTES / 2, note,
            ),
        )
        sb.append("\n\n--- Error log ---\n")
        sb.append(
            capTail(
                redactForShare(
                    CrashLog.read(context).ifBlank { "(empty)" },
                ),
                SHARE_LOG_BYTES / 2, note,
            ),
        )
        return sb.toString()
    }
}
