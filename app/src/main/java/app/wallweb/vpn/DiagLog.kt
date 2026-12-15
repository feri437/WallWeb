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
    /** One line cap: stage/detail come from core tails,
     *  config names and exception text — an unbounded
     *  line made the 300-line memory, the 512-deep
     *  write queue and the 128 KB file cap all
     *  meaningless (one 5 MB line = 5 MB retained
     *  x300/x512 and a whole-file readText to trim). */
    private const val MAX_LINE_CHARS = 2_048
    private const val MAX_INPUT_CHARS = 8_192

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

    // Precompiled once (code 125): redactSecrets used
    // to compile ~14 regexes on EVERY log line and
    // every report, and the unbounded key-prefix
    // classes ([A-Za-z0-9_.\-]* before a secret word)
    // are quadratic on long dotted tokens (hostnames,
    // class names, base64) — on Farham's phone the
    // report copy died with «That did not work» and
    // the log stayed empty. Prefixes are now bounded
    // to 64 chars (real keys are far shorter) and
    // share redaction runs per capped line below.
    private const val SECRET_WORD =
        "token|secret|auth|key|cookie|psk|ssid|" +
            "password|passwd|pwd|cert|credential|private|username"
    private val RE_LINK = Regex(
        "(?i)\\b(vless|vmess|trojan|ss|ssr|tuic|anytls|shadowtls|ssconf|wireguard|hysteria2|hy2|socks5?|https?)://" +
            "[^\\s\"']+",
    )
    private val RE_CRED_URL = Regex(
        "(?i)\\b([a-z][a-z0-9+.-]*)://" +
            "[^\\s\"'/@]+@[^\\s\"']+",
    )
    private val RE_UUID = Regex(
        "(?i)\\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-" +
            "[0-9a-f]{4}-[0-9a-f]{12}\\b",
    )
    private val RE_JSON_SECRET = Regex(
        "(?i)\"((?:[^\"]{0,128}(?:$SECRET_WORD)[^\"]{0,128})|id)\"" +
            "\\s*:\\s*" +
            "(\"(?:[^\"\\\\]|\\\\.)*\"|" +
            "'(?:[^'\\\\]|\\\\.)*'|[^,\\s}\\]]+)",
    )
    private val RE_SSID_EQ = Regex(
        "(?i)(?<![\\w\"'])" +
            "([A-Za-z0-9_.\\-]{0,64}ssid[A-Za-z0-9_.\\-]{0,64}" +
            "\\s*[:=]\\s*)[^\\n]*",
    )
    private val RE_SSID_SPACE = Regex(
        "(?i)(?<![\\w\"'])" +
            "([A-Za-z0-9_.\\-]{0,64}ssid[A-Za-z0-9_.\\-]{0,64}" +
            "\\s+)[\"'][^\\n]*",
    )
    private val RE_COOKIE = Regex(
        "(?i)(?<![\\w\"'])" +
            "([A-Za-z0-9_.\\-]{0,64}(?:cookie|authorization)" +
            "[A-Za-z0-9_.\\-]{0,64}\\s*:\\s*)[^\\n]*",
    )
    private val RE_BARE_SECRET = Regex(
        "(?i)\\b([A-Za-z0-9_.\\-]{0,64}(?:$SECRET_WORD)" +
            "[A-Za-z0-9_.\\-]{0,64})" +
            "\\s*[:=]\\s*" +
            // Code 126 CRASH FIX: the '[' in this class
            // was unescaped — PatternSyntaxException
            // (unclosed character class) on EVERY
            // redactSecrets call since the pattern was
            // introduced (log empty + copy «That did
            // not work»), and code 125 moving it to
            // object init made DiagLog class-init throw
            // in WallWebApp.onCreate = crash on launch,
            // app cannot be entered (Farham).
            "(\"[^\"]*\"|'[^']*'|[^&\\s,;}\\])\"'\\[]+)",
    )
    private val RE_EMAIL = Regex(
        "[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,255}\\.[A-Za-z]{2,24}",
    )
    private val RE_BEARER = Regex(
        "(?i)Bearer\\s+[A-Za-z0-9._\\-+/=]+",
    )
    private val RE_BASIC = Regex(
        "(?i)\\bBasic\\s+[A-Za-z0-9+/]{8,}={0,2}",
    )
    private val RE_IPV4 = Regex(
        "\\b(?:\\d{1,3}\\.){3}\\d{1,3}\\b",
    )
    // Whitelist exactly the two proven MASQUE SNI
    // names (code 130, Farham: log must show which
    // SNI connected): grok.com / chatgpt.com survive
    // share redaction; every other hostname (incl.
    // subdomains of those two) stays [host].
    private val RE_HOST = Regex(
        "(?i)\\b(?!(?:grok|chatgpt)\\.com(?![\\w.-]))" +
            "(?:[a-z0-9-]{1,63}\\.){1,8}" +
            "[a-z]{2,24}\\b",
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
                            // Recheck inside the lock
                            // (audit code 127): clear()
                            // bumps generation before
                            // taking this lock, so a line
                            // that passed the check above
                            // and queued on the lock could
                            // resurrect the cleared file.
                            if (gen == generation) {
                                val file =
                                    File(ctx.filesDir, FILE_NAME)
                                if (file.exists() &&
                                    file.length() > MAX_BYTES
                                ) {
                                    // Line-safe truncation via
                                    // a bounded tail read:
                                    // never readText() a file
                                    // a rogue line blew past
                                    // cap.
                                    file.writeText(
                                        readTailText(
                                            file, MAX_BYTES / 2,
                                        ),
                                    )
                                }
                                file.appendText(line + "\n")
                            }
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
        out = out.replace(RE_LINK, "$1://[redacted]")
        // Any other credential-bearing URL scheme.
        out = out.replace(RE_CRED_URL, "$1://[redacted]")
        out = out.replace(RE_UUID, "[uuid]")
        // Key-CONTAINING redaction (audit): any key
        // that merely contains token/secret/auth/key/
        // cookie/psk/ssid (access_token, client_secret,
        // X-Api-Key, wifi_psk, refreshToken, ...) is
        // secret-bearing, in JSON, bare key=value,
        // header key: value and URL query/fragment
        // forms alike. The old exact-word list let
        // access_token= through. Patterns are the
        // precompiled bounded ones above (code 125).
        // 1) JSON: quoted key, quoted or bare value.
        //    Exact "id" stays redacted too (config ids).
        out = out.replace(RE_JSON_SECRET, "\"$1\": \"[redacted]\"")
        // 2) SSID to end of line: SSIDs contain spaces
        //    ("ssid=Home Wifi 5G"), so a token value
        //    would leak everything after the first
        //    space. Unquoted keys only.
        out = out.replace(RE_SSID_EQ, "$1[redacted]")
        // Quoted space form: ssid "Home Wifi 5G" ...
        out = out.replace(RE_SSID_SPACE, "$1[redacted]")
        // 3) Cookie / Authorization headers to end of
        //    line: "Cookie: a=b; c=d" and
        //    "Authorization: Basic <cred>" would leak
        //    past the first ;/space otherwise.
        out = out.replace(RE_COOKIE, "$1[redacted]")
        // 4) Bare / query / header form: key=value or
        //    key: value, value stops at &, ;, space or
        //    closing punctuation so neighbours survive.
        //    '[' excluded so "[redacted]" is not
        //    re-matched into "[redacted]]".
        out = out.replace(RE_BARE_SECRET, "$1=[redacted]")
        out = out.replace(RE_EMAIL, "[email]")
        out = out.replace(RE_BEARER, "Bearer [redacted]")
        // Basic credentials are base64 (length-gated
        // so prose like "basic check" survives).
        out = out.replace(RE_BASIC, "Basic [redacted]")
        return out
    }

    /**
     * Share-level redaction (v0.7.23 H2): on top of
     * [redactSecrets], IPv4/IPv6 addresses and hostnames
     * in destinations are masked so a shared report does
     * not carry the user's exit IPs or visited hosts.
     * Country codes and stage names survive.
     *
     * Code 125 (Farham: log empty, copy «That did not
     * work»): runs PER LINE with each line capped at
     * [MAX_LINE_CHARS] before any regex sees it — a
     * crash record can carry one 32 KB line, and the
     * regex set over an uncapped 30 KB tail could die
     * (stack/OOM) inside fullReport, killing copy and
     * share with a bare action_failed toast. A line
     * whose redaction still throws becomes a fixed
     * placeholder, never raw text.
     */
    fun redactForShare(text: String): String =
        text.split("\n").joinToString("\n") { line ->
            val capped = if (line.length > MAX_LINE_CHARS) {
                line.take(MAX_LINE_CHARS) + " […]"
            } else {
                line
            }
            try {
                var out = redactSecrets(capped)
                out = out.replace(RE_IPV4, "[ip]")
                out = out.replace(IPV6_OR_MAC_REGEX, "[ip6]")
                out = out.replace(RE_HOST, "[host]")
                out
            } catch (_: Throwable) {
                "[line redacted]"
            }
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

    enum class CopyResult { FULL, SHORTENED, FAILED }

    /**
     * Verified plain-text copy (v1.0.18, Farham: log
     * copy "completely does not work"). The old path
     * set a 60 KB EXTRA_IS_SENSITIVE clip and toasted
     * success unconditionally: sensitive clips are
     * hidden from keyboard clipboard history on
     * Android 13/MIUI, and OEMs can silently drop a
     * large clip, so paste showed nothing. Report
     * text is already redacted, so copy plain, read
     * the clip back, and only claim success on a
     * length match; retry once with a 16 KB tail.
     * Must be called on the main thread (focus).
     */
    fun copyVerified(
        context: Context,
        label: String,
        text: String,
    ): CopyResult {
        val clipboard = context.getSystemService(
            Context.CLIPBOARD_SERVICE,
        ) as? android.content.ClipboardManager
        if (clipboard == null) {
            log(
                "report copy",
                "result=failed reason=no-clipboard " +
                    ErrorCodes.tag(ErrorCodes.COPY_FAILED),
            )
            return CopyResult.FAILED
        }
        // v1.0.22 (Farham phone, MIUI): exact-length
        // read-back false-negatived — toast said
        // «That did not work» while the clip had in
        // fact landed (he pasted a log right after).
        // MIUI/Android 13 clipboard read-back can
        // return null, a truncated preview, or
        // newline-normalized text for our own clip.
        // Success = setPrimaryClip did not throw AND
        // read-back is either unavailable or loosely
        // matches (prefix/head or most of the length).
        // A read-back that is clearly a DIFFERENT
        // short text still fails and retries smaller.
        fun attempt(payload: String): Boolean {
            val back = try {
                clipboard.setPrimaryClip(
                    android.content.ClipData.newPlainText(
                        label, payload,
                    ),
                )
                try {
                    clipboard.primaryClip
                        ?.takeIf { it.itemCount > 0 }
                        ?.getItemAt(0)
                        ?.coerceToText(context)
                        ?.toString()
                } catch (_: Throwable) {
                    null
                }
            } catch (t: Throwable) {
                log(
                    "report copy",
                    "set failed chars=${payload.length} " +
                        "err=${t.javaClass.simpleName}",
                )
                return false
            }
            val ok = when {
                back.isNullOrEmpty() -> true
                back.length == payload.length &&
                    back.startsWith(payload.take(60)) -> true
                payload.startsWith(back.take(120)) &&
                    back.length >= 120 -> true
                back.startsWith(payload.take(120)) -> true
                back.length >= payload.length * 9 / 10 &&
                    back.startsWith(payload.take(60)) ->
                    true
                else -> false
            }
            log(
                "report copy",
                "chars=${payload.length} " +
                    "readBack=${back?.length ?: -1} ok=$ok",
            )
            return ok
        }
        if (attempt(text)) return CopyResult.FULL
        for (cap in intArrayOf(32_000, 16_000, 8_000)) {
            val tail = capTail(text, cap, "[...]")
            if (tail.length < text.length &&
                attempt(tail)
            ) {
                return CopyResult.SHORTENED
            }
        }
        log(
            "report copy",
            "result=failed chars=${text.length} " +
                ErrorCodes.tag(ErrorCodes.COPY_FAILED),
        )
        return CopyResult.FAILED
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
            // Code 125: if redaction itself throws on
            // hostile content, the line must still land
            // (stage only, detail dropped) — a silent
            // empty log is undebuggable (Farham).
            val cleanStage = try {
                redactSecrets(
                    stage.take(MAX_INPUT_CHARS)
                        .replace(Regex("[\r\n]+"), " "),
                )
            } catch (_: Throwable) {
                stage.take(120)
                    .replace(Regex("[^A-Za-z0-9 _\\-]"), " ")
            }
            val cleanDetail = detail?.let {
                try {
                    redactSecrets(
                        it.take(MAX_INPUT_CHARS)
                            .replace(Regex("[\r\n]+"), " "),
                    )
                } catch (_: Throwable) {
                    "[detail redacted]"
                }
            }
            val body = (if (cleanDetail.isNullOrBlank()) {
                cleanStage
            } else {
                "$cleanStage — $cleanDetail"
            }).take(MAX_LINE_CHARS)
            // Dedupe identical consecutive lines (10 s).
            var repeats = 0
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
                repeats = repeatCount
                repeatCount = 0
            }
            val line = "[$stamp] $body" +
                if (repeats > 0) " (x${repeats + 1})" else ""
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
                if (file.exists()) {
                    readTailText(file, MAX_BYTES).trim()
                } else {
                    ""
                }
            }
        } catch (_: Throwable) {
            ""
        }
        val mem = synchronized(memory) { memory.toList() }
        if (fromFile.isBlank()) return mem.joinToString("\n")
        // Merge lines still in the async writer queue:
        // copying right after an event used to miss the
        // newest lines because the file was preferred
        // wholesale (Farham log-copy complaint).
        val fileLines = fromFile.split("\n")
        // HashSet (code 125): List.contains made the
        // merge O(memory x file lines); a slow read
        // starved the diagnostics refresh loop and
        // the log never painted.
        val fileLineSet = fileLines.toHashSet()
        val lastShared = mem.lastOrNull { it in fileLineSet }
        val tail = if (lastShared == null) {
            mem.filter { it !in fileLineSet }
        } else {
            mem.drop(mem.lastIndexOf(lastShared) + 1)
        }
        return if (tail.isEmpty()) fromFile
        else fromFile + "\n" + tail.joinToString("\n")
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
        // <=3 UTF-8 bytes per UTF-16 unit: short text
        // fits without encoding a copy to measure it.
        if (text.length * 3 <= maxBytes) return text
        var tail = text.takeLast(maxBytes)
        // Trim from the front until the byte budget fits
        // (multi-byte scripts), then to a line boundary.
        // Drop proportional to the byte excess instead
        // of re-encoding the whole tail per 1/8 step.
        while (tail.isNotEmpty()) {
            val bytes = tail.toByteArray(Charsets.UTF_8).size
            if (bytes <= maxBytes) break
            tail = tail.drop(
                maxOf(1, (bytes - maxBytes) / 3),
            )
        }
        val firstNewline = tail.indexOf('\n')
        if (firstNewline in 0 until tail.length - 1) {
            tail = tail.substring(firstNewline + 1)
        }
        return note + "\n" + tail
    }

    /** Full shareable report: device + connection log + crash/error log. */
    fun fullReport(context: Context): String {
        val pkg = try {
            context.packageManager
                .getPackageInfo(context.packageName, 0)
        } catch (_: Throwable) {
            null
        }
        val version = pkg?.versionName ?: "?"
        val sb = StringBuilder()
        // Code too (audit 125): 1.0 builds differ only
        // by versionCode, and a report that cannot say
        // which 1.0 it came from cannot be acted on.
        sb.append("WallWeb VPN ").append(version)
            .append(" (code ")
            .append(pkg?.longVersionCode ?: 0)
            .append(") — diagnostic report\n")
        // Header must match redactForShare below:
        // secrets/IPs/hostnames are masked before the
        // report leaves the phone.
        sb.append(
            context.getString(R.string.diag_report_warning) +
                "\n",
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
        sb.append(
            "\n--- " +
                context.getString(R.string.diag_log_title) +
                " ---\n",
        )
        // Cap BEFORE redaction: regexes over the full
        // 128+256 KB logs to share 60 KB was pure waste.
        // Code 125: report generation must never
        // throw — copy/share died with a bare
        // «That did not work» when it did. Fallback
        // is a placeholder, never raw log text.
        sb.append(
            try {
                redactForShare(
                    capTail(
                        read(context).ifBlank {
                            context.getString(R.string.log_empty)
                        },
                        SHARE_LOG_BYTES / 2, note,
                    ),
                )
            } catch (_: Throwable) {
                "[log unavailable]"
            },
        )
        sb.append(
            "\n\n--- " +
                context.getString(R.string.settings_error_log) +
                " ---\n",
        )
        sb.append(
            try {
                redactForShare(
                    capTail(
                        CrashLog.read(context).ifBlank {
                            context.getString(R.string.log_empty)
                        },
                        SHARE_LOG_BYTES / 2, note,
                    ),
                )
            } catch (_: Throwable) {
                "[log unavailable]"
            },
        )
        return sb.toString()
    }
    /**
     * Last [maxBytes] of [file] as text, line-aligned.
     * Bounded allocation however large the file grew
     * (a pre-cap rogue line / torn write): seek + read
     * the tail only, never readText() the whole file.
     */
    internal fun readTailText(file: File, maxBytes: Int): String {
        val length = file.length()
        if (length <= 0) return ""
        val start = maxOf(0L, length - maxBytes)
        val bytes = ByteArray((length - start).toInt())
        java.io.RandomAccessFile(file, "r").use { raf ->
            raf.seek(start)
            raf.readFully(bytes)
        }
        var text = String(bytes, Charsets.UTF_8)
        if (start > 0) {
            // Drop the partial first line (and any split
            // multi-byte char at the seek point).
            val nl = text.indexOf('\n')
            if (nl >= 0) text = text.substring(nl + 1)
        }
        return text
    }
}
