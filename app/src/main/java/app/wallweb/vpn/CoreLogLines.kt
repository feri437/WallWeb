package app.wallweb.vpn

import java.io.BufferedInputStream
import java.io.InputStream

/**
 * Bounded core-stdout line reader (cores audit PART A).
 *
 * BufferedReader.forEachLine accumulates a whole line in
 * memory: a malfunctioning core printing one endless line
 * (no newline) would OOM the app process that is supposed
 * to supervise it. Lines are capped at [maxChars] bytes;
 * the rest of an over-long line is discarded up to its
 * newline, and draining continues so the core never blocks
 * on a full stdout pipe.
 */
internal fun boundedLines(
    input: InputStream,
    maxChars: Int = 4_096,
    onLine: (String) -> Unit,
) {
    val stream = BufferedInputStream(input, 8_192)
    val buffer = ByteArray(maxChars)
    var length = 0
    var truncated = false
    while (true) {
        val byte = stream.read()
        if (byte < 0) break
        if (byte == '\n'.code) {
            val line = String(
                buffer, 0, length, Charsets.UTF_8,
            ).trimEnd('\r')
            onLine(if (truncated) "$line…[truncated]" else line)
            length = 0
            truncated = false
        } else if (length < maxChars) {
            buffer[length++] = byte.toByte()
        } else {
            truncated = true
        }
    }
    if (length > 0) {
        onLine(String(buffer, 0, length, Charsets.UTF_8))
    }
}
