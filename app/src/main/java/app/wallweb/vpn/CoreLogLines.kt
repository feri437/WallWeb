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
    // Chunk scan, not byte-at-a-time read(): a chatty
    // core's stdout was one virtual call per byte.
    val chunk = ByteArray(8_192)
    while (true) {
        val read = stream.read(chunk)
        if (read < 0) break
        var i = 0
        while (i < read) {
            var nl = -1
            for (j in i until read) if (chunk[j] == '\n'.code.toByte()) { nl = j; break }
            val end = if (nl < 0 || nl >= read) read else nl
            val take = minOf(end - i, maxChars - length)
            if (take > 0) {
                chunk.copyInto(buffer, length, i, i + take)
                length += take
            }
            if (end - i > take) truncated = true
            if (nl < 0 || nl >= read) {
                i = read
            } else {
                val line = String(
                    buffer, 0, length, Charsets.UTF_8,
                ).trimEnd('\r')
                onLine(
                    if (truncated) "$line…[truncated]"
                    else line,
                )
                length = 0
                truncated = false
                i = nl + 1
            }
        }
    }
    if (length > 0) {
        onLine(String(buffer, 0, length, Charsets.UTF_8))
    }
}
