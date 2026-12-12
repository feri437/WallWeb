package app.wallweb.vpn

import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.net.HttpURLConnection

/**
 * Chunked HTTP body reader (v0.7.5): [HttpURLConnection]
 * readTimeout is per-read inactivity, so a body reader
 * that checks its deadline only BETWEEN chunks can
 * still block one whole stale readTimeout past the
 * deadline on the last chunk. Here the timeout is
 * refreshed before EVERY chunk to what actually
 * remains, so no single read can outlive [deadlineMs]
 * (capped by [readCapMs] inactivity when given).
 */
object HttpBody {

    /** [complete] false = deadline / size cap / error
     *  cut the body; [bytes] holds what arrived (the
     *  VPN Gate salvage path keeps complete rows). */
    class Result(
        val bytes: ByteArray,
        val complete: Boolean,
        val error: Throwable? = null,
    ) {
        fun text(): String = String(bytes, Charsets.UTF_8)
    }

    fun read(
        conn: HttpURLConnection,
        deadlineMs: Long,
        maxBytes: Int,
        readCapMs: Long = Long.MAX_VALUE,
        input: InputStream? = null,
    ): Result {
        val out = ByteArrayOutputStream()
        return try {
            (input ?: conn.inputStream).use { stream ->
                val buffer = ByteArray(8192)
                while (true) {
                    val remaining = deadlineMs -
                        System.currentTimeMillis()
                    if (remaining <= 0) {
                        return Result(
                            out.toByteArray(), complete = false,
                        )
                    }
                    // Refresh per chunk (v0.7.5): never
                    // let this read block past the bound.
                    conn.readTimeout = minOf(
                        readCapMs, remaining,
                        Int.MAX_VALUE.toLong(),
                    ).coerceAtLeast(1).toInt()
                    val read = stream.read(buffer)
                    if (read < 0) break
                    out.write(buffer, 0, read)
                    if (out.size() > maxBytes) {
                        return Result(
                            out.toByteArray(), complete = false,
                        )
                    }
                }
            }
            Result(out.toByteArray(), complete = true)
        } catch (t: Throwable) {
            Result(out.toByteArray(), complete = false, error = t)
        }
    }

    /** Complete body text, or null when cut off. */
    fun readText(
        conn: HttpURLConnection,
        deadlineMs: Long,
        maxBytes: Int,
        readCapMs: Long = Long.MAX_VALUE,
        input: InputStream? = null,
    ): String? = read(
        conn, deadlineMs, maxBytes, readCapMs, input,
    ).takeIf { it.complete }?.text()
}
