package app.wallweb.vpn

import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.net.HttpURLConnection
import java.util.concurrent.ScheduledThreadPoolExecutor
import java.util.concurrent.ScheduledFuture
import java.util.concurrent.TimeUnit

/**
 * HTTP deadline enforcement (v0.7.6): [HttpURLConnection]
 * readTimeout is captured when the connection is made —
 * reassigning it after connect()/responseCode/inputStream
 * does NOT retime the socket already blocked in a read
 * (the v0.7.5 per-chunk "refresh" claim was false). The
 * only reliable way to bound a header wait or a body read
 * already in progress from another thread is
 * [HttpURLConnection.disconnect], which closes the socket
 * under the blocked call.
 *
 * So every HTTP path arms a watchdog at its TOTAL
 * deadline BEFORE connect/outputStream/responseCode —
 * covering connect, headers and body — via [withDeadline]
 * (or [arm] where a lambda does not fit), and [read]
 * re-arms for the body phase as a safety net for callers
 * whose header phase already ran. The initial readTimeout
 * set before connect remains the per-read INACTIVITY cap;
 * it is never reassigned after connect.
 */
object HttpBody {

    private val watchdogExecutor =
        ScheduledThreadPoolExecutor(2) { runnable ->
            Thread(runnable, "wallweb-http-watchdog").apply {
                isDaemon = true
            }
        }.apply {
            // Cancelled watchdogs leave the queue at once
            // (v0.7.7): the default policy retains every
            // cancelled future (holding its connection)
            // until its deadline fires — with minutes-long
            // deadlines and many fetches, dead futures and
            // their HttpURLConnection captures piled up.
            removeOnCancelPolicy = true
            // Idle audit: core threads lived forever
            // after the first HTTP call of the process.
            // 60 s keepalive, respawn on next arm().
            setKeepAliveTime(60, TimeUnit.SECONDS)
            allowCoreThreadTimeOut(true)
        }

    /** One armed deadline; [close] disarms it. Closing
     *  after the deadline fired is a no-op — the
     *  disconnect already happened. */
    class Watchdog internal constructor(
        private val future: ScheduledFuture<*>?,
    ) : AutoCloseable {
        override fun close() {
            future?.cancel(false)
        }
    }

    /**
     * Schedule `conn.disconnect()` at [deadlineMs]
     * (wall clock). A deadline of [Long.MAX_VALUE] means
     * "no total deadline" (per-phase timeouts only, e.g.
     * IpInfo single lookup) and arms nothing; an already
     * passed deadline disconnects immediately so the
     * caller's next network touch fails fast instead of
     * starting a fresh unbounded phase.
     */
    fun arm(conn: HttpURLConnection, deadlineMs: Long): Watchdog {
        if (deadlineMs == Long.MAX_VALUE) return Watchdog(null)
        val remaining = deadlineMs - System.currentTimeMillis()
        if (remaining <= 0) {
            try {
                conn.disconnect()
            } catch (_: Throwable) {
            }
            return Watchdog(null)
        }
        // No real deadline here exceeds a few minutes;
        // refuse absurd ones instead of overflowing the
        // scheduler's nano-time conversion.
        if (remaining > MAX_WATCHDOG_MS) return Watchdog(null)
        val future = try {
            watchdogExecutor.schedule(
                {
                    try {
                        conn.disconnect()
                    } catch (_: Throwable) {
                    }
                },
                remaining,
                TimeUnit.MILLISECONDS,
            )
        } catch (_: Throwable) {
            null
        }
        return Watchdog(future)
    }

    private const val MAX_WATCHDOG_MS = 60L * 60 * 1000

    /**
     * Run [block] (connect + headers + body) under the
     * [deadlineMs] watchdog. Inline, so non-local returns
     * from [block] still disarm via the finally.
     */
    inline fun <T> withDeadline(
        conn: HttpURLConnection,
        deadlineMs: Long,
        block: () -> T,
    ): T {
        val watchdog = arm(conn, deadlineMs)
        try {
            return block()
        } finally {
            watchdog.close()
        }
    }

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
        input: InputStream? = null,
    ): Result {
        // Pre-sized (capped): default BAOS doubling
        // copied a 3 MB source body ~2x on growth, on
        // top of the toByteArray() + String copies.
        val out = ByteArrayOutputStream(
            minOf(maxBytes.coerceAtLeast(0) + 1, 65_536),
        )
        // Body-phase watchdog (v0.7.6): armed BEFORE
        // inputStream is touched, so when this call is
        // the first network touch it also covers connect
        // + headers. A trickling body is disconnected at
        // the deadline even if no chunk boundary is hit.
        return withDeadline(conn, deadlineMs) {
            try {
                (input ?: conn.inputStream).use { stream ->
                    val buffer = ByteArray(8192)
                    while (true) {
                        if (System.currentTimeMillis() >=
                            deadlineMs
                        ) {
                            return@withDeadline Result(
                                out.toByteArray(),
                                complete = false,
                            )
                        }
                        val read = stream.read(buffer)
                        if (read < 0) break
                        // Store at most maxBytes+1 (the +1
                        // proves overflow): a body past cap
                        // is incomplete, its extra bytes
                        // are never retained.
                        val room = maxBytes + 1 - out.size()
                        if (read > room) {
                            if (room > 0) {
                                out.write(buffer, 0, room)
                            }
                            return@withDeadline Result(
                                out.toByteArray(),
                                complete = false,
                            )
                        }
                        out.write(buffer, 0, read)
                    }
                }
                Result(out.toByteArray(), complete = true)
            } catch (t: Throwable) {
                Result(
                    out.toByteArray(), complete = false,
                    error = t,
                )
            }
        }
    }

    /** Complete body text, or null when cut off. */
    fun readText(
        conn: HttpURLConnection,
        deadlineMs: Long,
        maxBytes: Int,
        input: InputStream? = null,
    ): String? = read(
        conn, deadlineMs, maxBytes, input,
    ).takeIf { it.complete }?.text()
}
