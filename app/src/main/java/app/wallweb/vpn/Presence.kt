package app.wallweb.vpn

import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL

/**
 * Anonymous online count (Farham 2026-12-12, free Stackap host).
 * Sends only the SHA-256 of a random id that ROTATES DAILY
 * (Prefs.presenceIdHash): stable within a UTC day so the
 * count is exact, unlinkable across days so the host cannot
 * track one install over time. The server keeps the hash in
 * memory for 90 s and returns how many are online.
 * The host necessarily sees the source IP (platform logs are
 * outside our control); nothing else is sent. Disclosed in
 * Settings with an opt-out (v0.7.31); default stays ON per
 * Farham's order. Heartbeat runs only while the home
 * screen is visible (HomeFragment), every 30 s, tiny payload.
 * Any failure is silent: the label just stays hidden.
 */
object Presence {

    const val ENDPOINT = "https://wallweb-0721.stackap.com/presence"
    const val HEARTBEAT_MS = 30_000L

    // Single-flight (service-lifecycle audit): the home
    // loop is repeatOnLifecycle(STARTED), but a blocking
    // heartbeat is not cancellable — leaving and quickly
    // returning to Home launched a second heartbeat over
    // the first (duplicate POSTs, and two first-run id
    // generations racing in Prefs).
    private val inFlight =
        java.util.concurrent.atomic.AtomicBoolean(false)
    private val idLock = Any()

    // Failure backoff (idle audit): on a filtered /
    // dead network every 30 s tick burned a full
    // connect+TLS attempt (5 s timeouts, radio wake)
    // for a count that stays hidden anyway. First
    // failure retries next tick; repeated failures
    // park the network attempt for 90 s (the caller
    // still ticks and hides the stale count on its
    // own 3-miss rule). Success resets at once.
    @Volatile private var consecutiveFailures = 0
    @Volatile private var nextAttemptAtMs = 0L

    /** Opt-out turned back on: a failure backoff
     *  earned before the opt-out must not park the
     *  first heartbeats after re-enabling. */
    fun resetBackoff() {
        consecutiveFailures = 0
        nextAttemptAtMs = 0L
    }

    /** One heartbeat; returns the online count or null. Blocking:
     *  call from IO. */
    fun heartbeat(): Int? {
        if (!Prefs.presenceEnabled()) return null
        if (System.currentTimeMillis() < nextAttemptAtMs) {
            return null
        }
        if (!inFlight.compareAndSet(false, true)) return null
        val result = try {
        val conn = URL(ENDPOINT).openConnection() as HttpURLConnection
        try {
            conn.requestMethod = "POST"
            conn.connectTimeout = 5_000
            conn.readTimeout = 5_000
            conn.doOutput = true
            conn.setRequestProperty("Content-Type", "application/json")
            // Generic UA: default Dalvik UA leaks device model.
            conn.setRequestProperty("User-Agent", "WallWeb")
            // Serialized id read/generate: two concurrent
            // first heartbeats minted two install ids and
            // the count double-counted this phone.
            val idHash = synchronized(idLock) {
                Prefs.presenceIdHash()
            }
            // Opt-out re-checked at the last moment before
            // anything leaves the phone, not only at entry
            // (connect setup can take seconds).
            if (!Prefs.presenceEnabled()) return null
            val body = JSONObject()
                .put("id", idHash)
                .toString()
            conn.outputStream.use { it.write(body.toByteArray()) }
            if (conn.responseCode != 200) {
                null
            } else {
                val text = HttpBody.readText(
                    conn,
                    System.currentTimeMillis() + 5_000,
                    1024,
                ) ?: return null
                // Opt-out flipped while the heartbeat was
                // in flight: the count must not surface
                // after the user turned it off.
                if (!Prefs.presenceEnabled()) {
                    null
                } else {
                    JSONObject(text).optInt("online", -1)
                        .takeIf { it in 0..100_000 }
                }
            }
        } finally {
            conn.disconnect()
        }
        } catch (_: Throwable) {
            null
        } finally {
            inFlight.set(false)
        }
        if (result != null) {
            consecutiveFailures = 0
            nextAttemptAtMs = 0L
        } else if (Prefs.presenceEnabled()) {
            consecutiveFailures++
            if (consecutiveFailures >= 2) {
                nextAttemptAtMs =
                    System.currentTimeMillis() + 90_000
            }
        }
        return result
    }
}
