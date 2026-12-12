package app.wallweb.vpn

import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL

/**
 * Anonymous online count (Farham 2026-12-12, free Stackap host).
 * Sends only the SHA-256 of a random per-install id; the server
 * keeps it in memory for 90 s and returns how many are online.
 * The host necessarily sees the source IP (platform logs are
 * outside our control); nothing else is sent. Disclosed in
 * Settings with an opt-out (v0.7.31). Heartbeat runs only
 * while the home
 * screen is visible (HomeFragment), every 30 s, tiny payload.
 * Any failure is silent: the label just stays hidden.
 */
object Presence {

    const val ENDPOINT = "https://wallweb-0721.stackap.com/presence"
    const val HEARTBEAT_MS = 30_000L

    /** One heartbeat; returns the online count or null. Blocking:
     *  call from IO. */
    fun heartbeat(): Int? {
        if (!Prefs.presenceEnabled()) return null
        return try {
        val conn = URL(ENDPOINT).openConnection() as HttpURLConnection
        try {
            conn.requestMethod = "POST"
            conn.connectTimeout = 5_000
            conn.readTimeout = 5_000
            conn.doOutput = true
            conn.setRequestProperty("Content-Type", "application/json")
            // Generic UA: default Dalvik UA leaks device model.
            conn.setRequestProperty("User-Agent", "WallWeb")
            val body = JSONObject()
                .put("id", Prefs.presenceIdHash())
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
                JSONObject(text).optInt("online", -1)
                    .takeIf { it >= 0 }
            }
        } finally {
            conn.disconnect()
        }
        } catch (_: Throwable) {
            null
        }
    }
}
