package app.wallweb.vpn.vpngate

import android.content.Context
import android.util.Base64
import android.util.Log
import java.io.File
import java.net.HttpURLConnection
import java.net.URL

/**
 * VPN Gate (University of Tsukuba) free volunteer OpenVPN servers.
 * Farham explicitly approved this as the ONLY ready-made-server exception.
 *
 * Official CSV feed: https://www.vpngate.net/api/iphone/
 * The site explicitly invites building client apps on this list. Each row
 * carries the server's OpenVPN config (base64). We cache the last good feed
 * on disk so the country list works offline.
 *
 * Honest quality note: volunteer servers — speed/stability vary, operators
 * can see traffic metadata. UI labels them as such; never claim otherwise.
 */
data class VpnGateServer(
    val hostName: String,
    val ip: String,
    val score: Long,
    val pingMs: Long,
    val speedBps: Long,
    val countryLong: String,
    val countryShort: String,
    val sessions: Long,
    val uptimeMs: Long,
    val operator: String,
    val configBase64: String,
) {
    /** Decoded .ovpn profile text. */
    val configText: String
        get() = try {
            String(Base64.decode(configBase64, Base64.DEFAULT), Charsets.UTF_8)
        } catch (e: Exception) {
            ""
        }

    val usesUdp: Boolean
        get() = configText.lineSequence().any {
            it.trim().startsWith("proto udp", ignoreCase = true)
        }
}

data class VpnGateCountry(
    val countryShort: String,
    val countryLong: String,
    val servers: List<VpnGateServer>,
) {
    val flag: String get() = flagEmoji(countryShort)
    val bestPingMs: Long get() = servers.minOfOrNull { it.pingMs } ?: Long.MAX_VALUE

    /** Servers best-first: prefer UDP, then lowest ping, then speed/score. */
    val sortedServers: List<VpnGateServer>
        get() = servers.sortedWith(
            compareByDescending<VpnGateServer> { it.usesUdp }
                .thenBy { it.pingMs }
                .thenByDescending { it.speedBps }
                .thenByDescending { it.score }
        )

    /** Best server: prefer UDP, then lowest ping, then highest speed/score. */
    val bestServer: VpnGateServer?
        get() = sortedServers.firstOrNull()

    companion object {
        fun flagEmoji(countryShort: String): String {
            if (countryShort.length != 2) return "🌐"
            val base = 0x1F1E6
            val first = Character.toChars(base + (countryShort[0].uppercaseChar() - 'A'))
            val second = Character.toChars(base + (countryShort[1].uppercaseChar() - 'A'))
            return String(first) + String(second)
        }
    }
}

object VpnGateFeed {

    private const val TAG = "VpnGateFeed"
    private const val FEED_URL = "https://www.vpngate.net/api/iphone/"
    private const val CACHE_FILE = "vpngate.csv"

    /** UI-level cap so the list never sits on "Loading…" indefinitely. */
    const val FETCH_TIMEOUT_MS = 15_000L

    /** Fetch fresh feed, cache it, return parsed servers. Blocking — IO dispatcher. */
    fun fetch(context: Context): List<VpnGateServer> {
        val conn = URL(FEED_URL).openConnection() as HttpURLConnection
        conn.connectTimeout = 8_000
        conn.readTimeout = 12_000
        conn.setRequestProperty("User-Agent", "WallWeb-Android")
        val text = conn.inputStream.bufferedReader().use { it.readText() }
        val servers = parse(text)
        if (servers.isNotEmpty()) {
            try {
                File(context.filesDir, CACHE_FILE).writeText(text)
            } catch (e: Exception) {
                Log.w(TAG, "cache write failed", e)
            }
        }
        return servers
    }

    /** Last cached feed (offline list), empty if none. */
    fun cached(context: Context): List<VpnGateServer> {
        val file = File(context.filesDir, CACHE_FILE)
        if (!file.exists()) return emptyList()
        return try {
            parse(file.readText())
        } catch (e: Exception) {
            Log.w(TAG, "cache read failed", e)
            emptyList()
        }
    }

    fun countries(servers: List<VpnGateServer>): List<VpnGateCountry> =
        servers.groupBy { it.countryShort }
            .map { (short, list) ->
                VpnGateCountry(short, list.first().countryLong, list)
            }
            .sortedWith(compareBy<VpnGateCountry> { it.bestPingMs }.thenByDescending { it.servers.size })

    /**
     * Parse the VPN Gate CSV. Format: comment lines starting with '*', a
     * header line starting with '#', then rows:
     * HostName,IP,Score,Ping,Speed,CountryLong,CountryShort,NumVpnSessions,
     * Uptime,TotalUsers,TotalTraffic,LogType,Operator,Message,ConfigBase64
     * Message may contain commas in some rows; config is always last field.
     */
    fun parse(csv: String): List<VpnGateServer> {
        val servers = mutableListOf<VpnGateServer>()
        for (line in csv.lineSequence()) {
            val trimmed = line.trim()
            if (trimmed.isEmpty() || trimmed.startsWith("*") || trimmed.startsWith("#")) continue
            val parts = trimmed.split(",")
            if (parts.size < 15) continue
            val config = parts.last()
            if (config.length < 100) continue // not a real config payload
            fun longAt(index: Int): Long = parts.getOrNull(index)?.toLongOrNull() ?: 0L
            servers.add(
                VpnGateServer(
                    hostName = parts[0],
                    ip = parts[1],
                    score = longAt(2),
                    pingMs = longAt(3).takeIf { it > 0 } ?: Long.MAX_VALUE,
                    speedBps = longAt(4),
                    countryLong = parts[5],
                    countryShort = parts[6],
                    sessions = longAt(7),
                    uptimeMs = longAt(8),
                    operator = parts.getOrNull(12) ?: "",
                    configBase64 = config,
                )
            )
        }
        return servers
    }
}
