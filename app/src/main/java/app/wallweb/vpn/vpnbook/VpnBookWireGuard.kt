package app.wallweb.vpn.vpnbook

import android.content.Context
import android.util.Base64
import app.wallweb.vpn.DiagLog
import org.json.JSONArray
import org.json.JSONObject
import java.io.File

/**
 * VPNBook WireGuard (2026-12-12 round 2): 10 servers in
 * 5 countries (US CA GB DE FR), UDP 443/80/123/25018,
 * per-user config valid 7 days, no account.
 *
 * Generation is check-gated on vpnbook.com ("complete
 * the check" — live page, checked 2026-12-12) and there
 * is no documented API, so the app does NOT automate or
 * bypass that check. Honest flow: the user generates a
 * config once in the browser (7-day validity), pastes
 * the .conf text into the app, and the app stores it
 * on-device only, connects with it, and says plainly
 * when it is expired and must be regenerated. Same
 * anonymous-operator trust warning as VPNBook OpenVPN.
 *
 * Only configs whose endpoint is a known VPNBook
 * WireGuard host are accepted — this is the free
 * service, not a general WireGuard import.
 */
data class VpnBookWgConfig(
    val hostName: String,
    val countryCode: String,
    val privateKeyB64: String,
    val peerPublicKeyB64: String,
    val presharedKeyB64: String?,
    val addressV4: String,
    val addressV6: String,
    val endpointPort: Int,
    val importedAtMs: Long,
) {
    /** VPNBook configs die 7 days after GENERATION;
     *  import time is the closest honest anchor the app
     *  has, so expiry shown is "about" — a config
     *  generated days before import dies sooner, and
     *  the connect proof is the real verdict. */
    val expiresAtMs: Long
        get() = importedAtMs + VALIDITY_MS

    fun isExpired(nowMs: Long = System.currentTimeMillis()): Boolean =
        nowMs >= expiresAtMs

    /** Whole days remaining, rounded up: a fresh import
     *  reads 7 (not 6 from floor division) and the last
     *  partial day reads 1, never "about 0 days left". */
    fun daysLeft(nowMs: Long = System.currentTimeMillis()): Long {
        val remainingMs = expiresAtMs - nowMs
        if (remainingMs <= 0) return 0
        return (remainingMs + 86_399_999L) / 86_400_000L
    }

    companion object {
        const val VALIDITY_MS: Long = 7L * 24 * 60 * 60 * 1000
    }
}

object VpnBookWireGuard {

    const val PAGE_URL = "https://www.vpnbook.com/freevpn/wireguard-vpn"
    private const val STORE_FILE = "vpnbook-wg.json"
    private const val MAX_CONFIGS = 10

    /** UDP ports every VPNBook WG server accepts, in
     *  the site's own try order (443 first for Iran). */
    val PORTS = listOf(443, 123, 80, 25018)

    /** The 10 WireGuard hosts (live page 2026-12-12). */
    val SERVERS: List<VpnBookServer> = listOf(
        VpnBookServer("us16.vpnbook.com", null, "US", "United States"),
        VpnBookServer("us178.vpnbook.com", null, "US", "United States"),
        VpnBookServer("ca149.vpnbook.com", null, "CA", "Canada"),
        VpnBookServer("ca196.vpnbook.com", null, "CA", "Canada"),
        VpnBookServer("uk205.vpnbook.com", null, "GB", "United Kingdom"),
        VpnBookServer("uk68.vpnbook.com", null, "GB", "United Kingdom"),
        VpnBookServer("de20.vpnbook.com", null, "DE", "Germany"),
        VpnBookServer("de220.vpnbook.com", null, "DE", "Germany"),
        VpnBookServer("fr200.vpnbook.com", null, "FR", "France"),
        VpnBookServer("fr231.vpnbook.com", null, "FR", "France"),
    )

    val COUNTRY_CODES = listOf("US", "CA", "GB", "DE", "FR")

    /**
     * Parse one pasted .conf. Null = not a usable
     * VPNBook WireGuard config (wrong host, missing
     * keys/address, bad shapes). Pure — sim-tested.
     */
    fun parse(
        text: String,
        importedAtMs: Long = System.currentTimeMillis(),
    ): VpnBookWgConfig? {
        if (text.length > 16_384) return null
        var section = ""
        val iface = mutableMapOf<String, String>()
        val peer = mutableMapOf<String, String>()
        for (raw in text.lineSequence()) {
            val line = raw.trim()
            if (line.isEmpty() || line.startsWith("#") ||
                line.startsWith(";")
            ) {
                continue
            }
            if (line.startsWith("[") && line.endsWith("]")) {
                section = line.substring(1, line.length - 1)
                    .trim().lowercase()
                continue
            }
            val eq = line.indexOf('=')
            if (eq <= 0) continue
            val key = line.substring(0, eq).trim().lowercase()
            val value = line.substring(eq + 1).trim()
            when (section) {
                "interface" -> iface[key] = value
                "peer" -> peer[key] = value
            }
        }
        val privateKey = iface["privatekey"] ?: return null
        val peerKey = peer["publickey"] ?: return null
        if (!isKeyB64(privateKey) || !isKeyB64(peerKey)) {
            return null
        }
        val preshared = peer["presharedkey"]
            ?.takeIf { it.isNotEmpty() }
        if (preshared != null && !isKeyB64(preshared)) {
            return null
        }
        // Address may carry v4 and/or v6 with prefixes.
        var addressV4 = ""
        var addressV6 = ""
        for (part in (iface["address"] ?: "").split(",")) {
            val addr = part.trim().substringBefore('/')
            when {
                isIpv4(addr) -> addressV4 = addr
                isIpv6(addr) -> addressV6 = addr
            }
        }
        if (addressV4.isEmpty()) return null
        // Endpoint host:port — host must be a known
        // VPNBook WireGuard server (no general import).
        val endpoint = peer["endpoint"] ?: return null
        val host = endpoint.substringBeforeLast(':')
            .trim().lowercase()
            .removePrefix("[").removeSuffix("]")
        val port = endpoint.substringAfterLast(':')
            .trim().toIntOrNull() ?: return null
        if (port !in 1..65535) return null
        val server = SERVERS.firstOrNull {
            it.hostName == host
        } ?: return null
        return VpnBookWgConfig(
            hostName = server.hostName,
            countryCode = server.countryCode,
            privateKeyB64 = privateKey,
            peerPublicKeyB64 = peerKey,
            presharedKeyB64 = preshared,
            addressV4 = addressV4,
            addressV6 = addressV6,
            endpointPort = port,
            importedAtMs = importedAtMs,
        )
    }

    private fun isKeyB64(value: String): Boolean = try {
        Base64.decode(value, Base64.NO_WRAP).size == 32
    } catch (_: Throwable) {
        false
    }

    private fun isIpv4(value: String): Boolean {
        val parts = value.split(".")
        return parts.size == 4 && parts.all {
            it.isNotEmpty() && it.all { c -> c.isDigit() } &&
                // No leading zeros: Go core rejects them and
                // other parsers read them as octal.
                (it.length == 1 || !it.startsWith("0")) &&
                (it.toIntOrNull() ?: -1) in 0..255
        }
    }

    /** Strict IPv6 literal (v0.7.31): the old hex-ish check
     *  accepted 1:2:3:4:5:6:7:8:9, which the Go core then
     *  rejected at every start with no explanation. */
    private fun isIpv6(value: String): Boolean {
        if (":" !in value) return false
        val halves = value.split("::")
        if (halves.size > 2) return false
        fun groups(part: String): List<String> =
            if (part.isEmpty()) emptyList()
            else part.split(":")
        val left = groups(halves[0])
        val right = if (halves.size == 2) {
            groups(halves[1])
        } else {
            emptyList()
        }
        val all = left + right
        if (all.any {
                it.isEmpty() || it.length > 4 ||
                    it.any { c ->
                        c !in "0123456789abcdefABCDEF"
                    }
            }
        ) {
            return false
        }
        return if (halves.size == 2) {
            all.size < 8
        } else {
            all.size == 8
        }
    }

    // ------------------------------------------------------------ store

    /** All stored configs, newest first. */
    fun stored(context: Context): List<VpnBookWgConfig> = try {
        val file = File(context.filesDir, STORE_FILE)
        if (!file.exists()) {
            emptyList()
        } else {
            val array = JSONArray(file.readText())
            (0 until array.length()).mapNotNull { i ->
                val o = array.optJSONObject(i)
                    ?: return@mapNotNull null
                val host = o.optString("host")
                val server = SERVERS.firstOrNull {
                    it.hostName == host
                } ?: return@mapNotNull null
                VpnBookWgConfig(
                    hostName = host,
                    countryCode = server.countryCode,
                    privateKeyB64 = o.optString("privateKey"),
                    peerPublicKeyB64 = o.optString("peerKey"),
                    presharedKeyB64 = o.optString("preshared")
                        .ifEmpty { null },
                    addressV4 = o.optString("addressV4"),
                    addressV6 = o.optString("addressV6"),
                    endpointPort = o.optInt("port", 443),
                    importedAtMs = o.optLong("importedAtMs"),
                ).takeIf {
                    isKeyB64(it.privateKeyB64) &&
                        isKeyB64(it.peerPublicKeyB64) &&
                        isIpv4(it.addressV4) &&
                        it.importedAtMs > 0
                }
            }.sortedByDescending { it.importedAtMs }
        }
    } catch (_: Throwable) {
        emptyList()
    }

    /**
     * Import [text]; one config per host (a fresh one
     * replaces the old — renewal), capped at
     * [MAX_CONFIGS]. Returns the parsed config or null.
     */
    fun import(context: Context, text: String): VpnBookWgConfig? {
        val config = parse(text) ?: return null
        val kept = (listOf(config) + stored(context)
            .filter { it.hostName != config.hostName })
            .take(MAX_CONFIGS)
        save(context, kept)
        DiagLog.log(
            "vpnbook wg config imported",
            "host=${config.hostName} country=${config.countryCode}",
        )
        return config
    }

    fun remove(context: Context, hostName: String) {
        save(
            context,
            stored(context).filter { it.hostName != hostName },
        )
    }

    private fun save(
        context: Context,
        configs: List<VpnBookWgConfig>,
    ) {
        try {
            val array = JSONArray()
            configs.forEach { c ->
                array.put(
                    JSONObject()
                        .put("host", c.hostName)
                        .put("privateKey", c.privateKeyB64)
                        .put("peerKey", c.peerPublicKeyB64)
                        .put("preshared", c.presharedKeyB64 ?: "")
                        .put("addressV4", c.addressV4)
                        .put("addressV6", c.addressV6)
                        .put("port", c.endpointPort)
                        .put("importedAtMs", c.importedAtMs),
                )
            }
            val file = File(context.filesDir, STORE_FILE)
            val tmp = File(
                context.filesDir,
                STORE_FILE + "." + System.nanoTime() + ".tmp",
            )
            tmp.writeText(array.toString())
            if (!tmp.renameTo(file)) {
                file.writeText(array.toString())
                tmp.delete()
            }
        } catch (t: Throwable) {
            DiagLog.log(
                "vpnbook wg store failed",
                t.javaClass.simpleName,
            )
        }
    }
}
