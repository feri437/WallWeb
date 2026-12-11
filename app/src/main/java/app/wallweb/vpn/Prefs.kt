package app.wallweb.vpn

import android.content.Context
import android.content.SharedPreferences
import app.wallweb.vpn.engine.AutoBestPolicy

object Prefs {
    private lateinit var prefs: SharedPreferences

    fun init(context: Context) {
        prefs = context.getSharedPreferences("wallweb", Context.MODE_PRIVATE)
    }

    /** WARP transport mode: "auto" | "wg" (WireGuard) | "masque". */
    var warpMode: String
        get() = prefs.getString("warp_mode", "auto") ?: "auto"
        set(value) = prefs.edit().putString("warp_mode", value).apply()

    val warpModeEnum: WarpMode
        get() = when (warpMode) {
            "wg" -> WarpMode.WIREGUARD
            "masque" -> WarpMode.MASQUE
            else -> WarpMode.AUTO
        }

    var selectedLocationId: String
        get() = prefs.getString("location", "auto") ?: "auto"
        set(value) = prefs.edit().putString("location", value).apply()

    // ------------------------------------------------- auto-best memory

    data class RememberedBest(val candidateId: String, val latencyMs: Long, val atMs: Long)

    fun rememberedBest(networkKey: String): RememberedBest? {
        val raw = prefs.getString("best:$networkKey", null) ?: return null
        val parts = raw.split("|")
        if (parts.size != 3) return null
        val atMs = parts[2].toLongOrNull() ?: return null
        if (System.currentTimeMillis() - atMs > AutoBestPolicy.MEMORY_EXPIRY_MS) return null
        return RememberedBest(parts[0], parts[1].toLongOrNull() ?: Long.MAX_VALUE, atMs)
    }

    fun rememberBest(networkKey: String, candidateId: String, latencyMs: Long) {
        prefs.edit()
            .putString("best:$networkKey", "$candidateId|$latencyMs|${System.currentTimeMillis()}")
            .apply()
    }

    // ------------------------------------------------- DNS services

    /** Selected DNS service id, or "auto" (fastest measured). */
    var dnsServiceId: String
        get() = prefs.getString("dns_service", "auto") ?: "auto"
        set(value) = prefs.edit().putString("dns_service", value).apply()

    /** Last auto-picked (fastest measured) DNS service id. */
    var dnsAutoPickedId: String?
        get() = prefs.getString("dns_auto_picked", null)
        set(value) = prefs.edit().putString("dns_auto_picked", value).apply()

    /** Smart Iran routing: domestic traffic direct, foreign via tunnel. */
    var smartRouting: Boolean
        get() = prefs.getBoolean("smart_routing", true)
        set(value) = prefs.edit().putBoolean("smart_routing", value).apply()

    /** ByeDPI light mode enabled (opportunistic, not main route). */
    var byeDpiEnabled: Boolean
        get() = prefs.getBoolean("byedpi_enabled", false)
        set(value) = prefs.edit().putBoolean("byedpi_enabled", value).apply()

    fun byeDpiBest(networkKey: String): String? =
        prefs.getString("byedpi_best_$networkKey", null)

    fun rememberByeDpiBest(networkKey: String, strategy: String) {
        prefs.edit().putString("byedpi_best_$networkKey", strategy).apply()
    }

    /** Selected VPN Gate country (ISO code), null = none. */
    var vpnGateCountry: String?
        get() = prefs.getString("vpngate_country", null)
        set(value) = prefs.edit().putString("vpngate_country", value).apply()

    fun forgetBest(networkKey: String) {
        prefs.edit().remove("best:$networkKey").apply()
    }
}
