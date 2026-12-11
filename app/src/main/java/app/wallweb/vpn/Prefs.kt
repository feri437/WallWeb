package app.wallweb.vpn

import android.content.Context
import android.content.SharedPreferences

object Prefs {
    private lateinit var prefs: SharedPreferences

    fun init(context: Context) {
        prefs = context.getSharedPreferences("wallweb", Context.MODE_PRIVATE)
    }

    /** WARP transport mode: "auto" | "wg" (WireGuard) | "masque". */
    var warpMode: String
        get() = prefs.getString("warp_mode", "auto") ?: "auto"
        set(value) = prefs.edit().putString("warp_mode", value).apply()

    var selectedLocationId: String
        get() = prefs.getString("location", "auto") ?: "auto"
        set(value) = prefs.edit().putString("location", value).apply()
}
