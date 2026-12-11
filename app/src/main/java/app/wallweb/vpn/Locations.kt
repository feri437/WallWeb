package app.wallweb.vpn

import androidx.annotation.StringRes

/** How a location connects under the hood (phase 2 wiring). */
enum class RouteKind { AUTO, AETHER_WARP, AETHER_FOREIGN, PSIPHON, TOR }

/**
 * A free route/location. No bundled configs and no user import by design:
 * routes are the free services themselves (Aether/WARP now; Psiphon/Tor
 * later, shown honestly as coming soon until integrated).
 */
data class VpnLocation(
    val id: String,
    val flag: String,
    @StringRes val nameRes: Int,
    @StringRes val descRes: Int,
    val kind: RouteKind,
    val available: Boolean = true,
)

object Locations {
    val all: List<VpnLocation> = listOf(
        VpnLocation("auto", "⚡", R.string.loc_auto, R.string.loc_auto_desc, RouteKind.AUTO),
        VpnLocation("warp", "☁️", R.string.loc_warp, R.string.loc_warp_desc, RouteKind.AETHER_WARP),
        VpnLocation("foreign", "🌍", R.string.loc_foreign, R.string.loc_foreign_desc, RouteKind.AETHER_FOREIGN),
        VpnLocation("psiphon", "🌀", R.string.loc_psiphon, R.string.loc_soon_desc, RouteKind.PSIPHON, available = false),
        VpnLocation("tor", "🧅", R.string.loc_tor, R.string.loc_soon_desc, RouteKind.TOR, available = false),
    )

    fun byId(id: String?): VpnLocation =
        all.firstOrNull { it.id == id && it.available } ?: all.first()
}
