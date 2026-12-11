package app.wallweb.vpn

import androidx.annotation.StringRes

/** Which free route a location uses under the hood. */
enum class LocationKind { AUTO, WARP, FOREIGN, PSIPHON, TOR }

/** Manual WARP transport choice from Settings. AUTO = auto-best engine. */
enum class WarpMode { AUTO, WIREGUARD, MASQUE }

/**
 * A free route/location. No bundled configs and no user import by design:
 * routes are the free services themselves (Aether/WARP now; Psiphon/Tor
 * later, shown honestly as coming soon until integrated).
 */
data class VpnLocation(
    val id: String,
    /** Vector icon for the route (no emoji icons). */
    @androidx.annotation.DrawableRes val iconRes: Int,
    @StringRes val nameRes: Int,
    @StringRes val descRes: Int,
    val kind: LocationKind,
    val available: Boolean = true,
)

object Locations {
    val all: List<VpnLocation> = listOf(
        VpnLocation("auto", R.drawable.ic_bolt, R.string.loc_auto, R.string.loc_auto_desc, LocationKind.AUTO),
        VpnLocation("warp", R.drawable.ic_cloud, R.string.loc_warp, R.string.loc_warp_desc, LocationKind.WARP),
        VpnLocation("foreign", R.drawable.ic_globe, R.string.loc_foreign, R.string.loc_foreign_desc, LocationKind.FOREIGN),
        VpnLocation("psiphon", R.drawable.ic_waves, R.string.loc_psiphon, R.string.loc_soon_desc, LocationKind.PSIPHON, available = false),
        VpnLocation("tor", R.drawable.ic_shield, R.string.loc_tor, R.string.loc_soon_desc, LocationKind.TOR, available = false),
    )

    fun byId(id: String?): VpnLocation =
        all.firstOrNull { it.id == id && it.available } ?: all.first()
}
