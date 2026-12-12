package app.wallweb.vpn

import androidx.annotation.StringRes

/** Which free route a location uses under the hood. */
enum class LocationKind { AUTO, WARP, AMNEZIAWG, FOREIGN, VPNGATE, TOR, PSIPHON, CHAIN, CONFIG, VPNBOOK, WARP2 }

/** Manual WARP transport choice from Settings. AUTO = auto-best engine. */
enum class WarpMode { AUTO, WIREGUARD, MASQUE }

/**
 * A free route/location. No bundled configs and no user import by design:
 * routes are the free services themselves (Aether/WARP, VPN Gate volunteer
 * servers via OpenVPN — Farham's one approved exception — and Tor).
 * Psiphon stays unavailable until Psiphon Inc. grants sponsor permission
 * (requested by email 2026-12-12, waiting for their reply); its card
 * explains that honestly instead of faking a route.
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
        VpnLocation("amneziawg", R.drawable.ic_shield, R.string.loc_amneziawg, R.string.loc_amneziawg_desc, LocationKind.AMNEZIAWG),
        VpnLocation("foreign", R.drawable.ic_globe, R.string.loc_foreign, R.string.loc_foreign_desc, LocationKind.FOREIGN),
        VpnLocation("vpngate", R.drawable.ic_proto_vpngate, R.string.loc_vpngate, R.string.loc_vpngate_desc, LocationKind.VPNGATE),
        VpnLocation("tor", R.drawable.ic_proto_tor, R.string.loc_tor, R.string.loc_tor_desc, LocationKind.TOR),
        // First-class config methods (Farham v0.6.4): chain and
        // direct config live in the methods list, not only as a
        // checkbox in the Configs tab. Tapping either opens the
        // country picker; Connect then uses that country.
        VpnLocation("chain", R.drawable.ic_proto_chain, R.string.loc_chain, R.string.loc_chain_desc, LocationKind.CHAIN),
        VpnLocation("config", R.drawable.ic_proto_config, R.string.loc_config, R.string.loc_config_desc, LocationKind.CONFIG),
        VpnLocation("vpnbook", R.drawable.ic_proto_vpnbook, R.string.loc_vpnbook, R.string.loc_vpnbook_desc, LocationKind.VPNBOOK),
        // WARP-in-WARP (2026-12-12): two WARP tunnels nested.
        // Foreign exit is possible, never guaranteed — the
        // card says so; explicit-only, never in Foreign/Auto.
        VpnLocation("warp2", R.drawable.ic_proto_warp2, R.string.loc_warp2, R.string.loc_warp2_desc, LocationKind.WARP2),
        VpnLocation("psiphon", R.drawable.ic_waves, R.string.loc_psiphon, R.string.loc_psiphon_desc, LocationKind.PSIPHON, available = false),
    )

    fun byId(id: String?): VpnLocation =
        all.firstOrNull { it.id == id && it.available } ?: all.first()
}
