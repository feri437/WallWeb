package app.wallweb.vpn

import android.content.Context
import java.io.File

/**
 * Which native cores actually shipped for this device's ABI
 * (core audit P1): arm64-v8a + armeabi-v7a + x86_64 all
 * ship every core (code 124); SSTP/DNS-only are pure
 * Kotlin. The check stays as the honest guard for a
 * restored backup / foreign-ABI install.
 * Method cards and connect paths check here up front and
 * show the honest core-missing message instead of burning
 * catalog/ping budgets or failing with a generic error.
 */
object CoreAvailability {

    private fun present(context: Context, lib: String): Boolean =
        File(context.applicationInfo.nativeLibraryDir, lib).exists()

    fun aether(context: Context): Boolean =
        present(context, "libaether.so")

    fun amneziaWg(context: Context): Boolean =
        present(context, "libamneziawg.so")

    fun xray(context: Context): Boolean =
        present(context, "libxray.so")

    fun tor(context: Context): Boolean =
        present(context, "libtor.so") &&
            present(context, "libgojni.so")

    fun openVpn(context: Context): Boolean =
        present(context, "libwallwebovpn.so")

    fun byeDpi(context: Context): Boolean =
        present(context, "libbyedpi.so")

    fun dnsHelper(context: Context): Boolean =
        present(context, "libdnshelper.so")

    /**
     * True when [kind] can run on this device. AUTO/FOREIGN
     * keep working without Aether (OpenVPN/SSTP/ByeDPI
     * fallbacks), so they are never gated; WARP is
     * Aether-only, CHAIN needs Xray + Aether, CONFIG needs
     * Xray, TOR needs Tor + IPtProxy.
     */
    fun locationAvailable(
        context: Context, kind: LocationKind,
    ): Boolean = when (kind) {
        // WARP ladder includes AmneziaWG, so either core
        // can carry it.
        LocationKind.WARP -> aether(context) || amneziaWg(context)
        LocationKind.AMNEZIAWG -> amneziaWg(context)
        LocationKind.WARP2 -> amneziaWg(context)
        LocationKind.CHAIN -> xray(context) && aether(context)
        LocationKind.CONFIG -> xray(context)
        LocationKind.TOR -> tor(context)
        // VPN Gate's first route is OpenVPN; SSTP /
        // SoftEther are pure Kotlin, so the method
        // still works without the OpenVPN core —
        // never gate it on that core alone.
        LocationKind.VPNGATE -> true
        // VPNBook ladder is WG (Amnezia core) ->
        // Outline (Xray) -> OpenVPN: any one core
        // can carry it; none = honest core-missing
        // up front instead of three probe failures.
        LocationKind.VPNBOOK -> amneziaWg(context) ||
            xray(context) || openVpn(context)
        else -> true
    }
}
