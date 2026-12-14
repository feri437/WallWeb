package app.wallweb.vpn

import android.content.Context
import java.io.File

/**
 * Which native cores actually shipped for this device's ABI
 * (core audit P1): arm64-v8a + armeabi-v7a ship every core;
 * x86_64 ships only AmneziaWG/ByeDPI/OpenVPN (no split is
 * published for it) and SSTP/DNS-only are pure Kotlin.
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
        else -> true
    }
}
