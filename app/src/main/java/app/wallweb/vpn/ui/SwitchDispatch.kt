package app.wallweb.vpn.ui

import android.content.Context
import android.content.Intent
import android.widget.Toast
import app.wallweb.vpn.ConnectionState
import app.wallweb.vpn.R
import app.wallweb.vpn.VpnState
import app.wallweb.vpn.vpn.WallWebVpnService

/**
 * Instant protocol/config switching dispatch (shared by
 * Protocols / Configs / Settings / Home): picking a
 * different method, country, config or DNS service while
 * connected/connecting restarts the session on the new
 * pick NOW — the service gate cancels the old generation
 * and starts the new one immediately, and identical
 * re-picks are deduped service-side. Never claims
 * "reconnecting" when the restart could not even be
 * dispatched: the pick then applies on the next connect,
 * and the toast says so.
 */
object SwitchDispatch {

    fun busy(): Boolean =
        VpnState.state.value != ConnectionState.DISCONNECTED

    fun start(ctx: Context): Boolean = try {
        ctx.startService(
            Intent(ctx, WallWebVpnService::class.java)
                .setAction(WallWebVpnService.ACTION_START),
        )
        true
    } catch (_: Throwable) {
        false
    }

    fun startDns(ctx: Context): Boolean = try {
        ctx.startService(
            Intent(ctx, WallWebVpnService::class.java)
                .setAction(WallWebVpnService.ACTION_START_DNS),
        )
        true
    } catch (_: Throwable) {
        false
    }

    /**
     * If busy, dispatch an instant switch to the already
     * saved pick and toast honestly. Returns true when
     * busy (caller skips its "selected" toast), false
     * when disconnected (caller shows its own toast).
     */
    fun switchNow(ctx: Context, label: String): Boolean {
        if (!busy()) return false
        val dispatched = start(ctx)
        Toast.makeText(
            ctx,
            if (dispatched) {
                ctx.getString(
                    R.string.country_picker_reconnecting, label,
                )
            } else {
                ctx.getString(R.string.applies_next_connect)
            },
            Toast.LENGTH_LONG,
        ).show()
        return true
    }

    /** DNS-only variant of [switchNow]. */
    fun switchDnsNow(ctx: Context, label: String): Boolean {
        if (!busy()) return false
        val dispatched = startDns(ctx)
        Toast.makeText(
            ctx,
            if (dispatched) {
                ctx.getString(
                    R.string.country_picker_reconnecting, label,
                )
            } else {
                ctx.getString(R.string.applies_next_connect)
            },
            Toast.LENGTH_LONG,
        ).show()
        return true
    }
}
