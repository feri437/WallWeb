package app.wallweb.vpn

import android.app.PendingIntent
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.graphics.drawable.Icon
import android.net.VpnService
import android.os.Build
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import app.wallweb.vpn.vpn.WallWebVpnService
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch

/**
 * Quick Settings tile: one-tap connect/disconnect from the shade.
 * If VPN consent has not been granted yet, opens the app instead
 * (consent can only be granted from an Activity).
 *
 * Declared ACTIVE_TILE in the manifest: while the shade is open the
 * system keeps us listening, and we observe [VpnState] so the tile
 * flips live when the connection state changes underneath it
 * (connect finishing, failover drop, disconnect from the app…).
 * [requestRefresh] additionally nudges the system to rebind us after
 * state changes that happen while the shade is closed.
 */
class WallWebTileService : TileService() {

    private var scope: CoroutineScope? = null
    private var observeJob: Job? = null
    private var lastClickMs: Long = 0
    private var lastClickAction: String? = null
    // Last painted tile key: info emissions land ~1/s
    // (stats) while listening; only a state/reconnecting
    // flip changes the tile.
    private var lastTileKey: String? = null

    override fun onStartListening() {
        super.onStartListening()
        // Rebind without an intervening onStopListening used to
        // leak the previous scope/collector (duplicate refreshes).
        observeJob?.cancel()
        scope?.cancel()
        // Fresh bind: paint even if the key matches the
        // previous listening session's last paint.
        lastTileKey = null
        refresh()
        // Observe live state for as long as the tile is listening;
        // cancelled in onStopListening so nothing leaks.
        val listeningScope = CoroutineScope(SupervisorJob() + Dispatchers.Main)
        scope = listeningScope
        observeJob = listeningScope.launch {
            // Info too: in-place failover flips
            // reconnecting without a state change, and
            // the tile kept reading Connected.
            launch { VpnState.info.collect { refresh() } }
            VpnState.state.collect { refresh() }
        }
    }

    override fun onStopListening() {
        observeJob?.cancel()
        observeJob = null
        scope?.cancel()
        scope = null
        super.onStopListening()
    }

    override fun onClick() {
        super.onClick()
        // Double-tap guard: state flips asynchronously, so a
        // second tap still saw DISCONNECTED and re-sent START —
        // the service treats START over a live session as a
        // switch/restart, tearing down the fresh connect.
        val now = android.os.SystemClock.elapsedRealtime()
        val action = if (
            VpnState.state.value == ConnectionState.DISCONNECTED
        ) {
            WallWebVpnService.ACTION_START
        } else {
            WallWebVpnService.ACTION_STOP
        }
        if (action == lastClickAction && now - lastClickMs < 1500) {
            return
        }
        lastClickAction = action
        lastClickMs = now
        when (VpnState.state.value) {
            ConnectionState.CONNECTED, ConnectionState.CONNECTING -> {
                sendToService(WallWebVpnService.ACTION_STOP, foreground = false)
            }
            ConnectionState.DISCONNECTED -> {
                if (VpnService.prepare(this) != null) {
                    openApp()
                } else {
                    // Must be startForegroundService: a plain
                    // startService from the background (shade) can be
                    // refused / the service killed before it promotes
                    // itself to foreground.
                    sendToService(WallWebVpnService.ACTION_START, foreground = true)
                }
            }
        }
        refresh()
    }

    private fun sendToService(action: String, foreground: Boolean) {
        try {
            val intent = Intent(this, WallWebVpnService::class.java)
                .setAction(action)
            if (foreground && Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                startForegroundService(intent)
            } else {
                startService(intent)
            }
        } catch (t: Throwable) {
            // e.g. ForegroundServiceStartNotAllowedException — the tile
            // must never crash the shade; fall back to opening the app
            // so the user can connect from there.
            CrashLog.record("tile $action", t)
            // STOP failing silently left the tile active with no
            // way out; opening the app gives the disconnect there.
            openApp()
        }
    }

    private fun openApp() {
        try {
            val intent = Intent(this, MainActivity::class.java)
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                startActivityAndCollapse(
                    PendingIntent.getActivity(
                        this, 0, intent,
                        PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
                    ),
                )
            } else {
                @Suppress("DEPRECATION")
                startActivityAndCollapse(intent)
            }
        } catch (t: Throwable) {
            CrashLog.record("tile openApp", t)
        }
    }

    private fun refresh() {
        val tile = qsTile ?: return
        val state = VpnState.state.value
        // In-place failover/reconnect: state stays
        // CONNECTED, Home/notification say connecting —
        // the tile must not claim Connected over a dead
        // tunnel. Tap still stops (state CONNECTED).
        val reconnecting = VpnState.info.value.reconnecting
        val key = state.name + "|" + reconnecting
        if (key == lastTileKey) return
        lastTileKey = key
        tile.state = when (state) {
            ConnectionState.CONNECTED -> Tile.STATE_ACTIVE
            ConnectionState.CONNECTING -> Tile.STATE_ACTIVE
            ConnectionState.DISCONNECTED -> Tile.STATE_INACTIVE
        }
        tile.label = getString(R.string.app_name)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            tile.subtitle = getString(
                when {
                    reconnecting -> R.string.tile_connecting
                    state == ConnectionState.CONNECTED ->
                        R.string.tile_connected
                    state == ConnectionState.CONNECTING ->
                        R.string.tile_connecting
                    else -> R.string.tile_disconnected
                },
            )
        }
        tile.icon = Icon.createWithResource(this, R.drawable.ic_shield)
        // TalkBack on the tile: name + state in one label
        // (subtitle alone is not read on every OEM shade).
        val stateLabel = getString(
            when {
                reconnecting -> R.string.tile_connecting
                state == ConnectionState.CONNECTED ->
                    R.string.tile_connected
                state == ConnectionState.CONNECTING ->
                    R.string.tile_connecting
                else -> R.string.tile_disconnected
            },
        )
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            tile.contentDescription =
                getString(R.string.app_name) + ". " + stateLabel
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            tile.stateDescription = stateLabel
        }
        tile.updateTile()
    }

    companion object {
        /**
         * Ask the system to rebind the tile so its state refreshes
         * even if the change happened while the shade was closed.
         * Safe to call from anywhere; failures are ignored (tile may
         * not be added to the shade at all).
         */
        fun requestRefresh(context: Context) {
            try {
                TileService.requestListeningState(
                    context,
                    ComponentName(context, WallWebTileService::class.java),
                )
            } catch (_: Throwable) {
            }
        }
    }
}
