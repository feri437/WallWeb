package app.wallweb.vpn

import android.app.PendingIntent
import android.content.Intent
import android.graphics.drawable.Icon
import android.net.VpnService
import android.os.Build
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import app.wallweb.vpn.vpn.WallWebVpnService

/**
 * Quick Settings tile: one-tap connect/disconnect from the shade.
 * If VPN consent has not been granted yet, opens the app instead
 * (consent can only be granted from an Activity).
 */
class WallWebTileService : TileService() {

    override fun onStartListening() {
        super.onStartListening()
        refresh()
    }

    override fun onClick() {
        super.onClick()
        when (VpnState.state.value) {
            ConnectionState.CONNECTED, ConnectionState.CONNECTING -> {
                startService(
                    Intent(this, WallWebVpnService::class.java)
                        .setAction(WallWebVpnService.ACTION_STOP),
                )
            }
            ConnectionState.DISCONNECTED -> {
                if (VpnService.prepare(this) != null) {
                    openApp()
                } else {
                    startService(
                        Intent(this, WallWebVpnService::class.java)
                            .setAction(WallWebVpnService.ACTION_START),
                    )
                }
            }
        }
        refresh()
    }

    private fun openApp() {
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
    }

    private fun refresh() {
        val tile = qsTile ?: return
        val state = VpnState.state.value
        tile.state = when (state) {
            ConnectionState.CONNECTED -> Tile.STATE_ACTIVE
            ConnectionState.CONNECTING -> Tile.STATE_ACTIVE
            ConnectionState.DISCONNECTED -> Tile.STATE_INACTIVE
        }
        tile.label = getString(R.string.app_name)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            tile.subtitle = getString(
                when (state) {
                    ConnectionState.CONNECTED -> R.string.tile_connected
                    ConnectionState.CONNECTING -> R.string.tile_connecting
                    ConnectionState.DISCONNECTED -> R.string.tile_disconnected
                },
            )
        }
        tile.icon = Icon.createWithResource(this, R.drawable.ic_shield)
        tile.updateTile()
    }
}
