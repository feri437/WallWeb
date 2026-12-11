package app.wallweb.vpn.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.net.VpnService
import android.os.Build
import androidx.core.app.NotificationCompat
import app.wallweb.vpn.ConnectionState
import app.wallweb.vpn.MainActivity
import app.wallweb.vpn.R
import app.wallweb.vpn.VpnState

/**
 * VPN service skeleton (phase 1).
 *
 * Phase 2 data path (see PHASE1.md): VpnService TUN fd -> hev-socks5-tunnel ->
 * Aether core SOCKS5 127.0.0.1:1819 (WARP / foreign-exit modes). Later engines
 * (Psiphon/Tor/ByeDPI) plug in as alternate local SOCKS5 upstreams; one TUN,
 * engine switch = restart hev with a new upstream port. No Xray: the app
 * bundles no configs, routes are the free services themselves.
 *
 * Phase 1 deliberately does NOT establish a TUN interface: without a core it
 * would blackhole traffic. It only runs the foreground notification + state.
 */
class WallWebVpnService : VpnService() {

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                stopTunnel()
                return START_NOT_STICKY
            }
            else -> startTunnel()
        }
        return START_STICKY
    }

    private fun startTunnel() {
        VpnState.set(ConnectionState.CONNECTING)
        startForeground(NOTIF_ID, buildNotification())
        // TODO(phase2): start Aether core, establish TUN, start hev.
        // Skeleton: report connected immediately so UI state can be tested.
        VpnState.set(ConnectionState.CONNECTED)
    }

    private fun stopTunnel() {
        // TODO(phase2): stop hev, stop core, close TUN fd.
        VpnState.set(ConnectionState.DISCONNECTED)
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    override fun onRevoke() {
        stopTunnel()
        super.onRevoke()
    }

    override fun onDestroy() {
        if (VpnState.state.value != ConnectionState.DISCONNECTED) {
            VpnState.set(ConnectionState.DISCONNECTED)
        }
        super.onDestroy()
    }

    private fun buildNotification(): Notification {
        val manager = getSystemService(NotificationManager::class.java)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val channel = NotificationChannel(
                CHANNEL_ID,
                getString(R.string.notif_channel_name),
                NotificationManager.IMPORTANCE_LOW,
            )
            manager.createNotificationChannel(channel)
        }
        val openIntent = PendingIntent.getActivity(
            this, 0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE,
        )
        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setContentTitle(getString(R.string.app_name))
            .setContentText(getString(R.string.notif_connected))
            .setSmallIcon(R.drawable.ic_power)
            .setContentIntent(openIntent)
            .setOngoing(true)
            .build()
    }

    companion object {
        const val ACTION_START = "app.wallweb.vpn.START"
        const val ACTION_STOP = "app.wallweb.vpn.STOP"
        private const val CHANNEL_ID = "vpn_status"
        private const val NOTIF_ID = 1
    }
}
