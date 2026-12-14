package app.wallweb.vpn

import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.os.Build
import androidx.core.app.NotificationCompat
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch

/**
 * Alert notifications (v0.7.25): degraded / failover / update /
 * configs-refresh, on their own low-importance channel, throttled
 * per kind so they never spam. The ongoing VPN foreground
 * notification stays in WallWebVpnService. Tap opens the app.
 */
object Notifications {

    private const val CHANNEL_ALERTS = "alerts3"
    private val lastAt = mutableMapOf<String, Long>()

    // Stable per-kind ids: the old 10-bit hash mask could make
    // two kinds replace each other's notification.
    private fun notifId(kind: String): Int = when (kind) {
        "degraded" -> 1001
        "failover" -> 1002
        "configs" -> 1003
        "update" -> 1004
        "disconnected" -> 1005
        else -> 1100 + (kind.hashCode() and 0x3FF)
    }

    @Volatile
    private var disconnectWatcherStarted = false

    /**
     * Unexpected-disconnect alert, without touching the
     * service: a process-lifetime [VpnState] observer armed
     * from the widget provider, the Connect shortcut, and
     * [alert] itself (any alert means the service is alive,
     * so the watcher arms even with no widget placed).
     *
     * Fires only when a session that had reached CONNECTED
     * (including via CONNECTING+reconnecting failover) lands
     * in DISCONNECTED carrying an error — the service sets
     * errorRes on every failure teardown (all-routes-failed,
     * TUN failure…) and preserves it across the DISCONNECTED
     * publish, while a user disconnect, a revoke by another
     * VPN, and an initial connect failure (never CONNECTED)
     * never alert. Kill-switch blocking is a notice, not a
     * disconnect, and stays in-app. Same alerts channel,
     * permission check and 10-minute throttle as [alert].
     */
    fun ensureDisconnectWatcher(context: Context) {
        if (disconnectWatcherStarted) return
        synchronized(lastAt) {
            if (disconnectWatcherStarted) return
            disconnectWatcherStarted = true
        }
        val app = context.applicationContext
        CoroutineScope(SupervisorJob() + Dispatchers.Default).launch {
            var wasConnected =
                VpnState.state.value == ConnectionState.CONNECTED
            VpnState.state.collect { state ->
                when (state) {
                    ConnectionState.CONNECTED -> wasConnected = true
                    ConnectionState.CONNECTING -> Unit
                    ConnectionState.DISCONNECTED -> {
                        val errorRes = VpnState.info.value.errorRes
                        if (wasConnected && errorRes != null) {
                            val text = try {
                                app.getString(errorRes)
                            } catch (_: Throwable) {
                                app.getString(
                                    R.string.ww_alert_disconnected_text,
                                )
                            }
                            alert(
                                app, "disconnected",
                                app.getString(
                                    R.string.ww_alert_disconnected_title,
                                ),
                                text,
                            )
                        }
                        wasConnected = false
                    }
                }
            }
        }
    }

    fun alert(
        context: Context, kind: String, title: String, text: String,
        minIntervalMs: Long = 10 * 60_000L,
    ) {
        // Arm the disconnect watcher: an alert firing means
        // the service/process is alive (see watcher doc).
        ensureDisconnectWatcher(context)
        var reservedAt = 0L
        try {
            val now = System.currentTimeMillis()
            val manager = context.getSystemService(
                NotificationManager::class.java,
            ) ?: return
            // In-app inbox (RahVPN idea): a sudden
            // disconnect is recorded on-device even when
            // system notifications are off — that is the
            // point of the inbox. Keyed by throttle
            // window so repeats dedupe; degraded/
            // failover stay system-only (they can repeat
            // every window and would fill the inbox).
            fun recordInbox() {
                if (kind == "disconnected") {
                    try {
                        Prefs.inboxAdd(
                            "disconnected:" +
                                "${now / minIntervalMs}",
                            title, text,
                        )
                    } catch (_: Throwable) {
                    }
                }
            }
            // Record before permission/throttle: a
            // throttled disconnect near a window
            // boundary must still land in the inbox
            // (key dedupe prevents spam).
            recordInbox()
            // Permission first: a denied post must not
            // stamp the throttle and suppress the next
            // alert too. The inbox already recorded it.
            if (!manager.areNotificationsEnabled()) return
            // Reserve atomically: check-then-post let two threads
            // of the same kind both pass and double-post.
            synchronized(lastAt) {
                if (now - (lastAt[kind] ?: 0L) < minIntervalMs) return
                lastAt[kind] = now
                reservedAt = now
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                val channel = NotificationChannel(
                    CHANNEL_ALERTS,
                    context.getString(R.string.notif_alerts_channel),
                    NotificationManager.IMPORTANCE_LOW,
                ).apply {
                    description = context.getString(
                        R.string.notif_alerts_desc,
                    )
                    setShowBadge(false)
                }
                try {
                    manager.createNotificationChannel(channel)
                } catch (_: Throwable) {
                }
            }
            val open = PendingIntent.getActivity(
                context, kind.hashCode(),
                Intent(context, MainActivity::class.java).addFlags(
                    Intent.FLAG_ACTIVITY_NEW_TASK or
                        Intent.FLAG_ACTIVITY_CLEAR_TOP or
                        Intent.FLAG_ACTIVITY_SINGLE_TOP,
                ),
                PendingIntent.FLAG_IMMUTABLE or
                    PendingIntent.FLAG_UPDATE_CURRENT,
            )
            val notif = NotificationCompat.Builder(context, CHANNEL_ALERTS)
                .setContentTitle(title)
                .setContentText(text)
                .setStyle(NotificationCompat.BigTextStyle().bigText(text))
                .setSmallIcon(R.drawable.ic_power)
                // Bright orange in both themes, like the
                // ongoing notification: the light-theme
                // orange vanished on a dark system shade.
                .setColor(0xFFFF7A00.toInt())
                .setCategory(NotificationCompat.CATEGORY_STATUS)
                // No sensitive content: readable on the
                // lock screen instead of a redacted stub.
                .setVisibility(NotificationCompat.VISIBILITY_PUBLIC)
                // No Open action: tapping opens the app.
                .setContentIntent(open)
                .setAutoCancel(true)
                .setSilent(true)
                .setOnlyAlertOnce(true)
                .setPriority(NotificationCompat.PRIORITY_LOW)
                .build()
            manager.notify(notifId(kind), notif)
        } catch (_: Throwable) {
            // A failed post (permission revoked between
            // the check and notify) must not keep the
            // throttle stamp and suppress the next alert
            // for the whole interval.
            if (reservedAt != 0L) {
                synchronized(lastAt) {
                    // Only our own reservation: a newer
                    // alert of this kind may have stamped
                    // since.
                    if (lastAt[kind] == reservedAt) {
                        lastAt.remove(kind)
                    }
                }
            }
        }
    }
}
