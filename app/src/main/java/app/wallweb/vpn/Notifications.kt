package app.wallweb.vpn

import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.os.Build
import androidx.core.app.NotificationCompat
import androidx.core.content.ContextCompat

/**
 * Alert notifications (v0.7.25): degraded / failover / update /
 * configs-refresh, on their own low-importance channel, throttled
 * per kind so they never spam. The ongoing VPN foreground
 * notification stays in WallWebVpnService. Tap opens the app.
 */
object Notifications {

    private const val CHANNEL_ALERTS = "alerts3"
    private val lastAt = mutableMapOf<String, Long>()

    fun alert(
        context: Context, kind: String, title: String, text: String,
        minIntervalMs: Long = 10 * 60_000L,
    ) {
        try {
            val now = System.currentTimeMillis()
            synchronized(lastAt) {
                if (now - (lastAt[kind] ?: 0L) < minIntervalMs) return
            }
            val manager = context.getSystemService(
                NotificationManager::class.java,
            ) ?: return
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
                .setColor(
                    ContextCompat.getColor(context, R.color.ww_orange),
                )
                .setCategory(NotificationCompat.CATEGORY_STATUS)
                // No sensitive content: readable on the
                // lock screen instead of a redacted stub.
                .setVisibility(NotificationCompat.VISIBILITY_PUBLIC)
                .setContentIntent(open)
                .addAction(
                    0, context.getString(R.string.notif_open), open,
                )
                .setAutoCancel(true)
                .setSilent(true)
                .setOnlyAlertOnce(true)
                .setPriority(NotificationCompat.PRIORITY_LOW)
                .build()
            if (!manager.areNotificationsEnabled()) return
            manager.notify(1000 + (kind.hashCode() and 0x3FF), notif)
            // Stamp throttle only after a successful
            // post (v0.7.28): a denied permission used
            // to suppress the next alert too.
            synchronized(lastAt) { lastAt[kind] = now }
        } catch (_: Throwable) {
        }
    }
}
