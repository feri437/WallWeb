package app.wallweb.vpn

import android.app.PendingIntent
import android.appwidget.AppWidgetManager
import android.appwidget.AppWidgetProvider
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.res.Configuration
import android.net.VpnService
import android.os.Build
import android.view.View
import android.widget.RemoteViews
import app.wallweb.vpn.vpn.WallWebVpnService
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch

/**
 * Home-screen widget: connection state, method/exit and the
 * fresh real ping (only while [PingState] says it is current —
 * a stale number is never shown as live), tap opens the app,
 * the button connects/disconnects through the same service
 * actions as the Quick Settings tile.
 *
 * Freshness without polling: a process-lifetime observer
 * (armed on widget placement/update/tap) pushes a new
 * RemoteViews only when the rendered key actually changes, so
 * the 1/s stats emissions cost nothing and a state flip lands
 * on the widget immediately while the app process lives (it
 * does for the whole VPN session: the foreground service is
 * in this process). updatePeriodMillis stays at the 30-minute
 * floor purely as a backstop for a widget placed while the
 * process was dead. If the process is dead the VPN is dead
 * too, so the default DISCONNECTED render is honest, never
 * faked.
 */
class WallWebWidgetProvider : AppWidgetProvider() {

    override fun onDisabled(context: Context) {
        super.onDisabled(context)
        cancelObservers()
    }

    override fun onEnabled(context: Context) {
        super.onEnabled(context)
        ensureObservers(context)
    }

    override fun onUpdate(
        context: Context,
        manager: AppWidgetManager,
        ids: IntArray,
    ) {
        ensureObservers(context)
        ids.forEach { id -> manager.updateAppWidget(id, render(context)) }
    }

    override fun onReceive(context: Context, intent: Intent) {
        super.onReceive(context, intent)
        if (intent.action == ACTION_TOGGLE) {
            ensureObservers(context)
            toggle(context)
            refreshAll(context)
        }
    }

    /** Mirrors the tile: consent first, foreground start for
     *  CONNECT, plain start for STOP, double-tap guard, and
     *  any failure falls back to opening the app. */
    private fun toggle(context: Context) {
        val now = android.os.SystemClock.elapsedRealtime()
        val disconnected =
            VpnState.state.value == ConnectionState.DISCONNECTED
        val action = if (disconnected) {
            WallWebVpnService.ACTION_START
        } else {
            WallWebVpnService.ACTION_STOP
        }
        synchronized(guardLock) {
            if (action == lastToggleAction && now - lastToggleMs < 1500) {
                return
            }
            lastToggleAction = action
            lastToggleMs = now
        }
        try {
            if (disconnected && VpnService.prepare(context) != null) {
                // Consent can only be granted from an Activity.
                openApp(context)
                return
            }
            val intent = Intent(context, WallWebVpnService::class.java)
                .setAction(action)
            if (disconnected &&
                Build.VERSION.SDK_INT >= Build.VERSION_CODES.O
            ) {
                // Widget-tap is a user-interaction FGS exemption;
                // if an OEM still refuses, the catch opens the app.
                context.startForegroundService(intent)
            } else {
                context.startService(intent)
            }
        } catch (t: Throwable) {
            CrashLog.record("widget $action", t)
            openApp(context)
        }
    }

    private fun openApp(context: Context) {
        try {
            context.startActivity(
                Intent(context, MainActivity::class.java).addFlags(
                    Intent.FLAG_ACTIVITY_NEW_TASK or
                        Intent.FLAG_ACTIVITY_CLEAR_TOP or
                        Intent.FLAG_ACTIVITY_SINGLE_TOP,
                ),
            )
        } catch (t: Throwable) {
            CrashLog.record("widget openApp", t)
        }
    }

    companion object {
        const val ACTION_TOGGLE = "app.wallweb.vpn.WIDGET_TOGGLE"

        private val guardLock = Any()
        private var lastToggleMs: Long = 0
        private var lastToggleAction: String? = null

        @Volatile
        private var observerStarted = false
        private var observerJob: kotlinx.coroutines.Job? = null

        fun cancelObservers() {
            synchronized(guardLock) {
                observerJob?.cancel()
                observerJob = null
                observerStarted = false
                lastRenderKey = null
            }
        }

        /** Theme/language changed: repaint now. */
        fun refreshAllPublic(context: Context) {
            lastRenderKey = null
            refreshAll(context.applicationContext)
        }
        private var lastRenderKey: String? = null

        /**
         * Arm the state observer (widget pushes) and the
         * unexpected-disconnect alert watcher. Idempotent,
         * process-lifetime; both collectors only act on real
         * changes, so an idle widget costs no wakeups.
         */
        fun ensureObservers(context: Context) {
            Notifications.ensureDisconnectWatcher(context)
            if (observerStarted) return
            synchronized(guardLock) {
                if (observerStarted) return
                observerStarted = true
            }
            val app = context.applicationContext
            observerJob =
                CoroutineScope(SupervisorJob() + Dispatchers.Main).launch {
                launch { VpnState.info.collect { refreshIfChanged(app) } }
                VpnState.state.collect { refreshIfChanged(app) }
            }
        }

        private fun refreshIfChanged(context: Context) {
            val key = renderKey()
            if (key == lastRenderKey) return
            lastRenderKey = key
            refreshAll(context)
        }

        private fun refreshAll(context: Context) {
            try {
                val manager = AppWidgetManager.getInstance(context)
                val ids = manager.getAppWidgetIds(
                    ComponentName(context, WallWebWidgetProvider::class.java),
                )
                if (ids.isEmpty()) return
                val views = render(context)
                ids.forEach { manager.updateAppWidget(it, views) }
            } catch (_: Throwable) {
                // Launcher gone / widget removed mid-push: the
                // next onUpdate re-renders from live state.
            }
        }

        /** Everything the widget paints, in one dedupe key. */
        private fun renderKey(): String {
            val info = VpnState.info.value
            return listOf(
                VpnState.state.value.name,
                info.reconnecting,
                info.methodNameRes,
                info.attemptMethodRes,
                info.exitCountry,
                info.dnsOnly,
                info.dnsServiceName,
                info.pingMs,
                themeMode(),
            ).joinToString("|") + "|" +
                java.util.Locale.getDefault().toLanguageTag()
        }

        private fun themeMode(): String = try {
            Prefs.themeMode
        } catch (_: Throwable) {
            "system"
        }

        private fun render(context: Context): RemoteViews {
            val state = VpnState.state.value
            val info = VpnState.info.value
            val mode = themeMode()
            val systemNight = (context.resources.configuration.uiMode and
                Configuration.UI_MODE_NIGHT_MASK) ==
                Configuration.UI_MODE_NIGHT_YES
            val dark = mode == "dark" || mode == "amoled" ||
                (mode == "system" && systemNight)
            // Palette mirrors values/values-night colors.xml;
            // RemoteViews render in the launcher, so the app
            // theme does not reach them — pick explicitly so
            // forced light/dark/AMOLED all stay correct.
            val textColor = if (dark) 0xFFF5F2EC.toInt() else 0xFF1C1917.toInt()
            val dimColor = if (dark) 0xFFA79E92.toInt() else 0xFF6B6259.toInt()

            val views = RemoteViews(
                context.packageName,
                R.layout.widget_wallweb,
            )
            views.setInt(
                R.id.widget_root,
                "setBackgroundResource",
                when {
                    mode == "amoled" -> R.drawable.widget_bg_amoled
                    dark -> R.drawable.widget_bg_dark
                    else -> R.drawable.widget_bg_light
                },
            )
            views.setTextColor(R.id.widget_title, textColor)
            views.setTextColor(R.id.widget_status, textColor)
            views.setTextColor(R.id.widget_detail, dimColor)

            val statusRes = when {
                info.reconnecting -> R.string.ww_widget_reconnecting
                state == ConnectionState.CONNECTED ->
                    R.string.ww_widget_connected
                state == ConnectionState.CONNECTING ->
                    R.string.ww_widget_connecting
                else -> R.string.ww_widget_disconnected
            }
            views.setTextViewText(
                R.id.widget_status,
                context.getString(statusRes),
            )
            views.setImageViewResource(
                R.id.widget_dot,
                when {
                    info.reconnecting ||
                        state == ConnectionState.CONNECTING ->
                        R.drawable.widget_dot_connecting
                    state == ConnectionState.CONNECTED ->
                        R.drawable.widget_dot_connected
                    else -> R.drawable.widget_dot_disconnected
                },
            )

            // Detail: method • exit • fresh ping. Each part
            // only when actually known; hidden when empty.
            val parts = mutableListOf<String>()
            if (state != ConnectionState.DISCONNECTED) {
                val methodRes = info.methodNameRes
                    ?: info.attemptMethodRes
                when {
                    info.dnsOnly && info.dnsServiceName != null ->
                        parts += info.dnsServiceName
                    methodRes != null ->
                        parts += context.getString(methodRes)
                }
                info.exitCountry?.takeIf { it.isNotBlank() }
                    ?.let { parts += it }
                info.pingMs?.let { ping ->
                    parts += context.getString(
                        R.string.ww_widget_ping,
                        ping.toInt(),
                    )
                }
            }
            if (parts.isEmpty()) {
                views.setViewVisibility(R.id.widget_detail, View.GONE)
            } else {
                views.setViewVisibility(R.id.widget_detail, View.VISIBLE)
                views.setTextViewText(
                    R.id.widget_detail,
                    parts.joinToString(" • "),
                )
            }

            val buttonRes = when (state) {
                ConnectionState.CONNECTED -> R.string.ww_widget_disconnect
                ConnectionState.CONNECTING -> R.string.ww_widget_cancel
                ConnectionState.DISCONNECTED -> R.string.ww_widget_connect
            }
            views.setTextViewText(
                R.id.widget_button,
                context.getString(buttonRes),
            )
            views.setInt(
                R.id.widget_button,
                "setBackgroundResource",
                if (dark) {
                    R.drawable.widget_button_bg_dark
                } else {
                    R.drawable.widget_button_bg_light
                },
            )
            views.setTextColor(
                R.id.widget_button,
                if (dark) 0xFF1A0E00.toInt() else 0xFFFFFFFF.toInt(),
            )

            val open = PendingIntent.getActivity(
                context, 1,
                Intent(context, MainActivity::class.java).addFlags(
                    Intent.FLAG_ACTIVITY_NEW_TASK or
                        Intent.FLAG_ACTIVITY_CLEAR_TOP or
                        Intent.FLAG_ACTIVITY_SINGLE_TOP,
                ),
                PendingIntent.FLAG_IMMUTABLE or
                    PendingIntent.FLAG_UPDATE_CURRENT,
            )
            views.setOnClickPendingIntent(R.id.widget_root, open)
            views.setContentDescription(
                R.id.widget_root,
                context.getString(R.string.ww_widget_open) + ". " +
                    context.getString(statusRes),
            )
            val toggle = PendingIntent.getBroadcast(
                context, 2,
                Intent(context, WallWebWidgetProvider::class.java)
                    .setAction(ACTION_TOGGLE),
                PendingIntent.FLAG_IMMUTABLE or
                    PendingIntent.FLAG_UPDATE_CURRENT,
            )
            views.setOnClickPendingIntent(R.id.widget_button, toggle)
            views.setContentDescription(
                R.id.widget_button,
                context.getString(buttonRes),
            )
            return views
        }
    }
}
