package app.wallweb.vpn

import android.app.Application

class WallWebApp : Application() {
    override fun onCreate() {
        super.onCreate()
        // First: record any crash to filesDir/crash.log (Settings → error log).
        CrashLog.install(this)
        DiagLog.init(this)
        Prefs.init(this)
        Prefs.applyThemeMode()
        // Unexpected-disconnect alert watcher (v1.0.12): armed at
        // process start so app-UI connects are covered too, not
        // only widget/shortcut connects.
        Notifications.ensureDisconnectWatcher(this)
        // Expire old IP/host caches (v0.7.23 M9), off main.
        Thread {
            app.wallweb.vpn.configs.IpInfoLookup
                .pruneExpired(this)
        }.apply { isDaemon = true; start() }
    }
}
