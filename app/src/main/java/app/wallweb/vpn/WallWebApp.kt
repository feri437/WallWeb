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
        // Expire old IP/host caches (v0.7.23 M9), off main.
        Thread {
            app.wallweb.vpn.configs.IpInfoLookup
                .pruneExpired(this)
        }.apply { isDaemon = true; start() }
    }
}
