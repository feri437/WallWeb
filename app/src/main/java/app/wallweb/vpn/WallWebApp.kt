package app.wallweb.vpn

import android.app.Application

class WallWebApp : Application() {
    override fun onCreate() {
        super.onCreate()
        // First: record any crash to filesDir/crash.log (Settings → error log).
        // Code 126: no init step may brick launch —
        // a DiagLog class-init throw (bad regex)
        // crashed the app before any UI (Farham:
        // «کلا کرش میکنه وارد نمیشه»). Each step is
        // isolated; failures land in crash.log.
        runCatching { CrashLog.install(this) }
        runCatching { DiagLog.init(this) }
            .onFailure {
                runCatching {
                    CrashLog.record("DiagLog.init", it)
                }
            }
        runCatching { Prefs.init(this) }
        runCatching { Prefs.applyThemeMode() }
        // Unexpected-disconnect alert watcher (v1.0.12): armed at
        // process start so app-UI connects are covered too, not
        // only widget/shortcut connects.
        runCatching {
            Notifications.ensureDisconnectWatcher(this)
        }
        // Expire old IP/host caches (v0.7.23 M9), off main.
        Thread {
            runCatching {
                app.wallweb.vpn.configs.IpInfoLookup
                    .pruneExpired(this)
            }
        }.apply { isDaemon = true; start() }
    }
}
