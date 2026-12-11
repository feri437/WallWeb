package app.wallweb.vpn

import android.app.Application

class WallWebApp : Application() {
    override fun onCreate() {
        super.onCreate()
        // First: record any crash to filesDir/crash.log (Settings → error log).
        CrashLog.install(this)
        DiagLog.init(this)
        Prefs.init(this)
    }
}
