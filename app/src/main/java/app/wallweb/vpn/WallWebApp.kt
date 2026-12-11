package app.wallweb.vpn

import android.app.Application

class WallWebApp : Application() {
    override fun onCreate() {
        super.onCreate()
        Prefs.init(this)
    }
}
