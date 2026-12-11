package app.wallweb.vpn

import android.os.Bundle
import androidx.appcompat.app.AppCompatActivity
import androidx.fragment.app.Fragment
import app.wallweb.vpn.ui.ConfigsFragment
import app.wallweb.vpn.ui.DiagnosticsFragment
import app.wallweb.vpn.ui.HomeFragment
import app.wallweb.vpn.ui.LocationsFragment
import app.wallweb.vpn.ui.SettingsFragment
import com.google.android.material.bottomnavigation.BottomNavigationView

class MainActivity : AppCompatActivity() {

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)
        // Edge-to-edge (targetSdk 35 / Android 15): keep content clear
        // of status/navigation bars.
        val root = findViewById<android.view.View>(R.id.root_layout)
        androidx.core.view.ViewCompat.setOnApplyWindowInsetsListener(root) { v, insets ->
            val bars = insets.getInsets(
                androidx.core.view.WindowInsetsCompat.Type.systemBars(),
            )
            v.setPadding(bars.left, bars.top, bars.right, bars.bottom)
            insets
        }

        val nav = findViewById<BottomNavigationView>(R.id.bottom_nav)
        if (savedInstanceState == null) {
            show(HomeFragment())
        }
        nav.setOnItemSelectedListener { item ->
            when (item.itemId) {
                R.id.nav_home -> show(HomeFragment())
                R.id.nav_locations -> show(LocationsFragment())
                R.id.nav_configs -> show(ConfigsFragment())
                R.id.nav_settings -> show(SettingsFragment())
                else -> return@setOnItemSelectedListener false
            }
            true
        }
    }

    /** Switch to the Locations tab (used by the home location row). */
    fun openLocations() {
        findViewById<BottomNavigationView>(R.id.bottom_nav).selectedItemId = R.id.nav_locations
    }

    /** Open troubleshooting («عیب‌یابی») from Settings or Home error state. */
    fun openDiagnostics() {
        show(DiagnosticsFragment())
    }

    /** Back from troubleshooting to Settings. Direct show(): the nav
     *  item is already selected, so selectedItemId would only fire
     *  reselected and do nothing (audit UI-1). */
    fun openSettings() {
        findViewById<BottomNavigationView>(R.id.bottom_nav).selectedItemId =
            R.id.nav_settings
        show(SettingsFragment())
    }

    private fun show(fragment: Fragment) {
        supportFragmentManager.beginTransaction()
            .replace(R.id.fragment_container, fragment)
            .commit()
    }
}
