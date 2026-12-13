package app.wallweb.vpn

import android.content.Intent
import android.net.VpnService
import android.os.Bundle
import androidx.activity.OnBackPressedCallback
import androidx.appcompat.app.AppCompatActivity
import androidx.fragment.app.Fragment
import app.wallweb.vpn.ui.ConfigsFragment
import app.wallweb.vpn.ui.DiagnosticsFragment
import app.wallweb.vpn.ui.HomeFragment
import app.wallweb.vpn.ui.LocationsFragment
import app.wallweb.vpn.ui.SettingsFragment
import app.wallweb.vpn.vpn.WallWebVpnService
import com.google.android.material.bottomnavigation.BottomNavigationView

class MainActivity : AppCompatActivity() {

    /** Currently selected bottom-nav tab (diagnostics is not a tab). */
    private var currentTabId: Int = R.id.nav_home

    /** True while the diagnostics screen covers [currentTabId]. */
    private var showingDiagnostics = false

    /** Tab diagnostics was opened from; Back returns there. */
    private var diagnosticsOriginTabId: Int? = null

    /** Guards programmatic nav selection from re-entering the listener. */
    private var suppressNavListener = false

    /** Double-tap guard for fragment shows / picker opens:
     *  a rapid second tap on the same destination stacked a
     *  second replace transaction (or recreated Protocols
     *  and lost the pending picker). Distinct destinations
     *  are never blocked. */
    private var lastShowKey: String? = null
    private var lastShowMs: Long = 0
    private var lastPickerChain: Boolean? = null
    private var lastPickerMs: Long = 0

    /** Cached in onCreate: selectNavSilently runs on every
     *  tab switch and re-walked the view tree each time. */
    private var bottomNav: BottomNavigationView? = null

    // uiMode/locale/layoutDirection in configChanges
    // (v0.7.13): handle by recreating so theme/RTL apply
    // without losing the VPN session (service-owned).
    override fun onConfigurationChanged(
        newConfig: android.content.res.Configuration,
    ) {
        super.onConfigurationChanged(newConfig)
        recreate()
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        app.wallweb.vpn.dns.DnsHelperProcess.init(this)
        setContentView(R.layout.activity_main)
        // AMOLED (v1.0.7): pure-black window/root/nav;
        // cards keep the dark surface for separation.
        if (Prefs.themeMode == "amoled") {
            window.setBackgroundDrawable(
                android.graphics.drawable.ColorDrawable(
                    android.graphics.Color.BLACK,
                ),
            )
            findViewById<android.view.View>(R.id.root_layout)
                ?.setBackgroundColor(android.graphics.Color.BLACK)
            findViewById<android.view.View>(R.id.bottom_nav)
                ?.setBackgroundColor(android.graphics.Color.BLACK)
        }
        // Edge-to-edge (targetSdk 35 / Android 15): keep content clear
        // of status/navigation bars.
        val root = findViewById<android.view.View>(R.id.root_layout)
        androidx.core.view.ViewCompat.setOnApplyWindowInsetsListener(root) { v, insets ->
            val bars = insets.getInsets(
                androidx.core.view.WindowInsetsCompat.Type.systemBars(),
            )
            // BottomNavigationView applies its own
            // bottom inset; padding root too doubled it
            // and shrank Home (audit).
            v.setPadding(bars.left, bars.top, bars.right, 0)
            insets
        }

        if (savedInstanceState != null) {
            currentTabId = savedInstanceState.getInt(KEY_TAB, R.id.nav_home)
            showingDiagnostics =
                savedInstanceState.getBoolean(KEY_DIAGNOSTICS, false)
            diagnosticsOriginTabId =
                savedInstanceState.getInt(KEY_DIAG_ORIGIN, 0).takeIf { it != 0 }
        }

        val nav = findViewById<BottomNavigationView>(R.id.bottom_nav)
        bottomNav = nav
        nav.setOnItemSelectedListener { item ->
            if (suppressNavListener) return@setOnItemSelectedListener true
            if (!isTabId(item.itemId)) return@setOnItemSelectedListener false
            transitionTo(item.itemId)
            true
        }
        // Diagnostics keeps its origin tab highlighted, so
        // tapping that tab is a REselection (the selected
        // listener never fires): it must close diagnostics
        // back to the origin, not do nothing. Reselecting
        // the current tab outside diagnostics is a no-op
        // (scroll/state stay put).
        nav.setOnItemReselectedListener { item ->
            if (showingDiagnostics &&
                item.itemId ==
                (diagnosticsOriginTabId ?: currentTabId)
            ) {
                closeDiagnostics()
            }
        }
        // Sync the highlighted tab with restored state. Diagnostics has
        // no tab of its own: the origin tab stays highlighted, which is
        // also where Back returns to.
        selectNavSilently(
            if (showingDiagnostics) {
                diagnosticsOriginTabId ?: currentTabId
            } else {
                currentTabId
            },
        )
        if (savedInstanceState == null) {
            show(HomeFragment())
            // Launcher shortcut (Connect/Disconnect/Configs).
            // Only on a fresh create: on recreation the same
            // intent would re-fire the action unasked.
            handleShortcutIntent(intent)
        }
        // FragmentManager restores the visible fragment on recreation;
        // currentTabId/showingDiagnostics above keep nav + Back honest.

        // Back from diagnostics returns to the tab it was opened from
        // instead of exiting the app.
        onBackPressedDispatcher.addCallback(
            this,
            object : OnBackPressedCallback(true) {
                override fun handleOnBackPressed() {
                    if (showingDiagnostics) {
                        closeDiagnostics()
                    } else if (currentTabId != R.id.nav_home) {
                        // Back from Protocols/Configs/Settings
                        // returns Home; only Home exits.
                        transitionTo(R.id.nav_home)
                    } else {
                        isEnabled = false
                        onBackPressedDispatcher.onBackPressed()
                        isEnabled = true
                    }
                }
            },
        )

        // QS tile refresh is owned by WallWebVpnService
        // (alive for every transition, incl. with no
        // activity); a second collector here duplicated
        // every rebind request while the app was open
        // and kept collecting while stopped.
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        // singleTop: a shortcut tap while the app is open
        // arrives here, not in onCreate.
        handleShortcutIntent(intent)
    }

    /**
     * Static launcher shortcuts (res/xml/shortcuts.xml).
     * Connect goes through the same service action as the
     * tile/widget, only-if-disconnected so a double tap can
     * never restart a live session; without VPN consent it
     * just lands on Home, where the connect button runs the
     * consent flow. The extra is consumed so a later
     * recreation cannot replay it.
     */
    private fun handleShortcutIntent(intent: Intent?) {
        val action = intent?.getStringExtra(EXTRA_SHORTCUT) ?: return
        intent.removeExtra(EXTRA_SHORTCUT)
        when (action) {
            SHORTCUT_CONFIGS -> transitionTo(R.id.nav_configs)
            SHORTCUT_DISCONNECT, SHORTCUT_CONNECT -> {
                // Exported activity: any app can forge
                // this extra, static shortcuts cannot
                // authenticate the caller (audit P1).
                // Confirm in-app before connect/disconnect.
                transitionTo(R.id.nav_home)
                androidx.appcompat.app.AlertDialog.Builder(this)
                    .setMessage(
                        if (action == SHORTCUT_CONNECT) {
                            R.string.ww_shortcut_confirm_connect
                        } else {
                            R.string.ww_shortcut_confirm_disconnect
                        },
                    )
                    .setPositiveButton(android.R.string.ok) { _, _ ->
                        runShortcutAction(action)
                    }
                    .setNegativeButton(android.R.string.cancel, null)
                    .show()
            }
        }
    }

    private fun runShortcutAction(action: String) {
        when (action) {
            SHORTCUT_DISCONNECT -> {
                if (VpnState.state.value !=
                    ConnectionState.DISCONNECTED
                ) {
                    try {
                        startService(
                            Intent(this, WallWebVpnService::class.java)
                                .setAction(WallWebVpnService.ACTION_STOP),
                        )
                    } catch (_: Throwable) {
                    }
                }
                transitionTo(R.id.nav_home)
            }
            SHORTCUT_CONNECT -> {
                Notifications.ensureDisconnectWatcher(this)
                if (VpnState.state.value ==
                    ConnectionState.DISCONNECTED &&
                    VpnService.prepare(this) == null
                ) {
                    try {
                        val start = Intent(
                            this,
                            WallWebVpnService::class.java,
                        ).setAction(WallWebVpnService.ACTION_START)
                            .putExtra(
                                WallWebVpnService
                                    .EXTRA_ONLY_IF_DISCONNECTED,
                                true,
                            )
                        if (android.os.Build.VERSION.SDK_INT >=
                            android.os.Build.VERSION_CODES.O
                        ) {
                            startForegroundService(start)
                        } else {
                            startService(start)
                        }
                    } catch (_: Throwable) {
                        // Home below still offers Connect.
                    }
                }
                transitionTo(R.id.nav_home)
            }
        }
    }

    override fun onSaveInstanceState(outState: Bundle) {
        super.onSaveInstanceState(outState)
        outState.putInt(KEY_TAB, currentTabId)
        outState.putBoolean(KEY_DIAGNOSTICS, showingDiagnostics)
        outState.putInt(KEY_DIAG_ORIGIN, diagnosticsOriginTabId ?: 0)
    }

    /** Switch to the Locations tab (used by the home location row). */
    fun openLocations() = transitionTo(R.id.nav_locations)

    /** Switch Home (config/DNS connect started elsewhere:
     *  status, cancel and disconnect live there). */
    fun openHome() = transitionTo(R.id.nav_home)

    /** Explicit country-picker entry only (secondary
     *  affordance): the Home protocol row opens Protocols
     *  and never calls this, and a Protocols card tap
     *  selects only. Double-tap guarded: a rapid second
     *  call recreated Protocols and could lose/duplicate
     *  the pending picker. */
    fun openCountryPicker(chain: Boolean) {
        val now = android.os.SystemClock.elapsedRealtime()
        if (lastPickerChain == chain && now - lastPickerMs < 700) {
            return
        }
        lastPickerChain = chain
        lastPickerMs = now
        LocationsFragment.pendingPickerChain = chain
        if (!showingDiagnostics && currentTabId == R.id.nav_locations) {
            // Forced: the picker guard above already deduped
            // a double-tap; the show guard must not swallow
            // this recreate and leave a stale pending picker
            // to open unasked on the next Protocols visit.
            show(LocationsFragment(), force = true)
        } else {
            transitionTo(R.id.nav_locations)
        }
    }

    /** Open troubleshooting («عیب‌یابی») from Settings or Home error state. */
    fun openDiagnostics() {
        if (showingDiagnostics) return
        diagnosticsOriginTabId = currentTabId
        showingDiagnostics = true
        show(DiagnosticsFragment(), force = true)
    }

    /**
     * Back arrow on the diagnostics screen: return to the tab it was
     * opened from (Home error state -> Home, Settings -> Settings),
     * not always Settings. Outside diagnostics this just opens the
     * Settings tab. Guarded so a double call cannot stack two
     * fragment transactions (the old selectedItemId + show() pair
     * fired the nav listener AND a direct transaction).
     */
    fun openSettings(scrollToDns: Boolean = false) {
        if (scrollToDns) {
            SettingsFragment.pendingScrollToDns = true
        }
        if (showingDiagnostics && !scrollToDns) {
            closeDiagnostics()
        } else if (showingDiagnostics && scrollToDns) {
            // Caller wants the DNS section, not the
            // diagnostics origin: closing to the origin
            // left pendingScrollToDns set, so a later
            // plain Settings visit scrolled to DNS
            // unasked.
            showingDiagnostics = false
            diagnosticsOriginTabId = null
            currentTabId = R.id.nav_settings
            selectNavSilently(R.id.nav_settings)
            show(SettingsFragment())
        } else if (scrollToDns &&
            currentTabId == R.id.nav_settings
        ) {
            // Already there: recreate so the pending
            // scroll is consumed on arrival. Forced past
            // the double-tap show guard, or the pending
            // flag would survive to a later plain visit.
            show(SettingsFragment(), force = true)
        } else {
            transitionTo(R.id.nav_settings)
        }
    }

    /** Diagnostics back arrow: close to the origin tab.
     *  One-shot — a queued second tap must not fall
     *  through to openSettings and land on Settings. */
    fun closeDiagnosticsScreen() {
        if (showingDiagnostics) closeDiagnostics()
    }

    private fun closeDiagnostics() {
        val origin = diagnosticsOriginTabId ?: currentTabId
        showingDiagnostics = false
        diagnosticsOriginTabId = null
        // Force the transition even though currentTabId may already be
        // the origin: the diagnostics fragment is what is on screen.
        currentTabId = origin
        selectNavSilently(origin)
        show(fragmentFor(origin), force = true)
    }

    private fun transitionTo(tabId: Int) {
        if (showingDiagnostics &&
            tabId == (diagnosticsOriginTabId ?: currentTabId)
        ) {
            // Origin-tab reselection closes diagnostics.
            closeDiagnostics()
            return
        }
        if (!showingDiagnostics && currentTabId == tabId) {
            // Already there (incl. nav reselection): recreating the
            // fragment would lose its state for nothing.
            selectNavSilently(tabId)
            return
        }
        showingDiagnostics = false
        diagnosticsOriginTabId = null
        currentTabId = tabId
        selectNavSilently(tabId)
        show(fragmentFor(tabId), force = true)
    }

    private fun selectNavSilently(tabId: Int) {
        val nav = bottomNav
            ?: findViewById<BottomNavigationView>(R.id.bottom_nav)
                .also { bottomNav = it }
        if (nav.selectedItemId == tabId) return
        suppressNavListener = true
        try {
            nav.selectedItemId = tabId
        } finally {
            suppressNavListener = false
        }
    }

    private fun isTabId(itemId: Int): Boolean = itemId == R.id.nav_home ||
        itemId == R.id.nav_locations || itemId == R.id.nav_configs ||
        itemId == R.id.nav_settings

    private fun fragmentFor(tabId: Int): Fragment = when (tabId) {
        R.id.nav_locations -> LocationsFragment()
        R.id.nav_configs -> ConfigsFragment()
        R.id.nav_settings -> SettingsFragment()
        else -> HomeFragment()
    }

    private fun show(fragment: Fragment, force: Boolean = false) {
        // Double-tap guard: the same screen shown again
        // within 600 ms is a duplicate tap, not a new
        // navigation — recreating it would lose its state
        // (scroll, pending picker) for nothing. Intentional
        // same-screen recreates pass force = true.
        val key = fragment.javaClass.name
        val now = android.os.SystemClock.elapsedRealtime()
        if (!force && key == lastShowKey && now - lastShowMs < 600) {
            return
        }
        lastShowKey = key
        lastShowMs = now
        // Reordering lets FragmentManager run the outgoing
        // fragment's teardown and the incoming one's setup
        // in one optimized pass instead of interleaving
        // lifecycle steps (cheaper tab switch, same result:
        // no shared elements / back stack here).
        supportFragmentManager.beginTransaction()
            .setReorderingAllowed(true)
            .replace(R.id.fragment_container, fragment)
            .commit()
    }

    private companion object {
        const val KEY_TAB = "current_tab"
        const val KEY_DIAGNOSTICS = "showing_diagnostics"
        const val KEY_DIAG_ORIGIN = "diagnostics_origin"
        // Must match res/xml/shortcuts.xml extras/values.
        const val EXTRA_SHORTCUT = "ww_shortcut_action"
        const val SHORTCUT_CONNECT = "connect"
        const val SHORTCUT_DISCONNECT = "disconnect"
        const val SHORTCUT_CONFIGS = "configs"
    }
}
