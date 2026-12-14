package app.wallweb.vpn.ui

import android.os.Bundle
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.widget.Button
import android.widget.RadioGroup
import android.widget.TextView
import androidx.appcompat.app.AppCompatDelegate
import androidx.core.os.LocaleListCompat
import androidx.fragment.app.Fragment
import android.content.Intent
import android.net.Uri
import androidx.appcompat.app.AlertDialog
import androidx.lifecycle.lifecycleScope
import app.wallweb.vpn.CrashLog
import app.wallweb.vpn.NetworkIdentity
import app.wallweb.vpn.Prefs
import app.wallweb.vpn.SplitTunnel
import app.wallweb.vpn.R
import app.wallweb.vpn.ConnectionState
import app.wallweb.vpn.UpdateChecker
import app.wallweb.vpn.VpnState
import app.wallweb.vpn.dns.DnsPing
import app.wallweb.vpn.dns.DnsServices
import app.wallweb.vpn.engine.Candidates
import app.wallweb.vpn.vpn.WallWebVpnService
import android.app.Activity
import android.graphics.Typeface
import android.net.VpnService
import android.os.Build
import android.widget.LinearLayout
import android.widget.Toast
import androidx.activity.result.contract.ActivityResultContracts
import androidx.core.content.ContextCompat
import androidx.core.view.AccessibilityDelegateCompat
import androidx.core.view.ViewCompat
import androidx.core.view.accessibility.AccessibilityNodeInfoCompat
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.repeatOnLifecycle
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

class SettingsFragment : Fragment() {

    companion object {
        /** Set by the Protocols DNS card: land on the
         *  DNS section, not the top of Settings. */
        @Volatile var pendingScrollToDns: Boolean = false

        // DNS ping results survive tab switches (fragments
        // are replaced, not kept): the age label in the
        // list keeps an old result honest. Main-thread only.
        private val dnsPingResults = mutableMapOf<String, Long?>()
        private var dnsPingAtMs: Long = 0
        // Network the results were measured on: resolver
        // timings from Wi-Fi must not read as current on
        // mobile data (or the reverse).
        private var dnsPingNetworkKey: String? = null

        // DNS ping outlives the view (rotation / tab
        // switch mid-ping used to cancel it and let a
        // second ping start over the zombie first):
        // retained scope + single-flight flag, the
        // visible view registers for the completion.
        private val dnsPingScope =
            CoroutineScope(SupervisorJob() + Dispatchers.Main)
        private var dnsPingRunning = false
        private var dnsPingListener: (() -> Unit)? = null
        // Bumped by clear-memory: a ping already in
        // flight must not resurrect the DNS auto-pick
        // the user just cleared when it lands.
        private var dnsPingEpoch = 0

        // Installed version cannot change within a
        // process; getPackageInfo is a binder call paid
        // on every Settings entry. Null = not read yet
        // (a failed read stays uncached and retries).
        private var cachedInstalledVersion: String? = null

        // Scroll retained across tab switches (fragments
        // are replaced, not kept): leaving Settings and
        // coming back landed at the top every time.
        // Main-thread only. A pending DNS scroll wins
        // over the retained position on arrival.
        private var retainedScrollY: Int = 0
    }

    // Retained-scroll restore gate: the scroll listener
    // must not record the fresh view's initial 0 over
    // the retained position before the restore lands.
    private var scrollRestoreDone = false

    private var myDnsPingListener: (() -> Unit)? = null
    // Clear-memory (smart section) also clears the DNS
    // auto-pick; the DNS list must re-render or its
    // Auto row keeps naming the cleared resolver.
    private var renderDnsListAction: (() -> Unit)? = null

    // One dialog at a time, dismissed with the view:
    // untracked dialogs stacked on a rapid double-tap
    // and leaked/lost their window on rotation, and
    // their callbacks then ran against a dead fragment.
    private var activeDialog: AlertDialog? = null
    private var lastDnsTapMs: Long = 0

    private fun trackDialog(dialog: AlertDialog): AlertDialog {
        activeDialog = dialog
        dialog.setOnDismissListener {
            if (activeDialog === dialog) activeDialog = null
        }
        return dialog
    }

    private fun dialogShowing(): Boolean =
        activeDialog?.isShowing == true

    override fun onDestroyView() {
        if (scrollRestoreDone) {
            (view as? android.widget.ScrollView)?.let {
                retainedScrollY = it.scrollY
            }
        }
        activeDialog?.dismiss()
        SplitTunnelPicker.dismiss()
        activeDialog = null
        if (dnsPingListener === myDnsPingListener) {
            dnsPingListener = null
        }
        myDnsPingListener = null
        renderDnsListAction = null
        super.onDestroyView()
    }

    /** TalkBack role for clickable rows that are not Buttons. */
    private fun markAsButton(target: View) {
        ViewCompat.setAccessibilityDelegate(
            target,
            object : AccessibilityDelegateCompat() {
                override fun onInitializeAccessibilityNodeInfo(
                    host: View, info: AccessibilityNodeInfoCompat,
                ) {
                    super.onInitializeAccessibilityNodeInfo(host, info)
                    info.className = Button::class.java.name
                }
            },
        )
    }

    private fun collectTexts(root: View): List<String> {
        val out = mutableListOf<String>()
        fun walk(v: View) {
            if (v is TextView) {
                v.text?.toString()?.takeIf { it.isNotBlank() }
                    ?.let { out += it }
            }
            if (v is ViewGroup) {
                for (i in 0 until v.childCount) walk(v.getChildAt(i))
            }
        }
        walk(root)
        return out
    }

    /** One TalkBack stop per clickable row: the row carries
     *  title + description (+ current value), descendants
     *  leave the a11y tree instead of repeating the title. */
    private fun summarizeRow(row: ViewGroup) {
        row.contentDescription =
            collectTexts(row).joinToString(". ")
        for (i in 0 until row.childCount) {
            row.getChildAt(i).importantForAccessibility =
                View.IMPORTANT_FOR_ACCESSIBILITY_NO_HIDE_DESCENDANTS
        }
        markAsButton(row)
    }

    /** Mode/DNS changes only take effect on the next connect; say so
     *  instead of letting the tap look like a live switch. */
    private fun hintAppliesNextConnect() {
        if (VpnState.state.value == ConnectionState.DISCONNECTED) return
        context?.let {
            Toast.makeText(it, R.string.applies_next_connect, Toast.LENGTH_LONG)
                .show()
        }
    }

    /** Age of a historical ping, for honest labelling. */
    private fun pingAgeText(atMs: Long): String {
        if (atMs <= 0) return ""
        val minutes =
            (System.currentTimeMillis() - atMs).coerceAtLeast(0) / 60_000
        return when {
            minutes < 1 -> getString(R.string.method_status_age_now)
            minutes < 60 -> getString(
                R.string.method_status_age_minutes, minutes.toInt(),
            )
            minutes < 60 * 24 -> getString(
                R.string.method_status_age_hours,
                (minutes / 60).toInt(),
            )
            else -> getString(
                R.string.method_status_age_days,
                (minutes / (60 * 24)).toInt(),
            )
        }
    }

    private val dnsPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
        if (result.resultCode == Activity.RESULT_OK) {
            // Consent may return after a session started
            // another way (tile/notification): never send
            // START_DNS over a live tunnel.
            if (VpnState.state.value ==
                ConnectionState.DISCONNECTED
            ) {
                startDnsOnlyService()
            }
        } else if (VpnState.state.value ==
            ConnectionState.DISCONNECTED
        ) {
            context?.let {
                Toast.makeText(it, R.string.vpn_permission_denied, Toast.LENGTH_LONG).show()
            }
        }
    }

    override fun onCreateView(
        inflater: LayoutInflater, container: ViewGroup?, savedInstanceState: Bundle?,
    ): View = inflater.inflate(R.layout.fragment_settings, container, false)

    override fun onViewCreated(view: View, savedInstanceState: Bundle?) {
        super.onViewCreated(view, savedInstanceState)

        // Self-heal stored choices an older build / restore
        // may have left invalid: the checked cell/row must
        // be the value actually in effect, not a display
        // fallback over a different stored string.
        if (Prefs.themeMode !in setOf("system", "light", "dark", "amoled")) {
            Prefs.themeMode = "system"
        }
        if (Prefs.warpMode !in setOf("auto", "wg", "masque")) {
            Prefs.warpMode = "auto"
        }
        if (Prefs.torTransport !in
            setOf(
                "auto", "webtunnel", "obfs4", "snowflake",
                "meek_lite", "dnstt",
            )
        ) {
            Prefs.torTransport = "auto"
        }
        if (Prefs.splitTunnelMode !in
            setOf("all", "bypass", "only")
        ) {
            Prefs.splitTunnelMode = "all"
        }
        if (Prefs.dnsServiceId != DnsServices.AUTO_ID &&
            DnsServices.byId(Prefs.dnsServiceId) == null
        ) {
            Prefs.dnsServiceId = DnsServices.AUTO_ID
        }

        // Language: system default / فارسی (RTL) / English, persisted by AppCompat.
        val group = view.findViewById<RadioGroup>(R.id.language_group)
        val current = AppCompatDelegate.getApplicationLocales().toLanguageTags()
        group.check(
            when {
                current.startsWith("fa") -> R.id.lang_fa
                current.startsWith("en") -> R.id.lang_en
                else -> R.id.lang_system
            }
        )
        group.setOnCheckedChangeListener { _, checkedId ->
            val locales = when (checkedId) {
                R.id.lang_fa -> LocaleListCompat.forLanguageTags("fa")
                R.id.lang_en -> LocaleListCompat.forLanguageTags("en")
                else -> LocaleListCompat.getEmptyLocaleList()
            }
            AppCompatDelegate.setApplicationLocales(locales)
            app.wallweb.vpn.WallWebWidgetProvider.refreshAllPublic(requireContext())
        }

        // Theme: system / light / dark, persisted in Prefs and
        // applied app-wide (also at startup in WallWebApp).
        // check() runs before the listener is set, so restoring
        // the saved choice never re-applies/recreates.
        val themeGroup = view.findViewById<RadioGroup>(R.id.theme_group)
        themeGroup.check(
            when (Prefs.themeMode) {
                "light" -> R.id.theme_light
                "dark" -> R.id.theme_dark
                "amoled" -> R.id.theme_amoled
                else -> R.id.theme_system
            }
        )
        themeGroup.setOnCheckedChangeListener { _, checkedId ->
            val mode = when (checkedId) {
                R.id.theme_light -> "light"
                R.id.theme_dark -> "dark"
                R.id.theme_amoled -> "amoled"
                else -> "system"
            }
            if (Prefs.themeMode != mode) {
                Prefs.themeMode = mode
                Prefs.applyThemeMode()
                app.wallweb.vpn.WallWebWidgetProvider
                    .refreshAllPublic(requireContext())
            }
        }

        // Real installed version; never a stale hardcoded fallback
        // and never the literal "null" in the UI. (BuildConfig
        // generation is off in this project, so package info it is.)
        val installedVersion: String? =
            cachedInstalledVersion ?: try {
                requireContext().packageManager
                    .getPackageInfo(requireContext().packageName, 0)
                    .versionName?.takeIf { it.isNotBlank() }
                    ?.also { cachedInstalledVersion = it }
            } catch (e: Exception) {
                null
            }
        val version: String =
            installedVersion ?: getString(R.string.version_unknown)
        val installedCode: Long = try {
            requireContext().packageManager
                .getPackageInfo(requireContext().packageName, 0)
                .longVersionCode
        } catch (e: Exception) {
            0L
        }
        view.findViewById<com.google.android.material.switchmaterial.SwitchMaterial>(
            R.id.smart_routing_switch
        ).apply {
            isChecked = Prefs.smartRouting
            setOnCheckedChangeListener { _, checked ->
                Prefs.smartRouting = checked
                hintAppliesNextConnect()
            }
        }
        view.findViewById<com.google.android.material.switchmaterial.SwitchMaterial>(
            R.id.kill_switch_switch
        ).apply {
            isChecked = Prefs.killSwitch
            setOnCheckedChangeListener { _, checked ->
                Prefs.killSwitch = checked
                hintAppliesNextConnect()
            }
        }
        view.findViewById<com.google.android.material.switchmaterial.SwitchMaterial>(
            R.id.presence_switch
        ).apply {
            isChecked = Prefs.presenceEnabled()
            setOnCheckedChangeListener { _, checked ->
                Prefs.setPresenceEnabled(checked)
                if (checked) {
                    app.wallweb.vpn.Presence.resetBackoff()
                }
            }
        }
        view.findViewById<com.google.android.material.switchmaterial.SwitchMaterial>(
            R.id.byedpi_switch
        ).apply {
            isChecked = Prefs.byeDpiEnabled
            setOnCheckedChangeListener { _, checked ->
                Prefs.byeDpiEnabled = checked
                val relevant =
                    Prefs.selectedLocationId == "auto" &&
                        (Prefs.targetCountry == null ||
                            Prefs.targetCountry == "IR")
                val handled = relevant && context?.let { ctx ->
                    SwitchDispatch.switchNow(
                        ctx,
                        ctx.getString(R.string.method_byedpi),
                    )
                } == true
                if (!handled) hintAppliesNextConnect()
            }
        }

        view.findViewById<TextView>(R.id.about_text).text =
            getString(R.string.about_text, version)

        view.findViewById<View>(R.id.licenses_button).setOnClickListener {
            if (dialogShowing()) return@setOnClickListener
            // Scrollable + tappable source URLs: the plain
            // setMessage form showed ~2 KB of dead text with
            // links the user could neither tap nor copy.
            val ctx = requireContext()
            val textView = TextView(ctx).apply {
                setText(R.string.licenses_body)
                textSize = 13f
                setTextColor(ContextCompat.getColor(ctx, R.color.ww_text))
                setLineSpacing(0f, 1.2f)
                autoLinkMask = android.text.util.Linkify.WEB_URLS
                movementMethod =
                    android.text.method.LinkMovementMethod.getInstance()
                val pad = (16 * resources.displayMetrics.density).toInt()
                setPaddingRelative(pad, pad, pad, pad)
            }
            val scroll = android.widget.ScrollView(ctx).apply {
                addView(textView)
            }
            trackDialog(
                AlertDialog.Builder(ctx)
                    .setTitle(R.string.settings_licenses)
                    .setView(scroll)
                    .setPositiveButton(android.R.string.ok, null)
                    .show(),
            )
        }

        view.findViewById<View>(R.id.error_log_button).setOnClickListener {
            showErrorLog()
        }

        view.findViewById<View>(R.id.diagnostics_button).setOnClickListener {
            (activity as? app.wallweb.vpn.MainActivity)?.openDiagnostics()
        }

        // Tor PT choice (v0.7.25): preferred transport first,
        // others stay as fallback; smart note is honest. The
        // row's value line always names the current choice.
        // Rank-4 order: WebTunnel -> obfs4 -> Snowflake
        // (calm) -> meek -> dnstt.
        val torOptions = listOf(
            "auto" to getString(R.string.tor_transport_auto),
            "webtunnel" to "WebTunnel",
            "obfs4" to "obfs4",
            "snowflake" to "Snowflake",
            "meek_lite" to "meek",
            "dnstt" to "dnstt",
        )
        val torValue = view.findViewById<TextView>(R.id.tor_transport_value)
        fun renderTorValue() {
            torValue.text = torOptions.firstOrNull {
                it.first == Prefs.torTransport
            }?.second ?: torOptions.first().second
            // Row summary carries the current value too.
            summarizeRow(
                view.findViewById(R.id.tor_transport_button),
            )
        }
        renderTorValue()
        view.findViewById<View>(R.id.tor_transport_button)
            .setOnClickListener {
                if (dialogShowing()) return@setOnClickListener
                val options = torOptions
                val current = options.indexOfFirst {
                    it.first == Prefs.torTransport
                }.coerceAtLeast(0)
                trackDialog(
                    AlertDialog.Builder(requireContext())
                    .setTitle(R.string.tor_transport)
                    .setSingleChoiceItems(
                        options.map { it.second }.toTypedArray(),
                        current,
                    ) { dialog, which ->
                        if (Prefs.torTransport != options[which].first) {
                            Prefs.torTransport = options[which].first
                            renderTorValue()
                            val handled =
                                Prefs.selectedLocationId == "tor" &&
                                    context?.let { ctx ->
                                        SwitchDispatch.switchNow(
                                            ctx, options[which].second,
                                        )
                                    } == true
                            if (!handled) {
                                hintAppliesNextConnect()
                            }
                        }
                        dialog.dismiss()
                    }
                    .setNegativeButton(android.R.string.cancel, null)
                    .show(),
                )
            }

        view.findViewById<View>(R.id.always_on_button).setOnClickListener {
            try {
                startActivity(Intent("android.net.vpn.SETTINGS"))
            } catch (_: Throwable) {
                try {
                    startActivity(Intent(android.provider.Settings.ACTION_VPN_SETTINGS))
                } catch (_: Throwable) {
                    Toast.makeText(
                        requireContext(), R.string.action_failed,
                        Toast.LENGTH_LONG,
                    ).show()
                }
            }
        }

        // Connection mode: Auto / WireGuard / MASQUE (Aether --wg / --masque).
        val modeGroup = view.findViewById<RadioGroup>(R.id.mode_group)
        modeGroup.check(
            when (Prefs.warpMode) {
                "wg" -> R.id.mode_wg
                "masque" -> R.id.mode_masque
                else -> R.id.mode_auto
            }
        )
        modeGroup.setOnCheckedChangeListener { _, checkedId ->
            val newMode = when (checkedId) {
                R.id.mode_wg -> "wg"
                R.id.mode_masque -> "masque"
                else -> "auto"
            }
            if (Prefs.warpMode == newMode) {
                return@setOnCheckedChangeListener
            }
            Prefs.warpMode = newMode
            // Instant switch where the carrier mode
            // actually drives the ladder.
            val relevant = Prefs.selectedLocationId in
                listOf("auto", "warp", "foreign")
            val handled = relevant && context?.let { ctx ->
                SwitchDispatch.switchNow(
                    ctx, ctx.getString(R.string.loc_warp),
                )
            } == true
            if (!handled) hintAppliesNextConnect()
        }

        setupSplitSection(view)
        setupSmartSection(view)
        setupDnsSection(view)
        // Retain scroll across tab switches: record live
        // (replace-transaction order does not guarantee
        // onDestroyView runs before the next onViewCreated).
        val scroller = view as? android.widget.ScrollView
        scroller?.setOnScrollChangeListener {
                _: View, _: Int, scrollY: Int, _: Int, _: Int ->
            if (scrollRestoreDone) {
                retainedScrollY = scrollY
            }
        }
        if (pendingScrollToDns) {
            // Explicit DNS landing wins over retained scroll.
            pendingScrollToDns = false
            view.post {
                scrollRestoreDone = true
                if (!isAdded) return@post
                val target = view.findViewById<View>(
                    R.id.dns_only_button,
                )
                target.requestRectangleOnScreen(
                    android.graphics.Rect(
                        0, 0, target.width, target.height,
                    ),
                    true,
                )
                scroller?.let { retainedScrollY = it.scrollY }
            }
        } else if (scroller != null) {
            val restoreY = retainedScrollY
            scroller.post {
                if (isAdded && restoreY > 0) {
                    scroller.scrollTo(0, restoreY)
                }
                scrollRestoreDone = true
                if (isAdded) {
                    retainedScrollY = scroller.scrollY
                }
            }
        } else {
            scrollRestoreDone = true
        }

        // Whole switch row toggles (the switch alone is a small
        // target); tapping the switch itself still works as
        // before and does not double-toggle (child consumes it).
        for (id in listOf(
            R.id.smart_routing_switch, R.id.kill_switch_switch,
            R.id.presence_switch, R.id.byedpi_switch,
            R.id.ask_after_test_switch,
            R.id.smart_auto_switch_switch, R.id.smart_network_switch,
            R.id.battery_aware_switch, R.id.battery_profile_switch,
        )) {
            val sw = view.findViewById<
                com.google.android.material.switchmaterial.SwitchMaterial>(id)
            (sw.parent as? ViewGroup)?.apply {
                // Same ripple feedback as the action rows;
                // the row itself stays out of the a11y tree
                // (unlabeled duplicate of the switch). One
                // stop total: the switch, labelled with
                // title + description; the visible texts
                // no longer repeat as separate stops.
                setBackgroundResource(R.drawable.bg_settings_action_row)
                importantForAccessibility =
                    View.IMPORTANT_FOR_ACCESSIBILITY_NO
                isFocusable = false
                sw.contentDescription =
                    collectTexts(this).joinToString(". ")
                for (i in 0 until childCount) {
                    val child = getChildAt(i)
                    if (child !== sw) {
                        child.importantForAccessibility =
                            View.IMPORTANT_FOR_ACCESSIBILITY_NO_HIDE_DESCENDANTS
                    }
                }
                setOnClickListener { sw.isChecked = !sw.isChecked }
            }
        }

        // Action rows: one TalkBack stop each (title +
        // description), not row + title + description.
        for (id in listOf(
            R.id.always_on_button, R.id.diagnostics_button,
            R.id.error_log_button, R.id.licenses_button,
        )) {
            summarizeRow(view.findViewById(id))
        }

        // Background survival (v1.0.21, Mirrly idea):
        // Xiaomi/MIUI kills background apps hard; lean
        // deep links, no nagging. Battery list first
        // (no extra permission), app details fallback.
        view.findViewById<Button>(
            R.id.background_battery_button,
        ).setOnClickListener {
            val ctx = context ?: return@setOnClickListener
            val intents = listOf(
                Intent(
                    android.provider.Settings
                        .ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS,
                ),
                Intent(
                    android.provider.Settings
                        .ACTION_APPLICATION_DETAILS_SETTINGS,
                    Uri.parse("package:" + ctx.packageName),
                ),
            )
            for (intent in intents) {
                try {
                    startActivity(intent)
                    return@setOnClickListener
                } catch (_: Throwable) {
                }
            }
            Toast.makeText(
                ctx, R.string.action_failed,
                Toast.LENGTH_SHORT,
            ).show()
        }
        view.findViewById<Button>(
            R.id.background_autostart_button,
        ).setOnClickListener {
            val ctx = context ?: return@setOnClickListener
            val intents = listOf(
                Intent().setComponent(
                    android.content.ComponentName(
                        "com.miui.securitycenter",
                        "com.miui.permcenter.autostart" +
                            ".AutoStartManagementActivity",
                    ),
                ),
                Intent(
                    android.provider.Settings
                        .ACTION_APPLICATION_DETAILS_SETTINGS,
                    Uri.parse("package:" + ctx.packageName),
                ),
            )
            for (intent in intents) {
                try {
                    startActivity(intent)
                    return@setOnClickListener
                } catch (_: Throwable) {
                }
            }
            Toast.makeText(
                ctx, R.string.action_failed,
                Toast.LENGTH_SHORT,
            ).show()
        }

        // Update check against GitHub Releases.
        view.findViewById<TextView>(R.id.current_version).text =
            getString(R.string.current_version, version)
        val updateStatus = view.findViewById<TextView>(R.id.update_status)
        val checkButton = view.findViewById<Button>(R.id.check_update_button)
        checkButton.setOnClickListener {
            if (installedVersion == null) {
                // Comparing releases against "unknown" (0)
                // would offer an "update" to the version
                // already installed.
                updateStatus.visibility = View.VISIBLE
                updateStatus.setText(R.string.update_failed)
                return@setOnClickListener
            }
            checkButton.isEnabled = false
            updateStatus.visibility = View.VISIBLE
            updateStatus.setText(R.string.checking_update)
            viewLifecycleOwner.lifecycleScope.launch {
              try {
                // 1.0 -> 1.0 updates differ only by
                // versionCode: show it, or "new version
                // 1.0" over an installed 1.0 reads as a
                // broken checker.
                fun versionLabel(name: String, code: Long?): String =
                    if (code != null && code > 0) {
                        "$name ($code)"
                    } else {
                        name
                    }
                when (val result = UpdateChecker.check(version, installedCode)) {
                    is UpdateChecker.Result.UpToDate -> {
                        // Name both versions: a manually
                        // installed build newer than the
                        // latest published release otherwise
                        // reads as a broken checker.
                        updateStatus.text = getString(
                            R.string.up_to_date,
                            versionLabel(
                                result.currentVersion,
                                installedCode,
                            ),
                            versionLabel(
                                result.latestPublished,
                                result.latestCode,
                            ),
                        )
                    }
                    is UpdateChecker.Result.UpdateAvailable -> {
                        val latestLabel = versionLabel(
                            result.latestVersion,
                            result.latestCode,
                        )
                        updateStatus.text =
                            getString(R.string.update_available, latestLabel)
                        // Inbox record (deduped by version):
                        // the bell badge reminds later even
                        // if this dialog is dismissed. A
                        // system notification on top of the
                        // manual-check dialog stays pure
                        // duplication and is not posted.
                        try {
                            Prefs.inboxAdd(
                                // Code in the key: 1.0 ->
                                // 1.0 updates share the
                                // version name, and a
                                // name-only key deduped
                                // the newer one away
                                // (audit 125).
                                "update:" +
                                    result.latestVersion +
                                    ":" +
                                    (result.latestCode ?: 0),
                                getString(
                                    R.string.inbox_update_title,
                                ),
                                getString(
                                    R.string.inbox_update_body,
                                    latestLabel,
                                ),
                            )
                        } catch (_: Throwable) {
                        }
                        val url = result.downloadUrl
                            ?: result.releaseUrl
                            ?: ("https://github.com/" +
                                app.wallweb.vpn.Config.GITHUB_REPO +
                                "/releases")
                        if (isAdded && !dialogShowing() &&
                            activity?.isFinishing != true
                        ) {
                            trackDialog(
                                AlertDialog.Builder(requireContext())
                                .setTitle(R.string.settings_update)
                                .setMessage(
                                    getString(R.string.update_available, latestLabel)
                                )
                                .setPositiveButton(R.string.update_download) { _, _ ->
                                    if (result.downloadUrl == null) {
                                        // No APK asset to verify:
                                        // open the release page
                                        // instead of dead-ending.
                                        try {
                                            startActivity(
                                                Intent(
                                                    Intent.ACTION_VIEW,
                                                    Uri.parse(url),
                                                ),
                                            )
                                        } catch (_: Throwable) {
                                            updateStatus.setText(
                                                R.string.update_failed,
                                            )
                                        }
                                        return@setPositiveButton
                                    }
                                    // Verify first (v1.0.21):
                                    // SHA-256 + signing-cert
                                    // continuity in-app; a
                                    // mismatch blocks the
                                    // download honestly.
                                    updateStatus.visibility =
                                        View.VISIBLE
                                    updateStatus.setText(
                                        R.string.update_verifying,
                                    )
                                    viewLifecycleOwner
                                        .lifecycleScope.launch {
                                        val ctx = context
                                            ?: return@launch
                                        when (UpdateChecker
                                            .downloadAndVerify(
                                                ctx, result,
                                            )) {
                                            is UpdateChecker
                                                .VerifyResult
                                                .Verified -> {
                                                updateStatus.setText(
                                                    R.string
                                                        .update_verified,
                                                )
                                                try {
                                                    startActivity(
                                                        Intent(
                                                            Intent.ACTION_VIEW,
                                                            Uri.parse(url),
                                                        ),
                                                    )
                                                } catch (t: Throwable) {
                                                    CrashLog.record(
                                                        "update ACTION_VIEW",
                                                        t,
                                                    )
                                                    Toast.makeText(
                                                        ctx,
                                                        R.string.update_failed,
                                                        Toast.LENGTH_LONG,
                                                    ).show()
                                                }
                                            }
                                            is UpdateChecker
                                                .VerifyResult
                                                .Failed -> {
                                                updateStatus.setText(
                                                    R.string
                                                        .update_verify_failed,
                                                )
                                            }
                                        }
                                    }
                                }
                                .setNegativeButton(android.R.string.cancel, null)
                                .show(),
                            )
                        }
                    }
                    is UpdateChecker.Result.Failed -> {
                        app.wallweb.vpn.DiagLog.log(
                            "update check failed",
                            app.wallweb.vpn.ErrorCodes.tag(
                                app.wallweb.vpn.ErrorCodes
                                    .UPDATE_FAILED,
                            ) + " reason=" + result.reason,
                        )
                        updateStatus.setText(R.string.update_failed)
                    }
                }
              } catch (e: kotlinx.coroutines.CancellationException) {
                throw e
              } catch (t: Throwable) {
                CrashLog.record("update check", t)
                updateStatus.setText(R.string.update_failed)
              } finally {
                checkButton.isEnabled = true
              }
            }
        }
    }

    // ------------------------------------------------------------- split tunneling

    private fun setupSplitSection(view: View) {
        val group = view.findViewById<RadioGroup>(R.id.split_group)
        val summary = view.findViewById<TextView>(R.id.split_summary)
        val chooseRow = view.findViewById<ViewGroup>(
            R.id.split_choose_button,
        )
        val chooseValue = view.findViewById<TextView>(
            R.id.split_choose_value,
        )

        fun render() {
            val config = SplitTunnel.fromPrefs()
            val picked = config.pickedApps.size
            summary.text = when (config.mode) {
                SplitTunnel.Mode.ALL ->
                    getString(R.string.settings_split_summary_all)
                SplitTunnel.Mode.BYPASS -> if (picked == 0) {
                    getString(R.string.settings_split_summary_empty)
                } else {
                    getString(
                        R.string.settings_split_summary_bypass,
                        picked,
                    )
                }
                SplitTunnel.Mode.ONLY -> if (picked == 0) {
                    getString(R.string.settings_split_summary_empty)
                } else {
                    getString(
                        R.string.settings_split_summary_only,
                        picked,
                    )
                }
            }
            chooseValue.text = if (
                config.mode == SplitTunnel.Mode.ALL
            ) {
                getString(R.string.settings_split_all)
            } else {
                getString(
                    R.string.settings_split_picked_count, picked,
                )
            }
            // Nothing to pick in ALL mode: the row says so
            // by dimming instead of opening an empty list.
            val pickable =
                config.mode != SplitTunnel.Mode.ALL
            chooseRow.isEnabled = pickable
            chooseRow.alpha = if (pickable) 1f else 0.45f
            summarizeRow(chooseRow)
        }

        fun openPicker() {
            if (SplitTunnel.fromPrefs().mode ==
                SplitTunnel.Mode.ALL
            ) {
                return
            }
            var changed = false
            SplitTunnelPicker.show(
                requireContext(),
                viewLifecycleOwner.lifecycleScope,
                onChanged = {
                    changed = true
                    render()
                },
                // One next-connect hint on close, not a
                // toast per toggle behind the dialog.
                onDismiss = {
                    if (changed) hintAppliesNextConnect()
                },
            )
        }

        group.check(
            when (Prefs.splitTunnelMode) {
                "bypass" -> R.id.split_bypass
                "only" -> R.id.split_only
                else -> R.id.split_all
            },
        )
        group.setOnCheckedChangeListener { _, checkedId ->
            val mode = when (checkedId) {
                R.id.split_bypass -> "bypass"
                R.id.split_only -> "only"
                else -> "all"
            }
            if (Prefs.splitTunnelMode == mode) {
                return@setOnCheckedChangeListener
            }
            Prefs.splitTunnelMode = mode
            render()
            hintAppliesNextConnect()
            // A fresh bypass/only mode with no picks does
            // nothing yet (summary says so); go straight
            // to picking instead of leaving a dead mode.
            if (mode != "all" &&
                SplitTunnel.fromPrefs().pickedApps.isEmpty()
            ) {
                openPicker()
            }
        }
        chooseRow.setOnClickListener { openPicker() }
        render()
    }

    // ------------------------------------------------------------- smart section

    private fun setupSmartSection(view: View) {
        // Profiles: three presets over existing keys
        // (Prefs.applyProfile). The checked chip is
        // DERIVED from the live keys, so a manual change
        // below honestly unselects it. Applying refreshes
        // every control the preset touched; the guard
        // keeps those programmatic refreshes from
        // re-entering the profile listener / hinting
        // once per switch.
        var applyingProfile = false
        val profileGroup =
            view.findViewById<RadioGroup>(R.id.profile_group)
        fun renderProfile() {
            val id = when (Prefs.activeProfile()) {
                "fast" -> R.id.profile_fast
                "battery" -> R.id.profile_battery
                "ask" -> R.id.profile_ask
                else -> -1
            }
            applyingProfile = true
            try {
                if (id == -1) {
                    profileGroup.clearCheck()
                } else if (profileGroup.checkedRadioButtonId != id) {
                    profileGroup.check(id)
                }
            } finally {
                applyingProfile = false
            }
        }
        fun refreshProfileControls() {
            applyingProfile = true
            try {
                view.findViewById<
                    com.google.android.material.switchmaterial
                        .SwitchMaterial>(
                    R.id.ask_after_test_switch,
                ).isChecked = Prefs.askAfterTest
                view.findViewById<
                    com.google.android.material.switchmaterial
                        .SwitchMaterial>(
                    R.id.smart_auto_switch_switch,
                ).isChecked = Prefs.smartAutoSwitch
                view.findViewById<
                    com.google.android.material.switchmaterial
                        .SwitchMaterial>(
                    R.id.smart_network_switch,
                ).isChecked = Prefs.smartNetworkReconnect
                view.findViewById<
                    com.google.android.material.switchmaterial
                        .SwitchMaterial>(
                    R.id.battery_aware_switch,
                ).isChecked = Prefs.batteryAware
                view.findViewById<
                    com.google.android.material.switchmaterial
                        .SwitchMaterial>(
                    R.id.battery_profile_switch,
                ).isChecked = Prefs.batteryProfile
                // Mode listener early-returns on the
                // already-stored value, so this only
                // repaints the segment.
                view.findViewById<RadioGroup>(R.id.mode_group)
                    .check(
                        when (Prefs.warpMode) {
                            "wg" -> R.id.mode_wg
                            "masque" -> R.id.mode_masque
                            else -> R.id.mode_auto
                        },
                    )
            } finally {
                applyingProfile = false
            }
        }
        profileGroup.setOnCheckedChangeListener { _, checkedId ->
            if (applyingProfile) return@setOnCheckedChangeListener
            val profile = when (checkedId) {
                R.id.profile_fast -> "fast"
                R.id.profile_battery -> "battery"
                R.id.profile_ask -> "ask"
                else -> return@setOnCheckedChangeListener
            }
            if (Prefs.applyProfile(profile)) {
                refreshProfileControls()
                renderProfile()
                // Location/carrier/ask apply on the next
                // connect; battery cadence is read live
                // by the monitor. One honest hint.
                hintAppliesNextConnect()
            }
        }
        renderProfile()

        view.findViewById<com.google.android.material.switchmaterial.SwitchMaterial>(
            R.id.ask_after_test_switch
        ).apply {
            isChecked = Prefs.askAfterTest
            setOnCheckedChangeListener { _, checked ->
                Prefs.askAfterTest = checked
                if (!applyingProfile) {
                    renderProfile()
                    hintAppliesNextConnect()
                }
            }
        }
        view.findViewById<com.google.android.material.switchmaterial.SwitchMaterial>(
            R.id.smart_auto_switch_switch
        ).apply {
            isChecked = Prefs.smartAutoSwitch
            setOnCheckedChangeListener { _, checked ->
                Prefs.smartAutoSwitch = checked
                if (!applyingProfile) renderProfile()
            }
        }
        view.findViewById<com.google.android.material.switchmaterial.SwitchMaterial>(
            R.id.smart_network_switch
        ).apply {
            isChecked = Prefs.smartNetworkReconnect
            setOnCheckedChangeListener { _, checked ->
                Prefs.smartNetworkReconnect = checked
                if (!applyingProfile) renderProfile()
            }
        }
        view.findViewById<com.google.android.material.switchmaterial.SwitchMaterial>(
            R.id.battery_aware_switch
        ).apply {
            isChecked = Prefs.batteryAware
            setOnCheckedChangeListener { _, checked ->
                Prefs.batteryAware = checked
                if (!applyingProfile) renderProfile()
            }
        }
        view.findViewById<com.google.android.material.switchmaterial.SwitchMaterial>(
            R.id.battery_profile_switch
        ).apply {
            isChecked = Prefs.batteryProfile
            setOnCheckedChangeListener { _, checked ->
                Prefs.batteryProfile = checked
                // No next-connect hint: the monitor reads
                // the toggle every cycle, live.
                if (!applyingProfile) renderProfile()
            }
        }
        setupHistorySection(view)

        val memoryText = view.findViewById<TextView>(R.id.memory_list_text)
        val clearMemoryButton =
            view.findViewById<Button>(R.id.clear_memory_button)
        fun renderMemory() {
            val best = Prefs.bestByNetwork()
            // Nothing learned yet: clearing is a dead
            // confirm dialog, so the button says so.
            clearMemoryButton.isEnabled =
                Prefs.hasLearningMemory()
            memoryText.text = if (best.isEmpty()) {
                getString(R.string.settings_memory_empty)
            } else {
                // Most recent first; cap the inset so a long
                // network history cannot stretch Settings
                // into an endless list.
                best.take(8).joinToString("\n") { entry ->
                    val methodRes = when (entry.record.candidateId) {
                        "byedpi" -> R.string.method_byedpi
                        else -> Candidates.byId(entry.record.candidateId)?.plainNameRes
                    }
                    (if (entry.record.pingMs in 1..600_000) {
                        getString(
                            R.string.settings_memory_line,
                            entry.record.networkLabel,
                            methodRes?.let { getString(it) }
                                ?: entry.record.candidateId,
                            entry.record.pingMs.toInt(),
                            (entry.record.connectDurationMs / 1000)
                                .toInt(),
                            entry.successes,
                        )
                    } else {
                        getString(
                            R.string.settings_memory_line_no_ping,
                            entry.record.networkLabel,
                            methodRes?.let { getString(it) }
                                ?: entry.record.candidateId,
                            (entry.record.connectDurationMs / 1000)
                                .toInt(),
                            entry.successes,
                        )
                    }) + " • " + pingAgeText(entry.record.atMs)
                } + if (best.size > 8) "\n…" else ""
            }
        }
        renderMemory()
        // Live sync: a connect/failover completing while
        // Settings is open (tile, notification, smart
        // switch) records success/failure under this
        // list; rendered once it stayed stale until a
        // tab switch. Keyed so 1/s stats emissions do
        // not re-render.
        viewLifecycleOwner.lifecycleScope.launch {
            viewLifecycleOwner.repeatOnLifecycle(
                Lifecycle.State.STARTED,
            ) {
                var lastKey: String? = null
                launch {
                    VpnState.state.collect {
                        val info = VpnState.info.value
                        val key = listOf(
                            it.name,
                            info.methodNameRes.toString(),
                            info.connectedSinceMs.toString(),
                            info.exitCountry.orEmpty(),
                        ).joinToString("|")
                        if (key != lastKey) {
                            lastKey = key
                            renderMemory()
                        }
                    }
                }
                VpnState.info.collect { info ->
                    val key = listOf(
                        VpnState.state.value.name,
                        info.methodNameRes.toString(),
                        info.connectedSinceMs.toString(),
                        info.exitCountry.orEmpty(),
                    ).joinToString("|")
                    if (key != lastKey) {
                        lastKey = key
                        renderMemory()
                    }
                }
            }
        }
        clearMemoryButton.setOnClickListener {
            if (dialogShowing()) return@setOnClickListener
            val ctx = context ?: return@setOnClickListener
            trackDialog(
                AlertDialog.Builder(ctx)
                    .setTitle(R.string.settings_clear_memory)
                    .setMessage(
                        R.string.settings_clear_memory_confirm,
                    )
                    .setPositiveButton(
                        R.string.error_log_clear,
                    ) { _, _ ->
                        dnsPingEpoch++
                        Prefs.clearConnectionMemory()
                        if (isAdded) {
                            renderMemory()
                            renderDnsListAction?.invoke()
                        }
                        Toast.makeText(
                            ctx,
                            R.string.settings_memory_cleared,
                            Toast.LENGTH_SHORT,
                        ).show()
                    }
                    .setNegativeButton(
                        android.R.string.cancel, null,
                    )
                    .show(),
            )
        }
    }

    // ------------------------------------------------------------- history + data

    private fun formatBytes(bytes: Long): String {
        val value = bytes.coerceAtLeast(0).toDouble()
        val units = listOf("B", "KB", "MB", "GB", "TB")
        var scaled = value
        var unit = 0
        while (scaled >= 1024 && unit < units.lastIndex) {
            scaled /= 1024
            unit++
        }
        return if (unit == 0) {
            "${bytes.coerceAtLeast(0)} B"
        } else {
            String.format(
                java.util.Locale.US, "%.1f %s", scaled,
                units[unit],
            )
        }
    }

    private fun formatDuration(durationMs: Long): String {
        val totalSec = (durationMs.coerceAtLeast(0) / 1000)
        val h = totalSec / 3600
        val m = (totalSec % 3600) / 60
        val s = totalSec % 60
        return if (h > 0) {
            String.format(
                java.util.Locale.US, "%d:%02d:%02d", h, m, s,
            )
        } else {
            String.format(java.util.Locale.US, "%d:%02d", m, s)
        }
    }

    private fun setupHistorySection(view: View) {
        val dataText =
            view.findViewById<TextView>(R.id.data_usage_text)
        val listText =
            view.findViewById<TextView>(R.id.history_list_text)
        val clearButton =
            view.findViewById<Button>(R.id.history_clear_button)
        fun render() {
            val usage = Prefs.dataUsage()
            dataText.text = getString(
                R.string.ww_data_today,
                formatBytes(usage.todayUp + usage.todayDown),
                formatBytes(usage.todayDown),
                formatBytes(usage.todayUp),
            ) + "\n" + getString(
                R.string.ww_data_total,
                formatBytes(usage.totalUp + usage.totalDown),
                formatBytes(usage.totalDown),
                formatBytes(usage.totalUp),
            )
            val history = Prefs.sessionHistory()
            clearButton.isEnabled = history.isNotEmpty()
            listText.text = if (history.isEmpty()) {
                getString(R.string.ww_hist_empty)
            } else {
                val locale = resources.configuration
                    .locales[0] ?: java.util.Locale.getDefault()
                val dateFormat = java.text.SimpleDateFormat(
                    "MM-dd HH:mm", locale,
                )
                // Newest first, recent 10 of the stored 50.
                history.asReversed().take(10)
                    .joinToString("\n") { record ->
                        val methodRes = when (record.methodId) {
                            "byedpi" -> R.string.method_byedpi
                            else -> Candidates
                                .byId(record.methodId)
                                ?.plainNameRes
                        }
                        val method = methodRes
                            ?.let { getString(it) }
                            ?: record.methodId
                        val country = record.exitCountry
                            ?.let {
                                app.wallweb.vpn.CountryNames
                                    .shortName(it, locale)
                            }
                            ?.takeIf { it.isNotBlank() }
                        val ping = if (record.pingMs > 0) {
                            getString(
                                R.string.ww_hist_ping,
                                record.pingMs.toInt(),
                            )
                        } else {
                            "—"
                        }
                        listOfNotNull(
                            dateFormat.format(
                                java.util.Date(record.startMs),
                            ),
                            method,
                            country,
                            ping,
                            formatDuration(record.durationMs),
                            "↓" + formatBytes(record.bytesDown) +
                                " ↑" +
                                formatBytes(record.bytesUp),
                        ).joinToString(" • ")
                    }
            }
        }
        render()
        // Live sync like the memory list: a segment
        // finalized while Settings is open (disconnect
        // from the notification/tile, failover) must
        // appear without a tab switch. Keyed on state +
        // session identity so 1 s stats do not re-render.
        viewLifecycleOwner.lifecycleScope.launch {
            viewLifecycleOwner.repeatOnLifecycle(
                Lifecycle.State.STARTED,
            ) {
                var lastKey: String? = null
                VpnState.state.collect {
                    val info = VpnState.info.value
                    val key = listOf(
                        it.name,
                        info.methodNameRes.toString(),
                        info.connectedSinceMs.toString(),
                    ).joinToString("|")
                    if (key != lastKey) {
                        lastKey = key
                        render()
                    }
                }
            }
        }
        clearButton.setOnClickListener {
            if (dialogShowing()) return@setOnClickListener
            val ctx = context ?: return@setOnClickListener
            trackDialog(
                AlertDialog.Builder(ctx)
                    .setTitle(R.string.ww_hist_clear)
                    .setMessage(R.string.ww_hist_clear_confirm)
                    .setPositiveButton(
                        R.string.error_log_clear,
                    ) { _, _ ->
                        Prefs.clearSessionHistory()
                        if (isAdded) render()
                        Toast.makeText(
                            ctx, R.string.ww_hist_cleared,
                            Toast.LENGTH_SHORT,
                        ).show()
                    }
                    .setNegativeButton(
                        android.R.string.cancel, null,
                    )
                    .show(),
            )
        }
    }

    // ------------------------------------------------------------- DNS section

    private fun setupDnsSection(view: View) {
        val list = view.findViewById<LinearLayout>(R.id.dns_list)
        val pingButton = view.findViewById<Button>(R.id.dns_ping_button)
        val dnsOnlyButton = view.findViewById<Button>(R.id.dns_only_button)

        fun renderDnsList() {
            // Rebuild destroys the focused row (selection
            // tap / ping completion): restore focus to
            // the same service row afterwards.
            val focusedId = list.findFocus()?.tag as? String
            list.removeAllViews()
            // Auto row first, then each service: name • purpose • ping.
            val autoPicked = DnsServices.byId(Prefs.dnsAutoPickedId)
            // Ping results only on the network they were
            // measured on; elsewhere they are history
            // with no honest label, so they hide. (The
            // auto-pick name stays: it is the resolver
            // actually in effect either way.)
            val resultsCurrent = dnsPingNetworkKey != null &&
                dnsPingNetworkKey == context?.let {
                    NetworkIdentity.snapshot(it).key
                }
            val rows = listOf<Pair<String, String>>(
                DnsServices.AUTO_ID to if (autoPicked != null) {
                    // Name the measured pick: "Auto" alone
                    // hid which resolver is actually used.
                    getString(R.string.dns_auto) +
                        " • " + autoPicked.name
                } else {
                    getString(R.string.dns_auto)
                }
            ) + DnsServices.all.map { service ->
                val ping = when {
                    !resultsCurrent -> ""
                    dnsPingResults.containsKey(service.id) &&
                        dnsPingResults[service.id] == null ->
                        " • ✕"
                    dnsPingResults[service.id] != null ->
                        // DNS response time, labelled DNS —
                        // not tunnel ping — with its age.
                        " • " + getString(
                            R.string.dns_ping_ms,
                            dnsPingResults[service.id]!!.toInt(),
                        ) + if (
                            System.currentTimeMillis() - dnsPingAtMs >
                            600_000
                        ) {
                            " • " + pingAgeText(dnsPingAtMs)
                        } else {
                            ""
                        }
                    else -> ""
                }
                service.id to "${service.name} • ${getString(service.purpose.labelRes)}$ping"
            }
            rows.forEach { (id, label) ->
                val selected = Prefs.dnsServiceId == id
                val row = TextView(requireContext()).apply {
                    tag = id
                    text = label
                    textSize = 14f
                    // Name + purpose + ping + age wraps in
                    // full: a line cap ellipsised the ping
                    // away at 320dp / FA / large font.
                    setLineSpacing(0f, 1.15f)
                    minHeight = (52 * resources.displayMetrics.density).toInt()
                    gravity = android.view.Gravity.CENTER_VERTICAL
                    val padH = (14 * resources.displayMetrics.density).toInt()
                    val padV = (10 * resources.displayMetrics.density).toInt()
                    setPaddingRelative(padH, padV, padH, padV)
                    layoutParams = LinearLayout.LayoutParams(
                        LinearLayout.LayoutParams.MATCH_PARENT,
                        LinearLayout.LayoutParams.WRAP_CONTENT,
                    ).apply {
                        topMargin =
                            (6 * resources.displayMetrics.density).toInt()
                    }
                    setBackgroundResource(
                        if (selected) {
                            R.drawable.bg_settings_dns_row_selected
                        } else {
                            R.drawable.bg_settings_dns_row
                        }
                    )
                    // Check slot is always reserved, so the
                    // label column does not jump sideways
                    // between selected and unselected rows.
                    if (selected) {
                        setCompoundDrawablesRelativeWithIntrinsicBounds(
                            R.drawable.ic_check, 0, 0, 0,
                        )
                    } else {
                        val slot =
                            (24 * resources.displayMetrics.density).toInt()
                        val blank =
                            android.graphics.drawable.ColorDrawable(0)
                        blank.setBounds(0, 0, slot, slot)
                        setCompoundDrawablesRelative(blank, null, null, null)
                    }
                    compoundDrawablePadding =
                        (8 * resources.displayMetrics.density).toInt()
                    setTextColor(
                        ContextCompat.getColor(
                            requireContext(),
                            if (selected) {
                                R.color.ww_on_primary_container
                            } else {
                                R.color.ww_text
                            }
                        )
                    )
                    if (selected) setTypeface(typeface, Typeface.BOLD)
                    isClickable = true
                    isFocusable = true
                    isSelected = selected
                    contentDescription =
                        if (selected) "✓ $label" else label
                    setOnClickListener {
                        if (Prefs.dnsServiceId != id) {
                            Prefs.dnsServiceId = id
                            renderDnsList()
                            // DNS-only live: switch resolver
                            // now. Full tunnel: next connect
                            // (no disruptive restart for DNS).
                            val handled =
                                VpnState.dnsOnlyActive() &&
                                    context?.let { ctx ->
                                        SwitchDispatch.switchDnsNow(
                                            ctx, label,
                                        )
                                    } == true
                            if (!handled) {
                                hintAppliesNextConnect()
                            }
                        }
                    }
                }
                list.addView(row)
            }
            if (focusedId != null) {
                list.findViewWithTag<View>(focusedId)
                    ?.requestFocus()
            }
        }
        renderDnsList()
        renderDnsListAction = { renderDnsList() }
        // Completion of a retained ping re-renders
        // whichever Settings view is visible then.
        val pingDone = {
            renderDnsList()
            pingButton.isEnabled = true
            pingButton.setText(R.string.dns_ping_test)
        }
        myDnsPingListener = pingDone
        dnsPingListener = pingDone
        if (dnsPingRunning) {
            pingButton.isEnabled = false
            pingButton.setText(R.string.dns_pinging)
        }

        pingButton.setOnClickListener {
            if (dnsPingRunning) return@setOnClickListener
            dnsPingRunning = true
            val appCtx = view.context.applicationContext
            // Stamp the network at measurement start; a
            // switch mid-ping makes the results history
            // for the new network, not current timings.
            val pingNetworkKey =
                NetworkIdentity.snapshot(appCtx).key
            val pingEpoch = dnsPingEpoch
            pingButton.isEnabled = false
            pingButton.setText(R.string.dns_pinging)
            dnsPingScope.launch {
              try {
                // Auto-pick by actual transport timing
                // (v0.7.13): plain-UDP ping ranked resolvers
                // whose real transport was dead. Encrypted
                // services are measured through the helper,
                // DoH services over DoH; plain-only services
                // sort after encrypted ones. A service that
                // does not answer on its real transport
                // (e.g. helper missing) is never auto-picked.
                val scored = withContext(Dispatchers.IO) {
                    DnsServices.all.map { service ->
                        async {
                            val measured =
                                DnsPing.measureServiceMs(service)
                            val encrypted =
                                service.encryptedGroup != null ||
                                    service.dohUrl != null
                            Triple(
                                service.id,
                                measured,
                                if (encrypted) {
                                    measured ?: Long.MAX_VALUE
                                } else {
                                    (measured ?: Long.MAX_VALUE) +
                                        100_000
                                },
                            )
                        }
                    }.awaitAll()
                }
                dnsPingResults.clear()
                dnsPingResults.putAll(
                    scored.map { it.first to it.second },
                )
                dnsPingAtMs = System.currentTimeMillis()
                dnsPingNetworkKey = pingNetworkKey
                val previousPick = Prefs.dnsAutoPickedId
                val newPick = scored.filter { it.second != null }
                    .filter { DnsServices.byId(it.first)?.iranOnly != true }
                    // Auto-pick is encrypted/DoH only
                    // (v0.7.23): a plain-only service is
                    // a manual choice, never auto-picked
                    // into silent plain DNS.
                    .filter {
                        val svc = DnsServices.byId(it.first)
                        svc?.dohUrl != null ||
                            svc?.encryptedGroup != null
                    }
                    .minByOrNull { it.third }?.first
                // No eligible answer: clear the stale pick
                // instead of silently keeping a resolver
                // that just failed its real transport
                // (effective() then falls back to Cloudflare).
                // Epoch guard: clear-memory during the ping
                // already cleared the pick on purpose.
                if (pingEpoch == dnsPingEpoch) {
                    Prefs.dnsAutoPickedId = newPick
                }
                if (pingEpoch == dnsPingEpoch &&
                    Prefs.dnsServiceId == DnsServices.AUTO_ID &&
                    newPick != previousPick &&
                    VpnState.state.value !=
                    ConnectionState.DISCONNECTED
                ) {
                    if (VpnState.dnsOnlyActive()) {
                        SwitchDispatch.switchDnsNow(
                            appCtx,
                            DnsServices.byId(newPick)?.name
                                ?: "DNS",
                        )
                    } else {
                        Toast.makeText(
                            appCtx, R.string.applies_next_connect,
                            Toast.LENGTH_LONG,
                        ).show()
                    }
                }
              } catch (e: kotlinx.coroutines.CancellationException) {
                throw e
              } catch (t: Throwable) {
                CrashLog.record("dns ping", t)
                Toast.makeText(
                    appCtx, R.string.action_failed,
                    Toast.LENGTH_LONG,
                ).show()
              } finally {
                dnsPingRunning = false
                // Notify the visible view (may be a newer
                // one after rotation); list + button
                // re-render there, never on a dead view.
                dnsPingListener?.invoke()
              }
            }
        }

        var lastDnsButtonKey: String? = null
        fun renderDnsOnlyButton() {
            val active = VpnState.dnsOnlyActive()
            // Collectors below fire on every 1/s stats
            // emission; only a state/active flip changes
            // this button, so skip the rest.
            val key = "$active|${VpnState.state.value}"
            if (key == lastDnsButtonKey) return
            lastDnsButtonKey = key
            // Label + enabled state must match the tap:
            // a full tunnel used to show "Enable DNS only"
            // and answer with a disconnect-first toast.
            // Always tappable: from a full tunnel it
            // switches to DNS-only instantly.
            dnsOnlyButton.isEnabled = true
            dnsOnlyButton.setText(
                if (active) {
                    R.string.dns_only_disable
                } else {
                    R.string.dns_only_enable
                }
            )
        }
        renderDnsOnlyButton()
        viewLifecycleOwner.lifecycleScope.launch {
            viewLifecycleOwner.repeatOnLifecycle(Lifecycle.State.STARTED) {
                // State alone can flip without an info
                // change; watch both.
                launch { VpnState.info.collect { renderDnsOnlyButton() } }
                launch { VpnState.state.collect { renderDnsOnlyButton() } }
            }
        }

        dnsOnlyButton.setOnClickListener {
            // Double-tap guard: the second tap landed
            // after the state flipped and re-enabled DNS
            // the user had just disabled (or vice versa).
            val nowMs =
                android.os.SystemClock.elapsedRealtime()
            if (nowMs - lastDnsTapMs < 700) {
                return@setOnClickListener
            }
            lastDnsTapMs = nowMs
            val ctx = context ?: return@setOnClickListener
            val active = VpnState.dnsOnlyActive()
            when {
                active -> {
                    try {
                        val intent = Intent(
                            ctx, WallWebVpnService::class.java,
                        ).setAction(
                            WallWebVpnService.ACTION_STOP,
                        )
                        ctx.startService(intent)
                    } catch (t: Throwable) {
                        CrashLog.record(
                            "startService STOP dns", t,
                        )
                        Toast.makeText(
                            ctx, R.string.action_failed,
                            Toast.LENGTH_LONG,
                        ).show()
                    }
                }
                else -> {
                    // Disconnected OR full tunnel/connecting:
                    // start/switch to DNS-only now.
                    val prepareIntent = try {
                        VpnService.prepare(ctx)
                    } catch (t: Throwable) {
                        CrashLog.record(
                            "dns VpnService.prepare", t,
                        )
                        Toast.makeText(
                            ctx,
                            R.string.error_connect_failed,
                            Toast.LENGTH_LONG,
                        ).show()
                        return@setOnClickListener
                    }
                    if (prepareIntent != null) {
                        dnsPermissionLauncher.launch(prepareIntent)
                    } else {
                        startDnsOnlyService()
                    }
                }
            }
        }
    }

    private fun startDnsOnlyService() {
        val ctx = context ?: return
        // Busy is fine: the service gate-switches to
        // DNS-only instantly.
        lastDnsTapMs = android.os.SystemClock.elapsedRealtime()
        try {
            val intent = Intent(ctx, WallWebVpnService::class.java)
                .setAction(WallWebVpnService.ACTION_START_DNS)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                ctx.startForegroundService(intent)
            } else {
                ctx.startService(intent)
            }
            // Home shows status/cancel/disconnect.
            (activity as? app.wallweb.vpn.MainActivity)
                ?.openHome()
        } catch (t: Throwable) {
            CrashLog.record("startForegroundService START_DNS", t)
            Toast.makeText(ctx, R.string.error_connect_failed, Toast.LENGTH_LONG).show()
        }
    }

    /** «گزارش خطا» viewer: read crash.log, copy/share/clear. Never crashes. */
    private fun showErrorLog() {
        if (dialogShowing()) return
        val ctx = context ?: return
        try {
            val log = CrashLog.read(ctx)
            if (log.isBlank()) {
                trackDialog(
                    AlertDialog.Builder(ctx)
                        .setTitle(R.string.settings_error_log)
                        .setMessage(R.string.error_log_empty)
                        .setPositiveButton(
                            android.R.string.ok, null,
                        )
                        .show(),
                )
                return
            }
            val textView = TextView(ctx).apply {
                // Newest tail, same cap as copy/share:
                // the full 256 KB log laid out in one
                // TextView janked and opened on the
                // oldest entry.
                text = app.wallweb.vpn.DiagLog.capTail(
                    log,
                    app.wallweb.vpn.DiagLog.SHARE_LOG_BYTES,
                    getString(R.string.log_truncated_note),
                )
                textSize = 12f
                setTextIsSelectable(true)
                setTextColor(
                    ContextCompat.getColor(ctx, R.color.ww_text),
                )
                setLineSpacing(0f, 1.2f)
                // Log lines are LTR technical text; in FA
                // (RTL) they bidi-scrambled without this.
                textDirection = View.TEXT_DIRECTION_LTR
                textAlignment = View.TEXT_ALIGNMENT_TEXT_START
                val pad = (16 * resources.displayMetrics.density).toInt()
                setPaddingRelative(pad, pad, pad, pad)
            }
            val scroll = android.widget.ScrollView(ctx).apply { addView(textView) }
            trackDialog(
                AlertDialog.Builder(ctx)
                .setTitle(R.string.settings_error_log)
                .setView(scroll)
                .setPositiveButton(R.string.error_log_copy) { _, _ ->
                    // Pre-share warning (v0.7.23 H2), same
                    // as the diagnostics screen.
                    trackDialog(
                        AlertDialog.Builder(ctx)
                        .setTitle(R.string.diag_share_warning_title)
                        .setMessage(R.string.diag_share_warning)
                        .setPositiveButton(
                            R.string.diag_share_confirm,
                        ) { _, _ ->
                    try {
                        // Cap BEFORE redact, off main,
                        // verified plain copy (v1.0.18):
                        // redacting the full 256 KB log
                        // on the UI thread froze the tap.
                        val appCtx = ctx.applicationContext
                        viewLifecycleOwner.lifecycleScope.launch {
                          // Code 125: try INSIDE the launch —
                          // the outer try only covered the
                          // launch call, so a copy exception
                          // was uncaught (crash, no toast).
                          try {
                            val text = withContext(Dispatchers.IO) {
                                app.wallweb.vpn.DiagLog.redactForShare(
                                    app.wallweb.vpn.DiagLog.capTail(
                                        log,
                                        app.wallweb.vpn.DiagLog.SHARE_LOG_BYTES,
                                        appCtx.getString(R.string.log_truncated_note),
                                    ),
                                )
                            }
                            val result = app.wallweb.vpn.DiagLog.copyVerified(
                                ctx,
                                ctx.getString(R.string.error_log_subject),
                                text,
                            )
                            Toast.makeText(
                                ctx,
                                if (result == app.wallweb.vpn.DiagLog.CopyResult.FAILED) {
                                    R.string.diag_copy_failed
                                } else {
                                    R.string.error_log_copied
                                },
                                Toast.LENGTH_LONG,
                            ).show()
                          } catch (t: Throwable) {
                            CrashLog.record("error log copy", t)
                            Toast.makeText(
                                ctx, R.string.diag_copy_failed,
                                Toast.LENGTH_LONG,
                            ).show()
                          }
                        }
                    } catch (t: Throwable) {
                        CrashLog.record("error log copy", t)
                        Toast.makeText(
                            ctx, R.string.action_failed,
                            Toast.LENGTH_LONG,
                        ).show()
                    }
                        }
                        .setNegativeButton(
                            android.R.string.cancel, null,
                        )
                        .show(),
                    )
                }
                .setNeutralButton(R.string.error_log_share) { _, _ ->
                    trackDialog(
                        AlertDialog.Builder(ctx)
                        .setTitle(R.string.diag_share_warning_title)
                        .setMessage(R.string.diag_share_warning)
                        .setPositiveButton(
                            R.string.diag_share_confirm,
                        ) { _, _ ->
                    try {
                        val send = Intent(Intent.ACTION_SEND).apply {
                            type = "text/plain"
                            putExtra(
                                Intent.EXTRA_SUBJECT,
                                ctx.getString(R.string.error_log_subject),
                            )
                            putExtra(
                                Intent.EXTRA_TEXT,
                                app.wallweb.vpn.DiagLog.redactForShare(
                                    app.wallweb.vpn.DiagLog.capTail(
                                        log,
                                        app.wallweb.vpn.DiagLog
                                            .SHARE_LOG_BYTES,
                                        ctx.getString(
                                            R.string.log_truncated_note,
                                        ),
                                    ),
                                ),
                            )
                        }
                        ctx.startActivity(Intent.createChooser(send, ctx.getString(R.string.error_log_share)))
                    } catch (t: Throwable) {
                        CrashLog.record("error log share", t)
                        Toast.makeText(
                            ctx, R.string.action_failed,
                            Toast.LENGTH_LONG,
                        ).show()
                    }
                        }
                        .setNegativeButton(
                            android.R.string.cancel, null,
                        )
                        .show(),
                    )
                }
                .setNegativeButton(R.string.error_log_clear) { _, _ ->
                    trackDialog(
                        AlertDialog.Builder(ctx)
                        .setTitle(R.string.diag_clear_logs)
                        .setMessage(R.string.diag_clear_confirm)
                        .setPositiveButton(R.string.diag_clear_logs) {
                            _, _ -> CrashLog.clear(ctx)
                        }
                        .setNegativeButton(
                            android.R.string.cancel, null,
                        )
                        .show(),
                    )
                }
                .show(),
            )
            scroll.post {
                scroll.fullScroll(View.FOCUS_DOWN)
            }
        } catch (t: Throwable) {
            CrashLog.record("showErrorLog", t)
        }
    }
}
