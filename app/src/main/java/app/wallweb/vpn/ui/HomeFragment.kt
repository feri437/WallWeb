package app.wallweb.vpn.ui

import android.animation.ObjectAnimator
import android.animation.PropertyValuesHolder
import android.app.Activity
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.view.animation.AccelerateDecelerateInterpolator
import android.widget.Button
import android.widget.TextView
import android.widget.LinearLayout
import android.widget.Toast
import androidx.activity.result.contract.ActivityResultContracts
import androidx.core.content.ContextCompat
import androidx.fragment.app.Fragment
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.repeatOnLifecycle
import app.wallweb.vpn.ConnectionState
import app.wallweb.vpn.CountryNames
import app.wallweb.vpn.CrashLog
import app.wallweb.vpn.Locations
import app.wallweb.vpn.MainActivity
import app.wallweb.vpn.NetworkIdentity
import app.wallweb.vpn.Prefs
import app.wallweb.vpn.R
import app.wallweb.vpn.RouteProbeUi
import app.wallweb.vpn.VpnState
import app.wallweb.vpn.engine.Candidates
import app.wallweb.vpn.vpngate.VpnGateCountry
import app.wallweb.vpn.vpn.WallWebVpnService
import com.google.android.material.bottomsheet.BottomSheetDialog
import kotlinx.coroutines.launch

/**
 * Home: one obvious connect action, clear state at a glance, location in two
 * taps. No technical jargon. Layout pattern (big central connect control +
 * status + location row) follows proven free-VPN conventions; composition,
 * brand and iconography are WallWeb's own.
 */
class HomeFragment : Fragment() {

    private var ringAnimator: ObjectAnimator? = null
    private var choiceSheet: BottomSheetDialog? = null
    private var choiceSheetKey: String? = null
    private var resultsShownAtMs: Long = 0
    private var resultsKey: String? = null

    // Notification permission first, then VPN consent: two system
    // dialogs must never race/stack (v0.3.8 audit).
    private val notifPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { requestVpnAndStart() }

    private val vpnPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
        if (result.resultCode == Activity.RESULT_OK) {
            startVpnService()
        } else {
            context?.let {
                Toast.makeText(it, R.string.vpn_permission_denied, Toast.LENGTH_LONG).show()
            }
        }
    }

    /** Localized flag + country exit label, like the notification
     *  (never a bare code, never Tor's T1). */
    private fun exitLabel(code: String?): String? {
        val cc = code?.uppercase()?.takeUnless {
            it == "T1" || it.length != 2
        } ?: return null
        val locale = try {
            resources.configuration.locales[0]
        } catch (_: Throwable) {
            java.util.Locale.getDefault()
        }
        // Short common name (v0.7.17): long official
        // forms wrapped the location/method rows.
        val name = CountryNames.shortName(cc, locale)
        return "${VpnGateCountry.flagEmoji(cc)} $name"
    }

    override fun onCreateView(
        inflater: LayoutInflater, container: ViewGroup?, savedInstanceState: Bundle?,
    ): View = inflater.inflate(R.layout.fragment_home, container, false)

    override fun onViewCreated(view: View, savedInstanceState: Bundle?) {
        super.onViewCreated(view, savedInstanceState)

        val statusText = view.findViewById<TextView>(R.id.status_text)
        val connectButton = view.findViewById<Button>(R.id.connect_button)
        val ring = view.findViewById<View>(R.id.connect_ring)
        val orbit = view.findViewById<OrbitRingView>(R.id.connect_orbit)
        val locationIcon = view.findViewById<android.widget.ImageView>(R.id.location_icon)
        val locationValue = view.findViewById<TextView>(R.id.location_value)
        val statusDot = view.findViewById<View>(R.id.status_dot)
        val progress = view.findViewById<View>(R.id.connect_progress)
        val errorText = view.findViewById<TextView>(R.id.error_text)
        val diagButton = view.findViewById<Button>(R.id.home_diag_button)
        val noticeText = view.findViewById<TextView>(R.id.notice_text)
        diagButton.setOnClickListener {
            (activity as? MainActivity)?.openDiagnostics()
        }
        val probeCard = view.findViewById<View>(R.id.probe_results_card)
        val probeList = view.findViewById<LinearLayout>(R.id.probe_results_list)

        fun probeRow(result: RouteProbeUi, clickable: Boolean): View {
            val ctx = requireContext()
            val row = LinearLayout(ctx).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = android.view.Gravity.CENTER_VERTICAL
                minimumHeight = (52 * resources.displayMetrics.density).toInt()
                val pad = (8 * resources.displayMetrics.density).toInt()
                setPadding(pad, pad, pad, pad)
                if (result.winner) setBackgroundResource(R.drawable.bg_card_selected)
                alpha = 1f
            }
            val texts = LinearLayout(ctx).apply {
                orientation = LinearLayout.VERTICAL
                layoutParams = LinearLayout.LayoutParams(
                    0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f
                )
            }
            val badges = buildList {
                if (result.recommended) add(getString(R.string.probe_recommended))
                if (result.winner) add(getString(R.string.probe_winner))
            }
            texts.addView(TextView(ctx).apply {
                text = getString(result.methodNameRes) +
                    if (badges.isEmpty()) "" else "  •  " + badges.joinToString(" • ")
                maxLines = 1
                ellipsize = android.text.TextUtils.TruncateAt.END
                textSize = 15f
                setTypeface(typeface, android.graphics.Typeface.BOLD)
                setTextColor(
                    ContextCompat.getColor(
                        ctx,
                        when {
                            result.winner -> R.color.ww_green
                            result.recommended -> R.color.ww_orange
                            else -> R.color.ww_text
                        }
                    )
                )
            })
            texts.addView(TextView(ctx).apply {
                // Ping shows once, at the row end (v0.7.17);
                // the subtitle carries only the exit.
                text = if (result.success) {
                    if (result.exitCountry != null) {
                        getString(
                            R.string.probe_ping_exit,
                            exitLabel(result.exitCountry)
                                ?: result.exitCountry,
                        )
                    } else {
                        ""
                    }
                } else {
                    getString(R.string.probe_failed) + " — " +
                        getString(result.failureReasonRes ?: R.string.probe_fail_timeout)
                }
                textSize = 13f
                setTextColor(ContextCompat.getColor(ctx, R.color.ww_text_dim))
            })
            row.addView(texts)
            if (result.success && result.pingMs != null) {
                row.addView(TextView(ctx).apply {
                    text = getString(R.string.ping_ms, result.pingMs.toInt())
                    textSize = 15f
                    setTypeface(typeface, android.graphics.Typeface.BOLD)
                    setTextColor(
                        ContextCompat.getColor(
                            ctx,
                            when {
                                result.pingMs < 180 -> R.color.ww_green
                                result.pingMs < 450 -> R.color.ww_orange
                                else -> R.color.ww_red
                            }
                        )
                    )
                })
            }
            if (clickable && result.success) {
                row.isClickable = true
                row.isFocusable = true
                row.setOnClickListener {
                    choiceSheet?.dismiss()
                    sendChooseRoute(result.candidateId)
                }
            }
            return row
        }

        fun renderProbeResults() {
            val info = VpnState.info.value
            val results = info.probeResults
            if (results.isEmpty()) {
                probeCard.visibility = View.GONE
                resultsKey = null
                return
            }
            val key = results.joinToString("|") {
                "${it.candidateId}:${it.success}:${it.pingMs}:${it.winner}"
            }
            if (key != resultsKey) {
                resultsKey = key
                resultsShownAtMs = System.currentTimeMillis()
            }
            // Auto mode: show what was tested briefly after connecting.
            val connected = VpnState.state.value == ConnectionState.CONNECTED
            val expired = connected &&
                System.currentTimeMillis() - resultsShownAtMs > 25_000
            if (expired && !info.awaitingChoice) {
                probeCard.visibility = View.GONE
            } else {
                probeCard.visibility = View.VISIBLE
                // Rebuild only when results actually changed; info
                // emits every second while connected (flicker fix).
                if (probeList.childCount != results.size ||
                    probeList.tag != key
                ) {
                    probeList.tag = key
                    probeList.removeAllViews()
                    results.forEach {
                        probeList.addView(probeRow(it, clickable = false))
                    }
                }
            }
            // Ask-after-test sheet.
            if (info.awaitingChoice) {
                if (choiceSheet?.isShowing != true || choiceSheetKey != key) {
                    choiceSheet?.dismiss()
                    val ctx = requireContext()
                    val sheet = BottomSheetDialog(ctx)
                    // Swipe/back dismiss must not strand awaitingChoice
                    // until the 90 s timeout (audit UI-6); the sheet has
                    // an explicit Cancel button.
                    sheet.setCancelable(false)
                    sheet.setCanceledOnTouchOutside(false)
                    val pad = (20 * resources.displayMetrics.density).toInt()
                    val content = LinearLayout(ctx).apply {
                        orientation = LinearLayout.VERTICAL
                        setPadding(pad, pad, pad, pad)
                    }
                    content.addView(TextView(ctx).apply {
                        setText(R.string.probe_choose_title)
                        textSize = 20f
                        setTypeface(typeface, android.graphics.Typeface.BOLD)
                        setTextColor(ContextCompat.getColor(ctx, R.color.ww_text))
                    })
                    content.addView(TextView(ctx).apply {
                        setText(R.string.probe_choose_desc)
                        textSize = 13f
                        setTextColor(ContextCompat.getColor(ctx, R.color.ww_text_dim))
                    })
                    // Scrollable rows, Cancel pinned at the
                    // bottom (v0.7.23 H6): many results
                    // pushed Cancel off-screen.
                    val rowsBox = LinearLayout(ctx).apply {
                        orientation = LinearLayout.VERTICAL
                    }
                    results.forEach {
                        rowsBox.addView(
                            probeRow(it, clickable = true),
                        )
                    }
                    val maxRowsH = (
                        resources.displayMetrics.heightPixels *
                            0.55
                        ).toInt()
                    content.addView(
                        android.widget.ScrollView(ctx).apply {
                            addView(rowsBox)
                            layoutParams =
                                LinearLayout.LayoutParams(
                                    LinearLayout.LayoutParams
                                        .MATCH_PARENT,
                                    LinearLayout.LayoutParams
                                        .WRAP_CONTENT,
                                )
                            // Cap height via measure override
                            // is overkill; ScrollView inside
                            // the sheet scrolls when the
                            // sheet reaches its max height.
                            tag = maxRowsH
                        },
                    )
                    content.addView(Button(
                        ctx, null, 0,
                        R.style.Widget_WallWeb_Button_Outlined,
                    ).apply {
                        setText(R.string.probe_cancel)
                        isAllCaps = false
                        minimumHeight = (48 * resources.displayMetrics.density).toInt()
                        setOnClickListener {
                            sheet.dismiss()
                            stopVpnService()
                        }
                    })
                    sheet.setContentView(content)
                    sheet.setOnDismissListener {
                        if (choiceSheet === sheet) {
                            choiceSheet = null
                            choiceSheetKey = null
                        }
                    }
                    choiceSheet = sheet
                    choiceSheetKey = key
                    sheet.show()
                }
            } else {
                choiceSheet?.dismiss()
                choiceSheet = null
                choiceSheetKey = null
            }
        }

        fun refreshLocationRow() {
            val location = Locations.byId(Prefs.selectedLocationId)
            locationIcon.setImageResource(location.iconRes)
            // Chain/config/VPNBook show the picked country so
            // one-tap Connect is unambiguous (v0.6.4).
            val country = when (location.id) {
                "chain" -> Prefs.chainCountry
                "config" -> Prefs.configCountry
                "vpnbook" -> Prefs.vpnBookCountry
                else -> null
            }
            // Method + country on one line; the tap hint is
            // its own smaller line (v0.7.17 — the joined
            // string wrapped with a bullet at line start).
            val hint = view.findViewById<TextView>(
                R.id.location_hint,
            )
            when {
                location.id != "chain" &&
                    location.id != "config" -> {
                    locationValue.text =
                        getString(location.nameRes) +
                            (exitLabel(country)
                                ?.let { " • $it" } ?: "")
                    hint.visibility = View.GONE
                }
                country == null -> {
                    locationValue.text =
                        getString(location.nameRes)
                    hint.text = getString(
                        R.string.home_country_auto_hint,
                    )
                    hint.visibility = View.VISIBLE
                }
                else -> {
                    locationValue.text =
                        getString(location.nameRes) + " • " +
                            (exitLabel(country) ?: country)
                    hint.text = getString(
                        R.string.home_country_pick_hint,
                    )
                    hint.visibility = View.VISIBLE
                }
            }
        }
        refreshLocationRow()

        val qualityText = view.findViewById<TextView>(R.id.quality_text)
        val lastUsedText = view.findViewById<TextView>(R.id.last_used_text)
        val suggestionButton = view.findViewById<Button>(R.id.suggestion_button)

        fun methodNameRes(candidateId: String): Int? = when (candidateId) {
            "byedpi" -> R.string.method_byedpi
            // Not in Candidates.all (never in auto ladders), but a
            // remembered config win still deserves its real name.
            "xray_config" -> R.string.method_xray
            "config_chain" -> R.string.method_config_chain
            "config_direct" -> R.string.method_config_direct
            "vpnbook" -> R.string.method_vpnbook
            else -> Candidates.byId(candidateId)?.plainNameRes
        }

        fun refreshMemoryUi() {
            val ctx = context ?: return
            val connected = VpnState.state.value == ConnectionState.CONNECTED
            val ping = VpnState.info.value.pingMs
            if (connected && ping != null) {
                qualityText.setText(
                    when {
                        ping < 180 -> R.string.quality_excellent
                        ping < 450 -> R.string.quality_good
                        else -> R.string.quality_weak
                    }
                )
                qualityText.visibility = View.VISIBLE
            } else {
                qualityText.visibility = View.GONE
            }
            val last = Prefs.lastUsed()
            val lastRes = last?.let { methodNameRes(it.candidateId) }
            if (!connected && last != null && lastRes != null) {
                lastUsedText.text = getString(
                    R.string.last_used, getString(lastRes), last.pingMs.toInt()
                )
                lastUsedText.visibility = View.VISIBLE
            } else {
                lastUsedText.visibility = View.GONE
            }
            // Suggestion chip: only when the remembered fastest would NOT
            // already be tried first under the current selection.
            suggestionButton.visibility = View.GONE
            if (VpnState.state.value != ConnectionState.DISCONNECTED) return
            val snapshot = NetworkIdentity.snapshot(ctx)
            val best = Prefs.bestForNetwork(snapshot.key) ?: return
            val bestId = best.record.candidateId
            val bestRes = methodNameRes(bestId) ?: return
            val currentLadder = Candidates.forSelection(
                Locations.byId(Prefs.selectedLocationId).kind, Prefs.warpModeEnum
            ).map { it.id }
            // "Already first" means head of the ladder, not merely
            // present somewhere in it.
            // Chain/direct also need the Configs-tab toggle
            // synced (v0.7.3): location alone left
            // configChainEnabled pointing at the other
            // method, so the chip hid as "already first"
            // while the toggle disagreed.
            val alreadyFirst = when (bestId) {
                // ByeDPI only runs first on Auto location +
                // Auto mode (service byeDpiApplies, v0.7.7):
                // the toggle alone does not make it first.
                "byedpi" -> Prefs.byeDpiEnabled &&
                    Prefs.selectedLocationId == "auto" &&
                    Prefs.warpMode == "auto"
                "config_chain" ->
                    currentLadder.firstOrNull() == bestId &&
                        Prefs.configChainEnabled
                "config_direct" ->
                    currentLadder.firstOrNull() == bestId &&
                        !Prefs.configChainEnabled
                else -> currentLadder.firstOrNull() == bestId
            }
            if (alreadyFirst) return
            // Explicit selection that puts this method in the ladder
            // (at its head where a selection can do that). No honest
            // selection exists for a specific public config
            // (xray_config) or an unknown id: hide the suggestion
            // instead of applying some other method and claiming
            // success.
            var targetLocation: String? = null
            var targetMode: String? = null
            var targetByeDpi: Boolean? = null
            var targetChain: Boolean? = null
            when (bestId) {
                "byedpi" -> {
                    // Apply must set all three (v0.7.7):
                    // location=auto + mode=auto + toggle on,
                    // or ByeDPI never actually runs first.
                    targetByeDpi = true
                    targetLocation = "auto"
                    targetMode = "auto"
                }
                "tor" -> {
                    targetByeDpi = false
                    targetLocation = "tor"
                }
                "config_chain" -> {
                    targetByeDpi = false
                    targetLocation = "chain"
                    targetChain = true
                }
                "config_direct" -> {
                    targetByeDpi = false
                    targetLocation = "config"
                    targetChain = false
                }
                "vpnbook" -> {
                    targetByeDpi = false
                    targetLocation = "vpnbook"
                }
                "openvpn_vpngate", "sstp_vpngate", "softether_vpngate" -> {
                    targetByeDpi = false
                    targetLocation = "vpngate"
                }
                "gool_classic" -> {
                    targetByeDpi = false
                    targetLocation = "foreign"
                    targetMode = "wg"
                }
                "masque_foreign", "mim", "gool" -> {
                    targetByeDpi = false
                    targetLocation = "foreign"
                    targetMode = "masque"
                }
                "wg" -> {
                    targetByeDpi = false
                    targetLocation = "warp"
                    targetMode = "wg"
                }
                "masque_h2", "masque_h3" -> {
                    targetByeDpi = false
                    targetLocation = "warp"
                    targetMode = "masque"
                }
                else -> return // xray_config / unknown: no honest mapping
            }
            // If that selection is already in effect there is nothing
            // to apply; showing the chip would promise a change that
            // tapping it cannot make.
            val alreadyApplied =
                (targetLocation == null ||
                    Prefs.selectedLocationId == targetLocation) &&
                    (targetMode == null || Prefs.warpMode == targetMode) &&
                    (targetByeDpi == null ||
                        Prefs.byeDpiEnabled == targetByeDpi) &&
                    (targetChain == null ||
                        Prefs.configChainEnabled == targetChain)
            if (alreadyApplied) return
            suggestionButton.text = getString(
                R.string.suggestion_fastest, getString(bestRes),
                best.record.pingMs.toInt(),
            ) + if (bestId == "vpnbook") {
                // Trust note on the chip itself (v0.6.6).
                "\n" + getString(R.string.suggestion_vpnbook_trust)
            } else {
                ""
            }
            suggestionButton.visibility = View.VISIBLE
            suggestionButton.setOnClickListener {
                targetByeDpi?.let { Prefs.byeDpiEnabled = it }
                targetLocation?.let { Prefs.selectedLocationId = it }
                targetMode?.let { Prefs.warpMode = it }
                targetChain?.let { Prefs.configChainEnabled = it }
                refreshLocationRow()
                suggestionButton.visibility = View.GONE
                Toast.makeText(ctx, R.string.suggestion_applied, Toast.LENGTH_SHORT).show()
            }
        }
        refreshMemoryUi()

        view.findViewById<View>(R.id.location_row).setOnClickListener {
            val act = activity as? MainActivity
            when (Prefs.selectedLocationId) {
                "chain" -> act?.openCountryPicker(chain = true)
                "config" -> act?.openCountryPicker(chain = false)
                else -> act?.openLocations()
            }
        }

        connectButton.setOnClickListener {
            when (VpnState.state.value) {
                ConnectionState.DISCONNECTED -> {
                    val ctx = context
                    if (android.os.Build.VERSION.SDK_INT >= 33 && ctx != null &&
                        ContextCompat.checkSelfPermission(
                            ctx, android.Manifest.permission.POST_NOTIFICATIONS,
                        ) != android.content.pm.PackageManager.PERMISSION_GRANTED
                    ) {
                        notifPermissionLauncher.launch(
                            android.Manifest.permission.POST_NOTIFICATIONS,
                        )
                    } else {
                        requestVpnAndStart()
                    }
                }
                ConnectionState.CONNECTING, ConnectionState.CONNECTED -> stopVpnService()
            }
        }

        val methodText = view.findViewById<TextView>(R.id.method_text)
        val statPing = view.findViewById<TextView>(R.id.stat_ping)
        val statDown = view.findViewById<TextView>(R.id.stat_down)
        val statUp = view.findViewById<TextView>(R.id.stat_up)
        val statSession =
            view.findViewById<TextView>(R.id.stat_session)
        viewLifecycleOwner.lifecycleScope.launch {
            viewLifecycleOwner.repeatOnLifecycle(Lifecycle.State.STARTED) {
                launch {
                    VpnState.info.collect { info ->
                        val res = info.methodNameRes
                        if (res != null) {
                            methodText.visibility = View.VISIBLE
                            methodText.text = getString(
                                R.string.current_method, getString(res)
                            ) + (info.pingMs?.let {
                                " • " + getString(R.string.ping_ms, it.toInt())
                            } ?: "") +
                                (exitLabel(info.exitCountry)
                                    ?.let { " • $it" } ?: "") +
                                (exitLabel(info.exitCountry)?.let {
                                    "\n" + getString(
                                        R.string.route_path, getString(res), it,
                                    )
                                } ?: "")
                        } else {
                            methodText.visibility = View.GONE
                        }
                        statPing.text = info.pingMs?.let {
                            getString(R.string.ping_ms, it.toInt())
                        } ?: "—"
                        // Chosen design: ping lives inside the
                        // orbit connect button while connected.
                        if (VpnState.state.value ==
                            ConnectionState.CONNECTED
                        ) {
                            connectButton.text = info.pingMs?.let {
                                getString(R.string.ping_ms, it.toInt()) +
                                    "\n" + getString(R.string.disconnect)
                            } ?: getString(R.string.disconnect)
                        }
                        context?.let { ctx ->
                            statPing.setTextColor(
                                ContextCompat.getColor(
                                    ctx,
                                    when {
                                        info.pingMs == null -> R.color.ww_text
                                        info.pingMs < 180 -> R.color.ww_green
                                        info.pingMs < 450 -> R.color.ww_orange
                                        else -> R.color.ww_red
                                    }
                                )
                            )
                        }
                        val connected = VpnState.state.value == ConnectionState.CONNECTED
                        refreshMemoryUi()
                        renderProbeResults()
                        statDown.text = if (connected) formatSpeed(info.downBps) else "—"
                        statUp.text = if (connected) formatSpeed(info.upBps) else "—"
                        // Session data counter (data pass):
                        // same counters as the notification,
                        // every method. DNS-only moves only
                        // queries, so no byte counter there.
                        if (connected && !info.dnsOnly) {
                            statSession.visibility = View.VISIBLE
                            statSession.text = getString(
                                R.string.stat_session,
                                formatBytes(info.bytesDown),
                                formatBytes(info.bytesUp),
                            )
                        } else {
                            statSession.visibility = View.GONE
                        }
                        if (info.noticeRes != null) {
                            noticeText.text = if (info.noticeArgRes != null) {
                                getString(info.noticeRes, getString(info.noticeArgRes))
                            } else {
                                getString(info.noticeRes)
                            }
                            noticeText.visibility = View.VISIBLE
                        } else {
                            noticeText.visibility = View.GONE
                        }
                        info.errorRes?.let { errorRes ->
                            errorText.setText(errorRes)
                            errorText.visibility = View.VISIBLE
                            diagButton.visibility = View.VISIBLE
                            VpnState.clearError()
                        }
                        if (VpnState.state.value == ConnectionState.CONNECTING) {
                            val methodRes = info.attemptMethodRes
                            statusText.text = when {
                                info.stage == app.wallweb.vpn.ConnectStage.TRYING_ROUTE &&
                                    methodRes != null -> getString(
                                    R.string.stage_trying_route, getString(methodRes),
                                    info.attemptIndex, info.attemptTotal,
                                )
                                info.stage == app.wallweb.vpn.ConnectStage.FALLBACK &&
                                    methodRes != null -> getString(
                                    R.string.stage_fallback_route, getString(methodRes),
                                    info.attemptIndex, info.attemptTotal,
                                )
                                info.stage == app.wallweb.vpn.ConnectStage.BYEDPI_PROBING ->
                                    getString(R.string.byedpi_probing)
                                info.stage == app.wallweb.vpn.ConnectStage.TOR_BRIDGES ->
                                    getString(R.string.stage_tor_bridges)
                                info.stage == app.wallweb.vpn.ConnectStage.TOR_STARTING ->
                                    getString(R.string.stage_tor_starting)
                                info.stage == app.wallweb.vpn.ConnectStage.TOR_BOOTSTRAP ->
                                    getString(
                                        R.string.stage_tor_bootstrap,
                                        info.torBootstrapPct ?: 0,
                                    )
                                info.stage == app.wallweb.vpn.ConnectStage.AWAITING_CHOICE ->
                                    getString(R.string.stage_awaiting_choice)
                                info.stage == app.wallweb.vpn.ConnectStage.FINDING_BEST ->
                                    getString(R.string.finding_best)
                                else -> getString(R.string.status_connecting)
                            }
                        }
                    }
                }
                VpnState.state.collect { state ->
                    when (state) {
                        ConnectionState.DISCONNECTED -> {
                            progress.visibility = View.INVISIBLE
                            statusDot.background?.setTint(
                                ContextCompat.getColor(requireContext(), R.color.ww_text_dim)
                            )
                            connectButton.setBackgroundResource(R.drawable.bg_connect_button)
                            connectButton.setTextColor(
                                ContextCompat.getColor(requireContext(), R.color.ww_on_orange)
                            )
                            statusText.setText(R.string.status_disconnected)
                            context?.let {
                                statusText.setTextColor(
                                    ContextCompat.getColor(it, R.color.ww_text)
                                )
                            }
                            connectButton.setText(R.string.connect)
                            orbit.mode = OrbitRingView.MODE_IDLE
                            stopRing(ring)
                        }
                        ConnectionState.CONNECTING -> {
                            errorText.visibility = View.GONE
                            diagButton.visibility = View.GONE
                            progress.visibility = View.VISIBLE
                            statusDot.background?.setTint(
                                ContextCompat.getColor(requireContext(), R.color.ww_orange)
                            )
                            connectButton.setBackgroundResource(R.drawable.bg_connect_connecting)
                            connectButton.setTextColor(
                                ContextCompat.getColor(requireContext(), R.color.ww_on_orange)
                            )
                            statusText.setText(
                                if (Prefs.warpMode == "auto") R.string.finding_best
                                else R.string.status_connecting
                            )
                            context?.let {
                                statusText.setTextColor(
                                    ContextCompat.getColor(it, R.color.ww_orange)
                                )
                            }
                            // While connecting the button cancels.
                            connectButton.setText(R.string.cancel)
                            orbit.mode = OrbitRingView.MODE_CONNECTING
                            startRing(ring)
                        }
                        ConnectionState.CONNECTED -> {
                            progress.visibility = View.INVISIBLE
                            statusDot.background?.setTint(
                                ContextCompat.getColor(requireContext(), R.color.ww_green)
                            )
                            connectButton.setBackgroundResource(R.drawable.bg_connect_connected)
                            connectButton.setTextColor(
                                ContextCompat.getColor(requireContext(), R.color.ww_green)
                            )
                            statusText.setText(R.string.status_connected)
                            context?.let {
                                statusText.setTextColor(
                                    ContextCompat.getColor(it, R.color.ww_green)
                                )
                            }
                            connectButton.setText(R.string.disconnect)
                            orbit.mode = OrbitRingView.MODE_CONNECTED
                            stopRing(ring)
                        }
                    }
                }
            }
        }
    }

    override fun onDestroyView() {
        choiceSheet?.dismiss()
        choiceSheet = null
        ringAnimator?.cancel()
        ringAnimator = null
        super.onDestroyView()
    }

    /** Live speed; 0 shows as 0B/s once connected (dashes are pre-connect).
     *  Persian digits in FA locale, matching the notification. */
    private fun formatSpeed(bytesPerSec: Long): String {
        val bps = bytesPerSec.coerceAtLeast(0)
        // One decimal at every tier (KB used to truncate while MB
        // rounded), with a GB tier for very fast links.
        val raw = when {
            bps < 1024 -> "${bps}B/s"
            bps < 1024L * 1024 -> String.format(
                java.util.Locale.US, "%.1fKB/s", bps / 1024.0,
            )
            bps < 1024L * 1024 * 1024 -> String.format(
                java.util.Locale.US, "%.1fMB/s", bps / 1048576.0,
            )
            else -> String.format(
                java.util.Locale.US, "%.1fGB/s", bps / 1073741824.0,
            )
        }
        val lang = try {
            resources.configuration.locales[0].language
        } catch (_: Throwable) {
            ""
        }
        if (lang != "fa") return raw
        val fa = "۰۱۲۳۴۵۶۷۸۹"
        return raw.map { c ->
            when {
                c in '0'..'9' -> fa[c - '0']
                c == '.' -> '٫'
                else -> c
            }
        }.joinToString("")
    }

    /** Session bytes, same tiers/digits as [formatSpeed]. */
    private fun formatBytes(bytes: Long): String =
        formatSpeed(bytes).removeSuffix("/s")

    private fun startRing(ring: View) {
        ring.visibility = View.VISIBLE
        if (ringAnimator?.isRunning == true) return
        ringAnimator = ObjectAnimator.ofPropertyValuesHolder(
            ring,
            PropertyValuesHolder.ofFloat(View.SCALE_X, 0.86f, 1.0f),
            PropertyValuesHolder.ofFloat(View.SCALE_Y, 0.86f, 1.0f),
            PropertyValuesHolder.ofFloat(View.ALPHA, 0.9f, 0.15f),
        ).apply {
            duration = 1100
            repeatCount = ObjectAnimator.INFINITE
            repeatMode = ObjectAnimator.REVERSE
            interpolator = AccelerateDecelerateInterpolator()
            start()
        }
    }

    private fun stopRing(ring: View) {
        ringAnimator?.cancel()
        ringAnimator = null
        ring.visibility = View.INVISIBLE
    }

    private fun requestVpnAndStart() {
        val ctx = context ?: return
        try {
            val prepareIntent = VpnService.prepare(ctx)
            if (prepareIntent != null) {
                vpnPermissionLauncher.launch(prepareIntent)
            } else {
                startVpnService()
            }
        } catch (t: Throwable) {
            CrashLog.record("VpnService.prepare", t)
            Toast.makeText(ctx, R.string.error_connect_failed, Toast.LENGTH_LONG).show()
        }
    }

    private fun startVpnService() {
        val ctx = context ?: return
        try {
            val intent = Intent(ctx, WallWebVpnService::class.java)
                .setAction(WallWebVpnService.ACTION_START)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                ctx.startForegroundService(intent)
            } else {
                ctx.startService(intent)
            }
        } catch (t: Throwable) {
            // e.g. ForegroundServiceStartNotAllowedException: in-app error.
            CrashLog.record("startForegroundService START", t)
            Toast.makeText(ctx, R.string.error_connect_failed, Toast.LENGTH_LONG).show()
        }
    }

    private fun sendChooseRoute(candidateId: String) {
        val ctx = context ?: return
        try {
            val intent = Intent(ctx, WallWebVpnService::class.java)
                .setAction(WallWebVpnService.ACTION_CHOOSE_ROUTE)
                .putExtra(WallWebVpnService.EXTRA_CANDIDATE_ID, candidateId)
            ctx.startService(intent)
        } catch (t: Throwable) {
            CrashLog.record("startService CHOOSE_ROUTE", t)
        }
    }

    private fun stopVpnService() {
        val ctx = context ?: return
        try {
            val intent = Intent(ctx, WallWebVpnService::class.java)
                .setAction(WallWebVpnService.ACTION_STOP)
            ctx.startService(intent)
        } catch (t: Throwable) {
            CrashLog.record("startService STOP", t)
        }
    }
}
