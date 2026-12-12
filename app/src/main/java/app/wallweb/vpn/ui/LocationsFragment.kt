package app.wallweb.vpn.ui

import android.os.Bundle
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.widget.TextView
import androidx.fragment.app.Fragment
import androidx.recyclerview.widget.LinearLayoutManager
import androidx.recyclerview.widget.RecyclerView
import android.content.Intent
import android.net.Uri
import androidx.appcompat.app.AlertDialog
import app.wallweb.vpn.ConnectionState
import app.wallweb.vpn.CrashLog
import app.wallweb.vpn.CoreAvailability
import app.wallweb.vpn.LocationKind
import app.wallweb.vpn.MainActivity
import app.wallweb.vpn.NetworkIdentity
import app.wallweb.vpn.engine.Candidates
import app.wallweb.vpn.Locations
import app.wallweb.vpn.Prefs
import app.wallweb.vpn.R
import app.wallweb.vpn.VpnLocation
import app.wallweb.vpn.VpnState
import app.wallweb.vpn.configs.ConfigCatalog
import app.wallweb.vpn.tor.TorEngine
import com.google.android.material.bottomsheet.BottomSheetDialog
import app.wallweb.vpn.vpngate.VpnGateCountry
import app.wallweb.vpn.vpngate.VpnGateFeed
import java.util.Locale
import android.graphics.Typeface
import android.widget.Button
import android.widget.LinearLayout
import android.widget.Toast
import androidx.core.content.ContextCompat
import androidx.lifecycle.lifecycleScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull

/**
 * Free routes/locations only (flags + ping). No bundled configs, no
 * add/import UI anywhere — free services only, by design. VPN Gate
 * countries and Tor exit countries are real selections; Psiphon stays
 * unavailable with an honest permission explanation (no fake route).
 */
class LocationsFragment : Fragment() {

    companion object {
        /** Set by Home row tap: open picker on arrival. */
        @Volatile var pendingPickerChain: Boolean? = null
    }

    /** Location changes only take effect on the next connect; say
     *  so instead of letting the tap look like a live switch. */
    private fun appliesNextConnectSuffix(): String =
        if (VpnState.state.value == ConnectionState.DISCONNECTED) {
            ""
        } else {
            "\n" + getString(R.string.applies_next_connect)
        }

    private fun hintAppliesNextConnect() {
        if (VpnState.state.value == ConnectionState.DISCONNECTED) return
        context?.let {
            Toast.makeText(it, R.string.applies_next_connect, Toast.LENGTH_LONG)
                .show()
        }
    }

    override fun onCreateView(
        inflater: LayoutInflater, container: ViewGroup?, savedInstanceState: Bundle?,
    ): View = inflater.inflate(R.layout.fragment_locations, container, false)

    override fun onViewCreated(view: View, savedInstanceState: Bundle?) {
        super.onViewCreated(view, savedInstanceState)
        val list = view.findViewById<RecyclerView>(R.id.locations_list)
        list.layoutManager = LinearLayoutManager(requireContext())
        list.adapter = LocationAdapter(
            statusFor = { candidateIds -> methodStatusText(candidateIds) },
            onSelect = { location ->
                Prefs.selectedLocationId = location.id
                // Keep Configs-tab chain toggle synced (v0.6.4).
                when (location.kind) {
                    LocationKind.CHAIN ->
                        Prefs.configChainEnabled = true
                    LocationKind.CONFIG ->
                        Prefs.configChainEnabled = false
                    else -> Unit
                }
                list.adapter?.notifyDataSetChanged()
                updateSections(view)
                // Scroll the expanded section into view
                // (v0.7.23 M10): selecting VPN Gate/Tor/
                // VPNBook expanded below the fold.
                val sectionId = when (location.id) {
                    "vpngate" -> R.id.vpngate_title
                    "tor" -> R.id.tor_title
                    "vpnbook" -> R.id.vpnbook_title
                    else -> null
                }
                if (sectionId != null) {
                    view.post {
                        val target =
                            view.findViewById<View>(sectionId)
                        val scroller = view as?
                            androidx.core.widget.NestedScrollView
                        if (target != null && scroller != null) {
                            scroller.smoothScrollTo(
                                0, target.top,
                            )
                        }
                    }
                }
                hintAppliesNextConnect()
                // Farham: tapping chain/config brings the
                // countries to pick one.
                if (location.kind == LocationKind.CHAIN ||
                    location.kind == LocationKind.CONFIG
                ) {
                    showCountryPicker(view, list, location.kind)
                }
            },
            onUnavailable = { location ->
                if (location.kind == LocationKind.PSIPHON) {
                    showPsiphonDialog()
                } else {
                    // Core missing on this ABI (non-arm64):
                    // honest explanation, same pattern.
                    AlertDialog.Builder(requireContext())
                        .setTitle(location.nameRes)
                        .setMessage(R.string.error_core_missing)
                        .setPositiveButton(android.R.string.ok, null)
                        .show()
                }
            },
            onToggleByeDpi = {
                Prefs.byeDpiEnabled = !Prefs.byeDpiEnabled
                list.adapter?.notifyDataSetChanged()
                hintAppliesNextConnect()
            },
            onOpenDns = {
                (activity as? MainActivity)?.openSettings()
            },
        )
        setupVpnGate(view, list)
        setupTorExit(view, list)
        setupVpnBook(view, list)
        updateSections(view)
        pendingPickerChain?.let { chain ->
            pendingPickerChain = null
            view.post {
                if (isAdded) {
                    showCountryPicker(
                        view, list,
                        if (chain) LocationKind.CHAIN
                        else LocationKind.CONFIG,
                    )
                }
            }
        }
    }


    /** Country/exit lists expand only when their card is selected. */
    private fun updateSections(view: View) {
        val vpnGateVisible = Prefs.selectedLocationId == "vpngate"
        val torVisible = Prefs.selectedLocationId == "tor"
        listOf(
            R.id.vpngate_title, R.id.vpngate_subtitle,
            R.id.vpngate_refresh, R.id.vpngate_list, R.id.vpngate_note,
        ).forEach { id ->
            view.findViewById<View>(id)?.visibility =
                if (vpnGateVisible) View.VISIBLE else View.GONE
        }
        // Status line (v0.7.23 M11): restore visibility
        // when the section returns and it has text —
        // hiding was one-way before.
        val gateStatus =
            view.findViewById<TextView>(R.id.vpngate_status)
        gateStatus?.visibility = if (
            vpnGateVisible && !gateStatus.text.isNullOrBlank()
        ) {
            View.VISIBLE
        } else {
            View.GONE
        }
        listOf(R.id.tor_title, R.id.tor_subtitle, R.id.tor_exit_list)
            .forEach { id ->
                view.findViewById<View>(id)?.visibility =
                    if (torVisible) View.VISIBLE else View.GONE
            }
        val vpnBookVisible = Prefs.selectedLocationId == "vpnbook"
        listOf(
            R.id.vpnbook_title, R.id.vpnbook_subtitle,
            R.id.vpnbook_list,
        ).forEach { id ->
            view.findViewById<View>(id)?.visibility =
                if (vpnBookVisible) View.VISIBLE else View.GONE
        }
    }

    /**
     * Country picker sheet for chain/config (v0.6.4): Auto/
     * best + grouped countries with flag, config count and
     * best real ping (— when untested). No configs yet ->
     * fetch first with progress; empty state is honest.
     * Picking persists the country and selects the method.
     */
    private fun showCountryPicker(
        view: View,
        locationsList: RecyclerView,
        kind: LocationKind,
    ) {
        val ctx = context ?: return
        val chain = kind == LocationKind.CHAIN
        val sheet = BottomSheetDialog(ctx)
        val pad = (20 * resources.displayMetrics.density).toInt()
        val content = LinearLayout(ctx).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(pad, pad, pad, pad)
        }
        content.addView(TextView(ctx).apply {
            setText(
                if (chain) {
                    R.string.country_picker_chain_title
                } else {
                    R.string.country_picker_config_title
                },
            )
            textSize = 20f
            setTypeface(typeface, Typeface.BOLD)
            setTextColor(
                ContextCompat.getColor(ctx, R.color.ww_text),
            )
        })
        val status = TextView(ctx).apply {
            textSize = 13f
            setTextColor(
                ContextCompat.getColor(ctx, R.color.ww_text_dim),
            )
        }
        content.addView(status)
        val search = android.widget.EditText(ctx).apply {
            hint = getString(R.string.country_picker_search)
            isSingleLine = true
            minHeight = (48 * resources.displayMetrics.density).toInt()
        }
        content.addView(search)
        val rowsContainer = LinearLayout(ctx).apply {
            orientation = LinearLayout.VERTICAL
        }
        val scroll = android.widget.ScrollView(ctx).apply {
            addView(rowsContainer)
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                (420 * resources.displayMetrics.density).toInt(),
            )
        }
        content.addView(scroll)
        val refresh = Button(
            ctx, null, 0, R.style.Widget_WallWeb_Button_Secondary,
        ).apply {
            setText(R.string.country_picker_refresh)
            isAllCaps = false
            minHeight = (48 * resources.displayMetrics.density).toInt()
            setOnClickListener {
                ConfigCatalog.load(ctx, forceFetch = true)
            }
        }
        content.addView(refresh)
        sheet.setContentView(content)

        fun selectedCountry(): String? =
            if (chain) Prefs.chainCountry else Prefs.configCountry

        fun pick(code: String?, label: String) {
            if (chain) {
                Prefs.chainCountry = code
                Prefs.configChainEnabled = true
                Prefs.selectedLocationId = "chain"
            } else {
                Prefs.configCountry = code
                Prefs.configChainEnabled = false
                Prefs.selectedLocationId = "config"
            }
            locationsList.adapter?.notifyDataSetChanged()
            updateSections(view)
            sheet.dismiss()
            val reconnect = VpnState.state.value !=
                ConnectionState.DISCONNECTED
            Toast.makeText(
                ctx,
                if (reconnect) {
                    getString(
                        R.string.country_picker_reconnecting, label,
                    )
                } else {
                    getString(
                        R.string.country_picker_selected, label,
                    )
                },
                Toast.LENGTH_LONG,
            ).show()
            if (reconnect) {
                // Change location while connected (v0.7.14):
                // restart the session aimed at the picked
                // country instead of silently applying it
                // next time.
                try {
                    val intent = Intent(
                        ctx,
                        app.wallweb.vpn.vpn.WallWebVpnService::class.java,
                    ).setAction(
                        app.wallweb.vpn.vpn.WallWebVpnService.ACTION_START,
                    )
                    ctx.startService(intent)
                } catch (_: Throwable) {
                }
            }
        }

        // Stable rows (v0.6.5): progressive publishes update
        // row text in place and append new countries; rows are
        // never rebuilt, so scroll position survives a load.
        val rowViews = linkedMapOf<String, TextView>()
        fun render() {
            if (!isAdded) return
            val groups = ConfigCatalog.countryGroups()
                .filter { it.code != null }
            val selected = selectedCountry()
            // Vanished needs no non-empty list (v0.7.2):
            // a load that came back empty vanished the
            // saved country too.
            val vanished = selected != null &&
                !ConfigCatalog.loading && !ConfigCatalog.pinging &&
                groups.none { it.code == selected }
            // Incomplete finished load (v0.7.3): counts /
            // vanished from a truncated list must not read
            // as the full picture. Atomic snapshot so the
            // flag/counters pair with the same publish.
            // Empty truncated load counts too (v0.7.4):
            // checked-empty used to suppress the label,
            // so a fetch that died truncated read as a
            // plain "no configs". Truncation evidence
            // (truncated/failures/unchecked) labels even
            // empty; bare !loadComplete only labels a
            // non-empty list, so the never-loaded state
            // stays unlabelled.
            val snap = ConfigCatalog.snapshot()
            val incomplete = !ConfigCatalog.loading &&
                !ConfigCatalog.pinging &&
                (snap.counters.truncated ||
                    snap.counters.sourceFailures.isNotEmpty() ||
                    snap.counters.unchecked > 0 ||
                    (snap.checked.isNotEmpty() &&
                        !snap.loadComplete))
            status.text = (when {
                // Loading label only while actually loading/
                // pinging (v0.7.2): an empty/failed load
                // (checked empty, loaded false, nothing
                // running) must show empty/vanished below,
                // not spin as "Fetching…" forever.
                ConfigCatalog.loading || ConfigCatalog.pinging ->
                    getString(
                        R.string.country_picker_locating,
                        snap.counters.country.coerceAtMost(
                            snap.counters.alive,
                        ),
                        snap.counters.alive,
                    )
                vanished -> getString(
                    R.string.country_picker_vanished, selected,
                )
                groups.isEmpty() ->
                    getString(R.string.country_picker_empty)
                else -> getString(
                    R.string.configs_counts,
                    snap.counters.alive,
                    // Dead excludes unchecked/unsupported.
                    snap.counters.dead,
                    groups.size,
                )
            }) + if (incomplete) {
                "\n" + getString(R.string.country_picker_incomplete)
            } else {
                ""
            } + if (
                // Saved list labelled (v0.7.6): a
                // fromCache catalog read as a fresh
                // fetch. Only once loading finished —
                // during a load the loading label wins.
                snap.counters.fromCache &&
                !ConfigCatalog.loading &&
                !ConfigCatalog.pinging &&
                snap.checked.isNotEmpty()
            ) {
                "\n" + getString(R.string.country_picker_cached)
            } else {
                ""
            }
            // Refresh during a real-ping run could only
            // bounce off the catalog busy guard (v0.7.3).
            refresh.isEnabled = !ConfigCatalog.loading &&
                !ConfigCatalog.pinging
            // Greyed refresh explains itself (v0.7.17).
            refresh.setText(
                if (refresh.isEnabled) {
                    R.string.country_picker_refresh
                } else {
                    R.string.country_picker_refreshing
                },
            )
            fun row(label: String, code: String?) {
                val key = code ?: "__best__"
                val isSelected = selected == code
                val text = (if (isSelected) "✓ " else "") + label
                val existing = rowViews[key]
                if (existing != null) {
                    existing.text = text
                    existing.tag = label
                    // Bold follows selection on refresh too
                    // (v0.6.6), not only at row creation.
                    existing.setTypeface(
                        null,
                        if (isSelected) {
                            Typeface.BOLD
                        } else {
                            Typeface.NORMAL
                        },
                    )
                    existing.setTextColor(
                        ContextCompat.getColor(
                            ctx,
                            if (isSelected) {
                                R.color.ww_orange
                            } else {
                                R.color.ww_text
                            },
                        ),
                    )
                    return
                }
                val view = TextView(ctx).apply {
                    this.text = text
                    textSize = 15f
                    minHeight =
                        (52 * resources.displayMetrics.density).toInt()
                    gravity = android.view.Gravity.CENTER_VERTICAL
                    setTextColor(
                        ContextCompat.getColor(
                            ctx,
                            if (isSelected) {
                                R.color.ww_orange
                            } else {
                                R.color.ww_text
                            },
                        ),
                    )
                    if (isSelected) {
                        setTypeface(typeface, Typeface.BOLD)
                    }
                    tag = label
                    setOnClickListener {
                        pick(code, tag as? String ?: label)
                    }
                }
                rowViews[key] = view
                rowsContainer.addView(view)
            }
            val smartCc = try {
                app.wallweb.vpn.Prefs.smartCountrySuggestion()
            } catch (_: Throwable) { null }
            row(
                getString(R.string.country_picker_best) +
                    (smartCc?.let {
                        " • " + VpnGateCountry.flagEmoji(it) +
                            " " + it
                    } ?: ""),
                null,
            )
            // Drop rows whose country vanished (only removals
            // touch the view tree; survivors keep scroll).
            val present = groups.mapNotNull { it.code }.toSet()
            for (key in rowViews.keys.toList()) {
                if (key != "__best__" && key !in present &&
                    !ConfigCatalog.loading
                ) {
                    rowViews.remove(key)?.let {
                        rowsContainer.removeView(it)
                    }
                }
            }
            for (group in groups) {
                if (group.verifiedCount == 0) continue
                val code = group.code ?: continue
                // Short common name in the UI language
                // (v0.7.17): provider names are long
                // official forms that wrapped every row.
                val locale = try {
                    resources.configuration.locales[0]
                } catch (_: Throwable) {
                    Locale.getDefault()
                }
                val name = app.wallweb.vpn.CountryNames
                    .shortName(code, locale)
                val flag = VpnGateCountry.flagEmoji(code)
                // Best ping only when actually measured
                // (v0.7.17): "best real ping —" on every
                // row was noise. Singular grammar too.
                val label = when {
                    group.bestRealPingMs != null &&
                        group.verifiedCount == 1 -> getString(
                        R.string.country_picker_row_one_ping,
                        flag, name,
                        getString(
                            R.string.ping_ms,
                            (group.bestRealPingMs ?: 0L).toInt(),
                        ),
                    )
                    group.bestRealPingMs != null -> getString(
                        R.string.country_picker_row_ping,
                        flag, name, group.verifiedCount,
                        getString(
                            R.string.ping_ms,
                            (group.bestRealPingMs ?: 0L).toInt(),
                        ),
                    )
                    group.verifiedCount == 1 -> getString(
                        R.string.country_picker_row_one,
                        flag, name,
                    )
                    else -> getString(
                        R.string.country_picker_row,
                        flag, name, group.verifiedCount,
                    )
                }
                row(label, code)
            }
            // Stable during load, re-sorted once complete
            // (v0.6.6): progressive appends keep scroll, the
            // finished list is best-ping ordered. Reorder by
            // moving views (no rebuild) only if order differs.
            if (!ConfigCatalog.loading &&
                !ConfigCatalog.pinging
            ) {
                val desiredKeys = listOf("__best__") +
                    groups.mapNotNull { it.code }
                val currentKeys = rowViews.entries
                    .sortedBy {
                        rowsContainer.indexOfChild(it.value)
                    }.map { it.key }
                if (currentKeys != desiredKeys &&
                    desiredKeys.all { it in rowViews }
                ) {
                    val ordered = desiredKeys.mapNotNull {
                        rowViews[it]
                    }
                    ordered.forEach { rowsContainer.removeView(it) }
                    ordered.forEach { rowsContainer.addView(it) }
                }
            }
        }

        search.addTextChangedListener(
            object : android.text.TextWatcher {
                override fun beforeTextChanged(
                    s: CharSequence?, a: Int, b: Int, c: Int,
                ) = Unit
                override fun onTextChanged(
                    s: CharSequence?, a: Int, b: Int, c: Int,
                ) = Unit
                override fun afterTextChanged(
                    s: android.text.Editable?,
                ) {
                    val q = s?.toString()?.trim()
                        ?.lowercase().orEmpty()
                    for ((key, rowView) in rowViews) {
                        val label = (rowView.tag as? String)
                            ?.lowercase().orEmpty()
                        rowView.visibility = if (
                            q.isEmpty() || key == "__best__" ||
                            label.contains(q) ||
                            key.lowercase().contains(q)
                        ) View.VISIBLE else View.GONE
                    }
                }
            },
        )
        val listener: () -> Unit = {
            view.post { if (sheet.isShowing) render() }
        }
        ConfigCatalog.addListener(listener)
        sheet.setOnDismissListener {
            ConfigCatalog.removeListener(listener)
        }
        // Fetch first when we have nothing to pick from —
        // started BEFORE the first render (v0.7.2) so that
        // render honestly shows loading (load() flips the
        // flag synchronously) instead of flashing empty/
        // vanished for a load that has not run yet. After
        // it finishes, the listener re-renders empty/
        // vanished if it came back with nothing.
        if (ConfigCatalog.checked.isEmpty() &&
            !ConfigCatalog.loading
        ) {
            ConfigCatalog.load(ctx, forceFetch = false)
        }
        render()
        sheet.show()
    }

    /** VPNBook country rows (US/CA/UK/DE/FR + best). */
    private fun setupVpnBook(view: View, locationsList: RecyclerView) {
        val container = view.findViewById<LinearLayout>(
            R.id.vpnbook_list,
        ) ?: return
        val countries = listOf("US", "CA", "GB", "DE", "FR")
        fun render() {
            container.removeAllViews()
            fun row(label: String, code: String?) {
                val selected = Prefs.vpnBookCountry == code &&
                    Prefs.selectedLocationId == "vpnbook"
                container.addView(TextView(requireContext()).apply {
                    text = (if (selected) "✓ " else "") + label
                    textSize = 15f
                    minHeight =
                        (48 * resources.displayMetrics.density).toInt()
                    gravity = android.view.Gravity.CENTER_VERTICAL
                    setTextColor(
                        ContextCompat.getColor(
                            requireContext(),
                            if (selected) {
                                R.color.ww_orange
                            } else {
                                R.color.ww_text
                            },
                        ),
                    )
                    if (selected) {
                        setTypeface(typeface, Typeface.BOLD)
                    }
                    setOnClickListener {
                        Prefs.vpnBookCountry = code
                        Prefs.selectedLocationId = "vpnbook"
                        locationsList.adapter?.notifyDataSetChanged()
                        render()
                        Toast.makeText(
                            requireContext(),
                            getString(
                                R.string.vpnbook_selected, label,
                            ) + appliesNextConnectSuffix(),
                            Toast.LENGTH_LONG,
                        ).show()
                    }
                })
            }
            row(getString(R.string.vpnbook_best_any), null)
            for (code in countries) {
                val name = app.wallweb.vpn.CountryNames
                    .shortName(code, resources.configuration.locales[0])
                row(
                    "${VpnGateCountry.flagEmoji(code)} $name",
                    code,
                )
            }
        }
        render()
    }

    /**
     * Honest per-method status on this network from existing Prefs
     * records (v0.6.3): last ping + age + success count of the most
     * recently successful method, else failure count, else
     * "not tested on this network yet" — never a dead dash.
     */
    private fun methodStatusText(candidateIds: List<String>): String {
        val ctx = context ?: return ""
        val key = NetworkIdentity.snapshot(ctx).key
        val statuses = Prefs.methodStatus(key, candidateIds)
        val best = candidateIds
            .mapNotNull { id -> statuses[id]?.let { id to it } }
            .filter { it.second.successes > 0 }
            .maxByOrNull { it.second.lastAtMs ?: 0L }
        if (best != null) {
            val (id, status) = best
            val name = Candidates.byId(id)?.plainNameRes?.let {
                getString(it)
            } ?: getString(R.string.method_byedpi)
            return name + ": " + getString(
                R.string.method_status_success,
                (status.lastPingMs ?: 0L).toInt(),
                ageText(status.lastAtMs ?: 0L),
                status.successes,
            )
        }
        val failures = statuses.values.sumOf { it.failures }
        return if (failures > 0) {
            getString(R.string.method_status_failures, failures)
        } else {
            getString(R.string.method_status_not_tested)
        }
    }

    private fun ageText(atMs: Long): String {
        val ageMs = (System.currentTimeMillis() - atMs).coerceAtLeast(0)
        val minutes = ageMs / 60_000
        return when {
            minutes < 1 -> getString(R.string.method_status_age_now)
            minutes < 60 -> getString(
                R.string.method_status_age_minutes, minutes.toInt(),
            )
            minutes < 60 * 24 -> getString(
                R.string.method_status_age_hours, (minutes / 60).toInt(),
            )
            else -> getString(
                R.string.method_status_age_days,
                (minutes / (60 * 24)).toInt(),
            )
        }
    }

    /**
     * Psiphon cannot be embedded without Psiphon Inc. sponsor
     * permission (requested by email 2026-12-12, waiting for their
     * reply). Say so plainly and link the official app; no
     * placeholder config, no fake route.
     */
    private fun showPsiphonDialog() {
        AlertDialog.Builder(requireContext())
            .setTitle(R.string.psiphon_title)
            .setMessage(R.string.psiphon_body)
            .setPositiveButton(R.string.psiphon_get_official) { _, _ ->
                val urls = listOf(
                    "https://play.google.com/store/apps/details?id=com.psiphon3.subscription",
                    "https://psiphon.ca/en/download",
                )
                for (url in urls) {
                    try {
                        startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(url)))
                        break
                    } catch (_: Throwable) {
                    }
                }
            }
            .setNegativeButton(R.string.probe_cancel, null)
            .show()
    }

    /** Tor exit country: Auto + curated list; picking one selects Tor. */
    private fun setupTorExit(view: View, locationsList: RecyclerView) {
        val container = view.findViewById<LinearLayout>(R.id.tor_exit_list)

        fun row(label: String, code: String?) {
            val selected = Prefs.torExitCountry == code &&
                Prefs.selectedLocationId == "tor"
            val textView = TextView(requireContext()).apply {
                text = (if (selected) "✓ " else "") + label
                textSize = 15f
                minHeight = (48 * resources.displayMetrics.density).toInt()
                gravity = android.view.Gravity.CENTER_VERTICAL
                setTextColor(
                    ContextCompat.getColor(
                        requireContext(),
                        if (selected) R.color.ww_orange else R.color.ww_text
                    )
                )
                if (selected) setTypeface(typeface, Typeface.BOLD)
                setOnClickListener {
                    Prefs.torExitCountry = code
                    Prefs.selectedLocationId = "tor"
                    locationsList.adapter?.notifyDataSetChanged()
                    setupTorExit(view, locationsList)
                    Toast.makeText(
                        requireContext(),
                        getString(R.string.tor_exit_selected, label) +
                            appliesNextConnectSuffix(),
                        Toast.LENGTH_LONG,
                    ).show()
                }
            }
            container.addView(textView)
        }

        container.removeAllViews()
        row(getString(R.string.tor_exit_auto), null)
        TorEngine.EXIT_COUNTRIES.forEach { code ->
            val name = app.wallweb.vpn.CountryNames
                .shortName(code, resources.configuration.locales[0])
            row("${VpnGateCountry.flagEmoji(code)} $name", code)
        }
    }

    /**
     * VPN Gate volunteer servers by country (Farham-approved exception).
     * Picking a country selects the VPN Gate location; Connect uses that
     * country's best server with failover to the next ones.
     */
    private fun setupVpnGate(view: View, locationsList: RecyclerView) {
        val container = view.findViewById<LinearLayout>(R.id.vpngate_list)
        val status = view.findViewById<TextView>(R.id.vpngate_status)
        val refresh = view.findViewById<Button>(R.id.vpngate_refresh)

        fun render(countries: List<VpnGateCountry>) {
            container.removeAllViews()
            // Best server overall (no country pinned).
            val anySelected = Prefs.vpnGateCountry == null &&
                Prefs.selectedLocationId == "vpngate"
            container.addView(TextView(requireContext()).apply {
                text = (if (anySelected) "✓ " else "") +
                    getString(R.string.vpngate_best_any)
                textSize = 15f
                minHeight = (48 * resources.displayMetrics.density).toInt()
                gravity = android.view.Gravity.CENTER_VERTICAL
                setTextColor(
                    ContextCompat.getColor(
                        requireContext(),
                        if (anySelected) R.color.ww_orange else R.color.ww_text
                    )
                )
                if (anySelected) setTypeface(typeface, Typeface.BOLD)
                setOnClickListener {
                    Prefs.vpnGateCountry = null
                    Prefs.selectedLocationId = "vpngate"
                    locationsList.adapter?.notifyDataSetChanged()
                    render(countries)
                    Toast.makeText(
                        requireContext(),
                        getString(
                            R.string.vpngate_selected,
                            getString(R.string.vpngate_best_any),
                        ) + appliesNextConnectSuffix(),
                        Toast.LENGTH_LONG,
                    ).show()
                }
            })
            countries.take(30).forEach { country ->
                val selected = Prefs.vpnGateCountry == country.countryShort &&
                    Prefs.selectedLocationId == "vpngate"
                // Feed ping, labeled as list ping — it is not a
                // measured ping from this phone (audit).
                val ping = if (country.bestPingMs == Long.MAX_VALUE) "—"
                else getString(
                    R.string.vpngate_list_ping, country.bestPingMs.toInt(),
                )
                val row = TextView(requireContext()).apply {
                    text = (if (selected) "✓ " else "") +
                        "${country.flag} " + app.wallweb.vpn.CountryNames.shortName(country.countryShort, resources.configuration.locales[0]) + " • " +
                        getString(R.string.vpngate_servers_count, country.servers.size) +
                        " • $ping"
                    textSize = 15f
                    minHeight = (48 * resources.displayMetrics.density).toInt()
                    gravity = android.view.Gravity.CENTER_VERTICAL
                    setTextColor(
                        ContextCompat.getColor(
                            requireContext(),
                            if (selected) R.color.ww_orange else R.color.ww_text
                        )
                    )
                    if (selected) setTypeface(typeface, Typeface.BOLD)
                    setOnClickListener {
                        Prefs.vpnGateCountry = country.countryShort
                        Prefs.selectedLocationId = "vpngate"
                        locationsList.adapter?.notifyDataSetChanged()
                        render(countries)
                        Toast.makeText(
                            requireContext(),
                            getString(
                                R.string.vpngate_selected,
                                "${country.flag} " + app.wallweb.vpn.CountryNames.shortName(country.countryShort, resources.configuration.locales[0]),
                            ) + appliesNextConnectSuffix(),
                            Toast.LENGTH_LONG,
                        ).show()
                    }
                }
                container.addView(row)
            }
        }

        fun load(fetchFresh: Boolean) {
            val appContext = requireContext().applicationContext
            refresh.isEnabled = false
            viewLifecycleOwner.lifecycleScope.launch {
              try {
                // Cached list first: never stare at "Loading…" if we have one.
                val cachedServers = withContext(Dispatchers.IO) {
                    runCatching { VpnGateFeed.cached(appContext) }.getOrDefault(emptyList())
                }
                if (cachedServers.isNotEmpty()) {
                    render(VpnGateFeed.countries(cachedServers))
                    status.visibility = View.VISIBLE
                    status.setText(
                        if (fetchFresh) R.string.vpngate_saved_list else R.string.vpngate_loading
                    )
                } else {
                    status.visibility = View.VISIBLE
                    status.setText(R.string.vpngate_loading)
                }
                // Fresh fetch with a hard UI cap; on timeout/failure keep the
                // cached list (or a clear error + retry when there is none).
                val freshResult = withTimeoutOrNull(VpnGateFeed.FETCH_TIMEOUT_MS) {
                    withContext(Dispatchers.IO) {
                        runCatching {
                            VpnGateFeed.fetchResult(
                                appContext, force = fetchFresh,
                            )
                        }.getOrNull()
                    }
                }
                val fresh = freshResult?.servers
                if (!isAdded) return@launch
                when {
                    !fresh.isNullOrEmpty() -> {
                        render(VpnGateFeed.countries(fresh))
                        // Salvaged partial is labelled
                        // (v0.7.5), not shown as a fresh
                        // complete list; a saved/seed
                        // list is labelled too (v0.7.6) —
                        // fromCache used to hide the
                        // status and read as a live fetch.
                        when {
                            freshResult?.salvagedPartial == true -> {
                                status.visibility = View.VISIBLE
                                status.text = getString(
                                    R.string.vpngate_partial_list,
                                    fresh.size,
                                )
                            }
                            freshResult?.fromCache == true -> {
                                status.visibility = View.VISIBLE
                                status.text = getString(
                                    R.string.vpngate_cached_list,
                                    fresh.size,
                                )
                            }
                            else -> {
                                status.visibility = View.GONE
                            }
                        }
                    }
                    cachedServers.isNotEmpty() -> {
                        status.visibility = View.VISIBLE
                        val ageH = VpnGateFeed.cacheAgeMs(appContext) / 3_600_000
                        status.text = if (ageH >= 1) {
                            getString(R.string.vpngate_saved_list_age, ageH)
                        } else {
                            getString(R.string.vpngate_saved_list_failed)
                        }
                    }
                    else -> {
                        container.removeAllViews()
                        status.visibility = View.VISIBLE
                        status.setText(R.string.vpngate_failed_no_cache)
                    }
                }
              } catch (e: kotlinx.coroutines.CancellationException) {
                throw e
              } catch (t: Throwable) {
                CrashLog.record("vpngate load", t)
                if (isAdded) {
                    status.visibility = View.VISIBLE
                    status.setText(
                        R.string.vpngate_failed_no_cache,
                    )
                }
              } finally {
                refresh.isEnabled = true
                if (isAdded) updateSections(view)
              }
            }
        }

        refresh.setOnClickListener { load(fetchFresh = true) }
        load(fetchFresh = false)
    }

    private sealed class Row {
        data class Header(val titleRes: Int) : Row()
        data class Location(val location: VpnLocation) : Row()
        object ByeDpi : Row()
        object DnsOnly : Row()
    }

    private class LocationAdapter(
        private val statusFor: (List<String>) -> String,
        private val onSelect: (VpnLocation) -> Unit,
        private val onUnavailable: (VpnLocation) -> Unit = {},
        private val onToggleByeDpi: () -> Unit = {},
        private val onOpenDns: () -> Unit = {},
    ) : RecyclerView.Adapter<RecyclerView.ViewHolder>() {

        // Grouped methods list (Farham v0.6.3): Recommended /
        // Foreign exit / Light (IP unchanged). Psiphon sits
        // in Foreign exit (v0.7.9), disabled: it changes the
        // IP when available, so Light was the wrong group.
        private val rows: List<Row> = buildList {
            fun loc(id: String) =
                Locations.all.first { it.id == id }
            add(Row.Header(R.string.loc_group_recommended))
            add(Row.Location(loc("auto")))
            add(Row.Location(loc("warp")))
            // v0.7.16 (Farham: chain card "not in the
            // options"): chain/config sat below the fold
            // in Foreign exit, pushed further down when
            // AmneziaWG joined Recommended — on the phone
            // he could not find/select them here at all.
            // They are primary methods: top of the list,
            // right under WARP, always visible.
            add(Row.Location(loc("chain")))
            add(Row.Location(loc("config")))
            add(Row.Location(loc("amneziawg")))
            add(Row.Header(R.string.loc_group_foreign))
            add(Row.Location(loc("foreign")))
            add(Row.Location(loc("vpngate")))
            add(Row.Location(loc("vpnbook")))
            add(Row.Location(loc("tor")))
            add(Row.Location(loc("psiphon")))
            add(Row.Header(R.string.loc_group_light))
            add(Row.ByeDpi)
            add(Row.DnsOnly)
        }

        class HeaderHolder(view: View) : RecyclerView.ViewHolder(view) {
            val title: TextView = view.findViewById(R.id.loc_header)
        }

        class Holder(view: View) : RecyclerView.ViewHolder(view) {
            val icon: android.widget.ImageView = view.findViewById(R.id.loc_icon)
            val name: TextView = view.findViewById(R.id.loc_name)
            val desc: TextView = view.findViewById(R.id.loc_desc)
            val status: TextView = view.findViewById(R.id.loc_status)
            val check: android.widget.ImageView = view.findViewById(R.id.loc_check)
        }

        override fun getItemViewType(position: Int): Int =
            if (rows[position] is Row.Header) 0 else 1

        override fun onCreateViewHolder(
            parent: ViewGroup,
            viewType: Int,
        ): RecyclerView.ViewHolder {
            val inflater = LayoutInflater.from(parent.context)
            return if (viewType == 0) {
                HeaderHolder(
                    inflater.inflate(
                        R.layout.item_location_header, parent, false,
                    ),
                )
            } else {
                Holder(
                    inflater.inflate(R.layout.item_location, parent, false),
                )
            }
        }

        override fun getItemCount(): Int = rows.size

        override fun onBindViewHolder(
            holder: RecyclerView.ViewHolder,
            position: Int,
        ) {
            when (val row = rows[position]) {
                is Row.Header -> (holder as HeaderHolder).title
                    .setText(row.titleRes)
                is Row.Location -> bindLocation(holder as Holder, row.location)
                Row.ByeDpi -> bindByeDpi(holder as Holder)
                Row.DnsOnly -> bindDnsOnly(holder as Holder)
            }
        }

        private fun bindLocation(holder: Holder, location: VpnLocation) {
            holder.icon.setImageResource(location.iconRes)
            val selected = location.id == Prefs.selectedLocationId
            holder.itemView.setBackgroundResource(
                if (selected) R.drawable.bg_card_selected
                else R.drawable.bg_card_clickable
            )
            holder.name.setText(location.nameRes)
            // Non-arm64 honesty (core audit P1): Chain/
            // Config/Tor/WARP cards dim with the
            // core-missing subtitle when their binary did
            // not ship for this ABI.
            val coreAvailable = CoreAvailability.locationAvailable(
                holder.itemView.context, location.kind,
            )
            val available = location.available && coreAvailable
            if (!coreAvailable) {
                holder.desc.setText(R.string.error_core_missing)
            } else if (location.kind == LocationKind.CHAIN ||
                location.kind == LocationKind.CONFIG
            ) {
                val picked = if (location.kind == LocationKind.CHAIN) {
                    Prefs.chainCountry
                } else {
                    Prefs.configCountry
                }
                val ctx = holder.itemView.context
                holder.desc.text = ctx.getString(location.descRes) +
                    " • " + if (picked == null) {
                        ctx.getString(R.string.home_country_auto_hint)
                    } else {
                        "${VpnGateCountry.flagEmoji(picked)} " +
                            app.wallweb.vpn.CountryNames
                                .shortName(
                                    picked,
                                    ctx.resources.configuration.locales[0],
                                ) +
                            " • " + ctx.getString(
                                R.string.home_country_pick_hint,
                            )
                    }
            } else {
                holder.desc.setText(location.descRes)
            }
            if (available) {
                val ids = Candidates.forSelection(
                    location.kind, Prefs.warpModeEnum,
                ).map { it.id }
                holder.status.text = statusFor(ids)
                holder.status.visibility = View.VISIBLE
            } else {
                holder.status.visibility = View.GONE
            }
            holder.check.visibility =
                if (selected && available) View.VISIBLE else View.GONE
            // Token dim instead of whole-row alpha
            // (v0.7.23 M13 contrast).
            holder.itemView.alpha = 1f
            holder.name.setTextColor(
                ContextCompat.getColor(
                    holder.itemView.context,
                    if (available) {
                        R.color.ww_text
                    } else {
                        R.color.ww_on_disabled
                    },
                ),
            )
            holder.itemView.setOnClickListener {
                if (available) {
                    onSelect(location)
                } else {
                    onUnavailable(location)
                }
            }
        }

        private fun bindByeDpi(holder: Holder) {
            holder.icon.setImageResource(R.drawable.ic_waves)
            val enabled = Prefs.byeDpiEnabled
            holder.itemView.setBackgroundResource(
                if (enabled) R.drawable.bg_card_selected
                else R.drawable.bg_card_clickable
            )
            holder.name.setText(R.string.settings_byedpi)
            holder.desc.setText(R.string.settings_byedpi_desc)
            holder.status.text = statusFor(listOf("byedpi"))
            holder.status.visibility = View.VISIBLE
            holder.check.visibility =
                if (enabled) View.VISIBLE else View.GONE
            holder.itemView.alpha = 1f
            holder.itemView.setOnClickListener { onToggleByeDpi() }
        }

        private fun bindDnsOnly(holder: Holder) {
            holder.icon.setImageResource(R.drawable.ic_shield)
            holder.itemView.setBackgroundResource(
                R.drawable.bg_card_clickable
            )
            holder.name.setText(R.string.method_dns)
            holder.desc.setText(R.string.dns_only_desc)
            holder.status.visibility = View.GONE
            holder.check.visibility = View.GONE
            holder.itemView.alpha = 1f
            holder.itemView.setOnClickListener { onOpenDns() }
        }
    }
}
