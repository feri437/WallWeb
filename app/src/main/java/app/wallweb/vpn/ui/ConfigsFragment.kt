package app.wallweb.vpn.ui

import android.app.Activity
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.widget.Button
import android.widget.CheckBox
import android.widget.LinearLayout
import android.widget.ProgressBar
import android.widget.TextView
import android.widget.Toast
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AlertDialog
import androidx.core.content.ContextCompat
import androidx.fragment.app.Fragment
import androidx.lifecycle.lifecycleScope
import androidx.recyclerview.widget.LinearLayoutManager
import androidx.recyclerview.widget.RecyclerView
import app.wallweb.vpn.ConnectionState
import app.wallweb.vpn.CrashLog
import app.wallweb.vpn.DiagLog
import app.wallweb.vpn.R
import app.wallweb.vpn.VpnState
import app.wallweb.vpn.configs.CheckedConfig
import app.wallweb.vpn.configs.ConfigChecker
import app.wallweb.vpn.Prefs
import app.wallweb.vpn.configs.ConfigCatalog
import app.wallweb.vpn.configs.IpInfo
import app.wallweb.vpn.configs.IpInfoLookup
import app.wallweb.vpn.vpn.WallWebVpnService
import app.wallweb.vpn.vpngate.VpnGateCountry
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * «کانفیگ‌ها» — public V2Ray configs section (Farham's explicit order
 * 2026-12-12, the one exception to free-methods-only). Fetches from
 * public sources, validates every link (parse + TCP ping), groups by
 * country, shows ipin.io-style IP type/risk badge, tap to connect via
 * Xray core. Public servers, unknown operators — warned in UI.
 *
 * The fragment is recreated on every tab switch, so list state, the
 * load/ping jobs and the pending-permission config live in retained
 * (companion) state: switching tabs mid-load must not start a second
 * concurrent load/batch, and filters survive the switch.
 */
class ConfigsFragment : Fragment() {

    /** Shared catalog (also feeds Methods picker + connect). */
    private val checked: List<CheckedConfig>
        get() = ConfigCatalog.checked
    // null = all, "" = unknown-country chip (v0.7.9),
    // otherwise an ISO country code.
    private var selectedCountry: String?
        get() = retainedSelectedCountry
        set(value) { retainedSelectedCountry = value }
    private var searchQuery: String
        get() = retainedSearchQuery
        set(value) { retainedSearchQuery = value }
    private var showDead: Boolean
        get() = retainedShowDead
        set(value) { retainedShowDead = value }
    private var pendingConfig: CheckedConfig?
        get() = retainedPendingConfig
        set(value) { retainedPendingConfig = value }

    /** Application context captured while attached; safe after detach. */
    private var appContext: Context? = null

    private var adapter: ConfigAdapter? = null

    // Identity tokens so onDestroyView only clears callbacks it set.
    private var myRefresh: (() -> Unit)? = null
    private var myProgress: ((Int, Int, Boolean) -> Unit)? = null

    private val vpnPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult(),
    ) { result ->
        // Consent answered: the persisted pending config
        // has served its purpose either way (v0.7.8).
        val persistedChain = Prefs.pendingConfig()?.chain
        Prefs.clearPendingConfig()
        if (result.resultCode == Activity.RESULT_OK) {
            pendingConfig?.let {
                startConfigService(
                    it, persistedChain ?: chainEnabled(),
                )
            }
        } else {
            context?.let {
                Toast.makeText(
                    it, R.string.vpn_permission_denied, Toast.LENGTH_LONG,
                ).show()
            }
        }
        pendingConfig = null
    }

    override fun onCreateView(
        inflater: LayoutInflater, container: ViewGroup?,
        savedInstanceState: Bundle?,
    ): View = inflater.inflate(R.layout.fragment_configs, container, false)

    override fun onViewCreated(view: View, savedInstanceState: Bundle?) {
        appContext = view.context.applicationContext
        // Restore a pending permission config across recreation
        // (process death keeps only the key; the item is re-found in
        // the retained list when it still exists).
        if (pendingConfig == null) {
            savedInstanceState?.getString(KEY_PENDING)?.let { key ->
                pendingConfig = checked.firstOrNull {
                    it.config.dedupeKey == key
                }
            }
        }
        // Persisted pending config (v0.7.8): process death
        // during VPN consent left only the key, and the
        // catalog is empty after death, so the restore
        // above found nothing. Re-run the restore after
        // the catalog load completes.
        restorePendingConfig()
        val list = view.findViewById<RecyclerView>(R.id.configs_list)
        list.layoutManager = LinearLayoutManager(view.context)
        val configAdapter = ConfigAdapter(emptyList(), ::showDetail)
        adapter = configAdapter
        list.adapter = configAdapter
        view.findViewById<Button>(R.id.configs_refresh)
            .setOnClickListener { load(forceFetch = true, fromUser = true) }
        view.findViewById<Button>(R.id.configs_real_ping)
            .setOnClickListener { realPingAll(view) }
        val searchBox = view.findViewById<android.widget.EditText>(
            R.id.configs_search,
        )
        searchBox.setText(searchQuery)
        searchBox.addTextChangedListener(
            object : android.text.TextWatcher {
                override fun beforeTextChanged(
                    s: CharSequence?, a: Int, b: Int, c: Int,
                ) {}
                override fun onTextChanged(
                    s: CharSequence?, a: Int, b: Int, c: Int,
                ) {
                    searchQuery = s?.toString().orEmpty()
                    render(view)
                }
                override fun afterTextChanged(
                    s: android.text.Editable?,
                ) {}
            },
        )
        val showDeadBox = view.findViewById<CheckBox>(R.id.configs_show_dead)
        showDeadBox.isChecked = showDead
        showDeadBox.setOnCheckedChangeListener { _, isChecked ->
            showDead = isChecked
            render(view)
        }
        val chainBox = view.findViewById<CheckBox>(R.id.configs_chain)
        // Two-way sync with the Methods chain/config entries
        // (v0.6.5): the toggle reflects the selected method,
        // and flipping it selects that method — previously it
        // only flipped a flag Home/Connect ignored.
        chainBox.isChecked = chainEnabled()
        chainBox.setOnCheckedChangeListener { _, isChecked ->
            Prefs.configChainEnabled = isChecked
            if (isChecked) {
                Prefs.selectedLocationId = "chain"
            } else if (Prefs.selectedLocationId == "chain") {
                Prefs.selectedLocationId = "config"
            }
        }
        // Catalog callbacks point at the currently visible view;
        // progressive partials re-render grouping/chips live.
        // Coalesce renders (v0.7.16): progressive country
        // publishes arrive in bursts; a full chips+rows
        // rebuild per publish flooded the main thread
        // and grouping never visibly landed. At most one
        // render per 400 ms, trailing render guaranteed.
        var renderScheduled = false
        val refresh = {
            view.post {
                if (isAdded && this.view === view &&
                    !renderScheduled
                ) {
                    renderScheduled = true
                    view.postDelayed({
                        renderScheduled = false
                        if (isAdded && this.view === view) {
                            render(view)
                        }
                    }, 400)
                }
            }
            Unit
        }
        myRefresh = refresh
        ConfigCatalog.addListener(refresh)
        val progress = { done: Int, total: Int, isPing: Boolean ->
            view.post {
                if (!isAdded || this.view !== view) return@post
                view.findViewById<TextView>(R.id.configs_status).text =
                    getString(
                        if (isPing) {
                            R.string.configs_real_ping_running
                        } else {
                            R.string.configs_checking
                        },
                        done, total,
                    )
            }
            Unit
        }
        myProgress = progress
        ConfigCatalog.setProgressListener(progress)
        // Farham: auto-load ONLY the first time; afterwards the list
        // refreshes only via the Refresh button (no auto-refresh on
        // every tab entry). A retained job already running (tab
        // switch mid-load) just re-renders with its progress.
        when {
            ConfigCatalog.loading || ConfigCatalog.pinging ->
                render(view)
            ConfigCatalog.loaded -> {
                DiagLog.log(
                    "configs tab entry reuse",
                    "total=${ConfigCatalog.checked.size} " +
                        "alive=${ConfigCatalog.counters.alive} " +
                        "no fetch",
                )
                render(view)
            }
            retainedAutoLoadAttempted -> render(view)
            else -> {
                retainedAutoLoadAttempted = true
                load(forceFetch = false, fromUser = false)
            }
        }
    }

    override fun onDestroyView() {
        myRefresh?.let { ConfigCatalog.removeListener(it) }
        if (myProgress != null) {
            ConfigCatalog.setProgressListener(null)
        }
        myRefresh = null
        myProgress = null
        adapter = null
        super.onDestroyView()
    }

    override fun onSaveInstanceState(outState: Bundle) {
        super.onSaveInstanceState(outState)
        pendingConfig?.let {
            outState.putString(KEY_PENDING, it.config.dedupeKey)
        }
    }

    /**
     * Restore a config tapped before VPN consent when the
     * process died during the consent dialog (v0.7.8).
     * Waits for the catalog load to complete, then either
     * connects (consent was granted) or re-asks consent.
     * Cleared after restore, not-found, or timeout.
     * Skipped while a live pending config exists (normal
     * consent flow — its result handler owns it).
     */
    private fun restorePendingConfig() {
        if (pendingConfig != null) return
        val persisted = Prefs.pendingConfig() ?: return
        val ageMs = System.currentTimeMillis() - persisted.atMs
        if (ageMs !in 0..PENDING_TIMEOUT_MS) {
            Prefs.clearPendingConfig()
            return
        }
        if (retainedRestoreKey == persisted.configKey) return
        retainedRestoreKey = persisted.configKey
        // Intent epoch at capture (v0.7.9): the catalog wait
        // below can take minutes; if the user connects or
        // stops anything meanwhile, their newer intent wins
        // and this restore must not auto-connect over it —
        // even if state is DISCONNECTED again by then
        // (connect-then-stop), which the state check alone
        // cannot see.
        val intentEpochAtCapture = VpnState.intentEpoch
        lifecycleScope.launch {
            try {
                val app = appContext ?: return@launch
                val item = withContext(Dispatchers.IO) {
                    ConfigCatalog.ensureLoadedBlocking(
                        app,
                        System.currentTimeMillis() + 180_000,
                    ).firstOrNull {
                        it.config.dedupeKey == persisted.configKey
                    }
                }
                if (!isAdded) return@launch
                // Re-checks after the catalog wait (v0.7.9):
                // intent moved, the 10 min consent window
                // expired DURING the wait, or a different
                // pending config replaced ours — abort.
                // Only clear when it is still our pending
                // entry; never clear a newer tap's.
                val stillOurs =
                    Prefs.pendingConfig()?.configKey ==
                        persisted.configKey
                val ageAfterWaitMs =
                    System.currentTimeMillis() - persisted.atMs
                if (VpnState.intentEpoch != intentEpochAtCapture ||
                    ageAfterWaitMs !in 0..PENDING_TIMEOUT_MS ||
                    !stillOurs
                ) {
                    if (stillOurs) Prefs.clearPendingConfig()
                    return@launch
                }
                if (item == null) {
                    // Config rotated out of the catalog:
                    // honest dead end, clear and stop.
                    Prefs.clearPendingConfig()
                    return@launch
                }
                if (VpnState.state.value !=
                    ConnectionState.DISCONNECTED
                ) {
                    Prefs.clearPendingConfig()
                    return@launch
                }
                val ctx = context ?: return@launch
                val prepareIntent = try {
                    VpnService.prepare(ctx)
                } catch (_: Throwable) {
                    null
                }
                if (prepareIntent == null) {
                    Prefs.clearPendingConfig()
                    startConfigService(item, persisted.chain)
                } else {
                    // Consent never completed: ask again,
                    // keeping the persisted pending config
                    // for another death during the dialog.
                    pendingConfig = item
                    Prefs.savePendingConfig(
                        item.config.dedupeKey, persisted.chain,
                    )
                    vpnPermissionLauncher.launch(prepareIntent)
                }
            } catch (e: CancellationException) {
                throw e
            } catch (t: Throwable) {
                CrashLog.record("restorePendingConfig", t)
            } finally {
                if (retainedRestoreKey == persisted.configKey) {
                    retainedRestoreKey = null
                }
            }
        }
    }

    private fun load(forceFetch: Boolean, fromUser: Boolean) {
        val app = context?.applicationContext ?: appContext ?: return
        val started = ConfigCatalog.load(app, forceFetch)
        if (!started && fromUser) {
            Toast.makeText(app, R.string.configs_busy, Toast.LENGTH_SHORT)
                .show()
        }
        view?.let { render(it) }
    }

    /**
     * v2rayNG-style real ping for every alive config (Farham
     * order) via the shared catalog, so the Methods picker
     * sees the same best-real-ping order.
     */
    private fun realPingAll(view: View) {
        val app = context?.applicationContext ?: appContext ?: return
        if (checked.none { it.alive }) return
        val started = ConfigCatalog.realPingAll(app)
        if (!started) {
            Toast.makeText(app, R.string.configs_busy, Toast.LENGTH_SHORT)
                .show()
        }
        render(view)
    }

    private fun render(view: View) {
        if (!isAdded) return
        val status = view.findViewById<TextView>(R.id.configs_status)
        val loading = ConfigCatalog.loading
        val pinging = ConfigCatalog.pinging
        view.findViewById<Button>(R.id.configs_refresh).isEnabled =
            !loading && !pinging
        view.findViewById<Button>(R.id.configs_real_ping).isEnabled =
            !loading && !pinging &&
                checked.any { it.alive }
        // IR rows/chips/counts stay visible (v0.7.2) so
        // the visible count is honest; only Connect is
        // excluded for them (detail dialog + connect()).
        val alive = checked.count { it.alive }
        val countries = checked
            .filter { it.alive }
            .mapNotNull { it.groupCountryCode }
            .distinct().size
        // Vanished selection (v0.7.9): the selected country
        // rotated out of the (finished) catalog — reset to
        // All instead of an empty list under a chip that no
        // longer exists. Not during load: partials may not
        // have published that country yet. Honors showDead
        // (v0.7.10): with dead rows shown, a country whose
        // configs all died still has visible rows, so the
        // selection must not reset away from them.
        if (!loading && selectedCountry != null &&
            checked.none {
                (showDead || it.alive) &&
                    (if (selectedCountry == UNKNOWN_COUNTRY) {
                        it.groupCountryCode == null
                    } else {
                        it.groupCountryCode == selectedCountry
                    })
            }
        ) {
            selectedCountry = null
        }
        status.text = when {
            loading && checked.isEmpty() ->
                getString(R.string.configs_loading)
            // Locating countries (v0.7.14): say grouping
            // is in progress with live counts instead of
            // a bare progress line over an all-Unknown
            // list (phone screenshot).
            loading && checked.isNotEmpty() &&
                checked.any { it.alive && it.groupCountryCode == null } ->
                getString(
                    R.string.configs_locating,
                    checked.count {
                        it.alive && it.groupCountryCode != null
                    },
                    checked.count {
                        it.alive && it.groupCountryCode == null
                    },
                )
            loading || pinging -> status.text.ifBlank {
                getString(R.string.configs_loading)
            }
            checked.isEmpty() -> getString(R.string.configs_empty)
            else -> getString(
                R.string.configs_counter_line,
                checked.size,
                alive,
                // Dead excludes unchecked/unsupported (v0.6.6).
                ConfigCatalog.counters.dead, countries,
                // Alive-only, like the country count beside
                // it (v0.7.9): dead/unchecked unknowns made
                // the counter line inconsistent with chips.
                checked.count { it.alive && it.groupCountryCode == null },
            ) + run {
                // Age label (v0.7.23): a restored saved
                // list says how old it is instead of
                // reading as fresh.
                val savedAt = ConfigCatalog.counters.savedAtMs
                val ageH = if (savedAt > 0) {
                    (System.currentTimeMillis() - savedAt) /
                        3_600_000
                } else {
                    0
                }
                if (ageH >= 1) {
                    "\n" + getString(
                        R.string.configs_age_label,
                        ageH.toInt(),
                    )
                } else {
                    ""
                }
            }
        }
        renderChips(view)
        val query = searchQuery.trim().lowercase()
        val visible = checked.filter { item ->
            (query.isEmpty() ||
                item.config.name.lowercase().contains(query) ||
                item.config.protocol.lowercase().contains(query) ||
                (item.groupCountryCode?.lowercase()
                    ?.contains(query) == true) ||
                (item.groupCountryCode?.let { cc ->
                    app.wallweb.vpn.CountryNames.shortName(
                        cc, java.util.Locale("fa"),
                    ).lowercase().contains(query) ||
                        app.wallweb.vpn.CountryNames.shortName(
                            cc, java.util.Locale.ENGLISH,
                        ).lowercase().contains(query)
                } == true) ||
                item.config.server.lowercase().contains(query)) &&
            (showDead || item.alive) &&
                (selectedCountry == null ||
                    (selectedCountry == UNKNOWN_COUNTRY &&
                        item.groupCountryCode == null) ||
                    item.groupCountryCode == selectedCountry)
        }
        // Group by country: best ping first inside, countries by
        // their best ping; unknown country last.
        val grouped = visible.groupBy { it.groupCountryCode }
        val rows = mutableListOf<ConfigRow>()
        val orderedCountries = grouped.keys.sortedWith(
            compareBy<String?> { if (it == null) 1 else 0 }
                .thenBy { code ->
                    grouped[code]?.minOfOrNull {
                        it.realDelayMs ?: it.tcpPingMs ?: Long.MAX_VALUE
                    } ?: Long.MAX_VALUE
                }
                .thenBy { it ?: "ZZ" },
        )
        for (code in orderedCountries) {
            val items = grouped[code].orEmpty().sortedWith(
                compareBy<CheckedConfig> {
                    when {
                        it.realDelayMs != null -> 0
                        it.realDelayFailed -> 2
                        else -> 1
                    }
                }.thenBy {
                    it.realDelayMs ?: it.tcpPingMs ?: Long.MAX_VALUE
                }.thenBy { it.config.dedupeKey },
            )
            val flag = code?.let { VpnGateCountry.flagEmoji(it) } ?: "🌐"
            // Header name (v0.7.0): first non-null name in
            // the group (first row may carry only a code),
            // then the Locale display name, then the code.
            // Short common name (v0.7.17), same as picker.
            val name = code?.let {
                val locale = try {
                    resources.configuration.locales[0]
                } catch (_: Throwable) {
                    java.util.Locale.getDefault()
                }
                app.wallweb.vpn.CountryNames.shortName(it, locale)
            } ?: getString(R.string.configs_unknown_country)
            rows += ConfigRow.Header("$flag $name (${items.size})")
            rows += items.map { ConfigRow.Item(it) }
        }
        // Single adapter, rows swapped in place, scroll preserved.
        val list = view.findViewById<RecyclerView>(R.id.configs_list)
        val current = adapter ?: return
        val scrollState = list.layoutManager?.onSaveInstanceState()
        current.submit(rows)
        if (scrollState != null && rows.isNotEmpty()) {
            list.layoutManager?.onRestoreInstanceState(scrollState)
        }
    }

    private fun renderChips(view: View) {
        val container = view.findViewById<LinearLayout>(
            R.id.configs_country_chips,
        )
        val ctx = container.context
        container.removeAllViews()
        val countries = checked.filter { it.alive }
            .groupingBy { it.groupCountryCode }.eachCount()
            .entries.sortedWith(
                compareByDescending<Map.Entry<String?, Int>> {
                    it.value
                }.thenBy { it.key ?: "ZZ" },
            )
        fun chip(label: String, code: String?) {
            val button = Button(
                ctx, null, 0, R.style.Widget_WallWeb_Button_Chip,
            ).apply {
                text = label
                isAllCaps = false
                // Programmatic Button inherits the filled
                // primary style (v0.7.11 audit): orange text
                // on orange was invisible. Clear tint, use
                // container surface; selected gets primary
                // container + bold.
                // v0.7.20 audit: use designed chip drawables
                // (pressed/focused states + pill shape)
                // instead of a flat tint that killed states.
                backgroundTintList = null
                setBackgroundResource(
                    if (selectedCountry == code) {
                        R.drawable.bg_chip_selected
                    } else {
                        R.drawable.bg_chip
                    },
                )
                layoutParams = LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.WRAP_CONTENT,
                    LinearLayout.LayoutParams.WRAP_CONTENT,
                ).apply {
                    marginEnd =
                        (8 * resources.displayMetrics.density).toInt()
                }
                if (selectedCountry == code) {
                    setTypeface(
                        typeface, android.graphics.Typeface.BOLD,
                    )
                }
                minHeight = (48 * resources.displayMetrics.density).toInt()
                setTextColor(
                    ContextCompat.getColor(
                        ctx,
                        if (selectedCountry == code) {
                            R.color.ww_orange
                        } else {
                            R.color.ww_text
                        },
                    ),
                )
                setOnClickListener {
                    selectedCountry = code
                    render(view)
                }
            }
            container.addView(button)
        }
        chip(getString(R.string.configs_all_countries), null)
        for ((code, count) in countries) {
            if (code == null) {
                // Unknown-country chip (v0.7.9): alive
                // unknowns were counted and grouped but
                // had no chip to filter by.
                chip(
                    "🌐 " + getString(
                        R.string.configs_unknown_country,
                    ) + " ($count)",
                    UNKNOWN_COUNTRY,
                )
            } else {
                chip(
                    "${VpnGateCountry.flagEmoji(code)} $code ($count)",
                    code,
                )
            }
        }
    }

    /** ipin.io-style detail card + real-delay test + connect. */
    private fun showDetail(item: CheckedConfig) {
        val ctx = context ?: return
        val container = LinearLayout(ctx).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(48, 24, 48, 8)
        }
        val body = TextView(ctx).apply { textSize = 14f }
        container.addView(body)
        val riskBar = ProgressBar(
            ctx, null, android.R.attr.progressBarStyleHorizontal,
        ).apply {
            max = 100
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, 24,
            ).apply { topMargin = 12 }
        }
        container.addView(riskBar)
        val note = TextView(ctx).apply {
            text = getString(R.string.ip_risk_note)
            textSize = 11f
            setPadding(0, 12, 0, 0)
        }
        container.addView(note)

        // Merged dialog state: the real-delay result and the full IP
        // lookup arrive independently and must not erase each other.
        var currentInfo: IpInfo? = item.ipInfo
        var currentDelay: Long? = item.realDelayMs

        // IR exit can never leave Iran (v0.7.2): the
        // service proof rejects an IR exit, so Connect
        // is excluded here like the picker/candidates
        // already exclude IR — with an honest label.
        // currentInfo is authoritative once the lookup
        // lands (a valid new code wins over the batch).
        fun isIrExit(): Boolean =
            (currentInfo?.countryCode ?: item.groupCountryCode)
                .equals("IR", ignoreCase = true)

        fun renderInfo() {
            val info = currentInfo
            val flag = info?.countryCode?.let {
                VpnGateCountry.flagEmoji(it)
            } ?: "🌐"
            val location = listOfNotNull(
                info?.countryName, info?.region, info?.city,
            ).joinToString(", ").ifEmpty { "?" }
            body.text = buildString {
                appendLine("${item.config.name}")
                appendLine(
                    "${item.config.protocol.uppercase()} • " +
                        "${item.config.server}:${item.config.port} • " +
                        item.config.source,
                )
                appendLine("IP: ${item.serverIp ?: "?"}")
                appendLine(typeLabel(ctx, info?.typeBadge))
                appendLine("${ctx.getString(R.string.ip_location)}: $flag $location")
                appendLine(
                    "${ctx.getString(R.string.ip_network_range)}: " +
                        "${info?.networkRange ?: "?"}",
                )
                appendLine(
                    "${ctx.getString(R.string.ip_type_label)}: " +
                        nativeLabel(ctx, info?.nativeLabel),
                )
                appendLine("ASN: ${info?.asn ?: "?"} ${info?.org ?: ""}")
                appendLine(
                    "${ctx.getString(R.string.ip_risk_score)}: " +
                        "${info?.riskScore?.takeIf { it >= 0 } ?: "?"} — ${riskLabel(ctx, info)}",
                )
                currentDelay?.let { delay ->
                    appendLine(
                        ctx.getString(
                            R.string.config_real_delay_result, delay,
                        ),
                    )
                }
                if (isIrExit()) {
                    appendLine(
                        ctx.getString(R.string.config_ir_no_connect),
                    )
                }
            }
            // Unknown risk: empty neutral bar, never a green "0".
            riskBar.progress = info?.riskScore?.coerceAtLeast(0) ?: 0
            riskBar.progressTintList = android.content.res.ColorStateList
                .valueOf(
                    ContextCompat.getColor(
                        ctx,
                        when {
                            info == null || info.riskScore < 0 ->
                                R.color.ww_text_dim
                            info.riskScore < 34 -> R.color.ww_green
                            info.riskScore <= 66 -> R.color.ww_orange
                            else -> R.color.ww_red
                        },
                    ),
                )
        }
        renderInfo()

        val dialog = AlertDialog.Builder(ctx)
            .setTitle(R.string.config_detail)
            .setView(container)
            .setPositiveButton(R.string.config_connect) { _, _ ->
                if (isIrExit()) {
                    Toast.makeText(
                        ctx, R.string.config_ir_no_connect,
                        Toast.LENGTH_LONG,
                    ).show()
                } else {
                    // Carry the lookup-merged country so
                    // connect()'s IR guard sees the same
                    // country this dialog judged by.
                    connect(item.copy(ipInfo = currentInfo ?: item.ipInfo))
                }
            }
            .setNeutralButton(R.string.config_real_delay, null)
            .setNegativeButton(R.string.probe_cancel, null)
            .create()
        dialog.show()
        // Dead/unsupported configs get no Connect button
        // (v0.6.6): it could only fail. IR exits likewise
        // (v0.7.2), labelled in the body above.
        fun refreshConnectButton() {
            // Both ways (v0.7.3): a lookup that clears a
            // batch IR (valid other code wins the merge)
            // must bring Connect back, not only hide it
            // when IR is revealed.
            dialog.getButton(AlertDialog.BUTTON_POSITIVE)
                .visibility = if (!item.alive || isIrExit()) {
                    View.GONE
                } else {
                    View.VISIBLE
                }
        }
        refreshConnectButton()
        dialog.getButton(AlertDialog.BUTTON_NEUTRAL).setOnClickListener {
            val button = dialog.getButton(AlertDialog.BUTTON_NEUTRAL)
            button.isEnabled = false
            button.text = getString(R.string.config_real_delay_running)
            lifecycleScope.launch {
              try {
                val app = ctx.applicationContext
                val result = withContext(Dispatchers.IO) {
                    ConfigChecker.realDelay(app, item.config, serverIp = item.serverIp)
                }
                if (!isAdded) return@launch
                button.isEnabled = true
                button.text = getString(R.string.config_real_delay)
                when (result) {
                    is ConfigChecker.RealDelayResult.Tested -> {
                        // Record failure too (v0.7.3):
                        // recordRealDelay marks
                        // realDelayFailed on null, so the
                        // row badge/sort stop showing a
                        // stale ping as if the detail test
                        // had never run. A stale success
                        // in the body is cleared the same
                        // way.
                        currentDelay = result.delayMs
                        ConfigCatalog.recordRealDelay(
                            item, result.delayMs,
                        )
                        renderInfo()
                        if (result.delayMs == null) {
                            Toast.makeText(
                                ctx,
                                R.string.config_real_delay_failed,
                                Toast.LENGTH_LONG,
                            ).show()
                        }
                    }
                    is ConfigChecker.RealDelayResult.Untested -> {
                        // No test ran (v0.7.6): omit —
                        // keep the previous delay/badge,
                        // never mark the config failed
                        // for a missing core/deadline cut.
                        Toast.makeText(
                            ctx,
                            R.string.config_real_delay_untested,
                            Toast.LENGTH_LONG,
                        ).show()
                    }
                }
              } catch (e: kotlinx.coroutines.CancellationException) {
                throw e
              } catch (t: Throwable) {
                CrashLog.record("config real delay", t)
                if (isAdded) {
                    Toast.makeText(
                        ctx, R.string.action_failed,
                        Toast.LENGTH_LONG,
                    ).show()
                }
              } finally {
                // Button always restored (v0.7.23 M17).
                if (isAdded) {
                    button.isEnabled = true
                    button.text =
                        getString(R.string.config_real_delay)
                }
              }
            }
        }
        // Full ipin-style lookup (network range etc.) on demand.
        val ip = item.serverIp
        if (ip != null && item.ipInfo?.networkRange == null) {
            lifecycleScope.launch {
                val app = ctx.applicationContext
                val full = withContext(Dispatchers.IO) {
                    IpInfoLookup.lookup(app, ip)
                }
                if (!isAdded || full == null) return@launch
                // Null-code lookup keeps the batch country
                // on screen too (v0.7.1), same merge the
                // catalog applies in recordIpInfo.
                currentInfo = IpInfoLookup
                    .mergeCountryFallback(currentInfo, full)
                ConfigCatalog.recordIpInfo(item, full)
                renderInfo()
                // Lookup may reveal an IR exit the batch
                // had not (v0.7.2): drop Connect then too.
                refreshConnectButton()
            }
        }
    }

    private fun typeLabel(ctx: Context, badge: String?): String = ctx.getString(
        when (badge) {
            "Data Center" -> R.string.ip_type_datacenter
            "Residential" -> R.string.ip_type_residential
            "Mobile" -> R.string.ip_type_mobile
            else -> R.string.ip_type_unknown
        },
    )

    private fun nativeLabel(ctx: Context, label: String?): String = ctx.getString(
        when (label) {
            "Likely Native" -> R.string.ip_native
            "Likely Non-native" -> R.string.ip_non_native
            // Unknown must not assert non-native.
            else -> R.string.ip_native_unknown
        },
    )

    private fun riskLabel(ctx: Context, info: IpInfo?): String = ctx.getString(
        when {
            info == null || info.riskScore < 0 -> R.string.ip_risk_unknown
            info.riskScore < 34 -> R.string.ip_risk_low
            info.riskScore <= 66 -> R.string.ip_risk_medium
            else -> R.string.ip_risk_high
        },
    )

    /** Chain on/off as the toggle shows it: the
     *  selected location decides, the flag only
     *  breaks the tie for other locations. */
    private fun chainEnabled(): Boolean =
        Prefs.selectedLocationId == "chain" ||
            (Prefs.selectedLocationId != "config" &&
                Prefs.configChainEnabled)

    private fun connect(item: CheckedConfig) {
        val ctx = context ?: return
        // IR exit excluded from connect (v0.7.2), same
        // as picker/candidates; rows stay visible.
        if (item.groupCountryCode.equals("IR", ignoreCase = true)) {
            Toast.makeText(
                ctx, R.string.config_ir_no_connect, Toast.LENGTH_LONG,
            ).show()
            return
        }
        // UI guard only (the service gate is authoritative): never
        // silently replace a live/connecting session from here.
        if (VpnState.state.value != ConnectionState.DISCONNECTED) {
            Toast.makeText(
                ctx, R.string.config_already_busy, Toast.LENGTH_LONG,
            ).show()
            return
        }
        try {
            val prepareIntent = VpnService.prepare(ctx)
            if (prepareIntent != null) {
                pendingConfig = item
                // Persist by key (v0.7.8) so process death
                // during the consent dialog does not lose
                // the tapped config.
                Prefs.savePendingConfig(
                    item.config.dedupeKey, chainEnabled(),
                )
                vpnPermissionLauncher.launch(prepareIntent)
            } else {
                Prefs.clearPendingConfig()
                startConfigService(item)
            }
        } catch (t: Throwable) {
            CrashLog.record("config VpnService.prepare", t)
            Toast.makeText(
                ctx, R.string.error_connect_failed, Toast.LENGTH_LONG,
            ).show()
        }
    }

    private fun startConfigService(
        item: CheckedConfig,
        chain: Boolean = chainEnabled(),
    ) {
        val ctx = context ?: appContext ?: return
        if (VpnState.state.value != ConnectionState.DISCONNECTED) {
            Toast.makeText(
                ctx, R.string.config_already_busy, Toast.LENGTH_LONG,
            ).show()
            return
        }
        try {
            val intent = Intent(ctx, WallWebVpnService::class.java)
                .setAction(WallWebVpnService.ACTION_START_CONFIG)
                .putExtra(
                    WallWebVpnService.EXTRA_CONFIG_LINK, item.config.link,
                )
                .putExtra(
                    WallWebVpnService.EXTRA_CONFIG_SOURCE, item.config.source,
                )
                .putExtra(
                    WallWebVpnService.EXTRA_CONFIG_CHAIN,
                    // Caller derivation (toggle, v0.7.5) or
                    // the persisted pending chain (v0.7.8).
                    chain,
                )
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                ctx.startForegroundService(intent)
            } else {
                ctx.startService(intent)
            }
            Toast.makeText(
                ctx, R.string.status_connecting, Toast.LENGTH_SHORT,
            ).show()
        } catch (t: Throwable) {
            CrashLog.record("startForegroundService START_CONFIG", t)
            Toast.makeText(
                ctx, R.string.error_connect_failed, Toast.LENGTH_LONG,
            ).show()
        }
    }

    companion object {
        /** selectedCountry sentinel for the unknown chip. */
        private const val UNKNOWN_COUNTRY = ""
        private const val KEY_PENDING = "pending_config_key"
        private const val PENDING_TIMEOUT_MS = 10L * 60 * 1000
        private var retainedRestoreKey: String? = null

        // Filter/pending state retained across tab switches;
        // the config list itself lives in ConfigCatalog.
        private var retainedSelectedCountry: String? = null
        // First auto-load attempted (v0.7.11 audit): an
        // empty first result must not re-auto-load on
        // every tab entry — manual refresh only after.
        private var retainedAutoLoadAttempted = false
        private var retainedShowDead = false
        private var retainedSearchQuery = ""
        private var retainedPendingConfig: CheckedConfig? = null
    }

    private sealed class ConfigRow {
        data class Header(val title: String) : ConfigRow()
        data class Item(val checked: CheckedConfig) : ConfigRow()
    }

    private inner class ConfigAdapter(
        initialRows: List<ConfigRow>,
        private val onTap: (CheckedConfig) -> Unit,
    ) : RecyclerView.Adapter<RecyclerView.ViewHolder>() {

        private var rows: List<ConfigRow> = initialRows

        fun submit(newRows: List<ConfigRow>) {
            rows = newRows
            notifyDataSetChanged()
        }

        override fun getItemViewType(position: Int): Int =
            if (rows[position] is ConfigRow.Header) 0 else 1

        override fun onCreateViewHolder(
            parent: ViewGroup, viewType: Int,
        ): RecyclerView.ViewHolder {
            val inflater = LayoutInflater.from(parent.context)
            return if (viewType == 0) {
                val view = inflater.inflate(
                    R.layout.item_country_header, parent, false,
                )
                object : RecyclerView.ViewHolder(view) {}
            } else {
                val view = inflater.inflate(
                    R.layout.item_config, parent, false,
                )
                object : RecyclerView.ViewHolder(view) {}
            }
        }

        override fun getItemCount(): Int = rows.size

        override fun onBindViewHolder(
            holder: RecyclerView.ViewHolder, position: Int,
        ) {
            when (val row = rows[position]) {
                is ConfigRow.Header -> {
                    holder.itemView.findViewById<TextView>(
                        R.id.country_header,
                    ).text = row.title
                }
                is ConfigRow.Item -> bindItem(holder.itemView, row.checked)
            }
        }

        private fun bindItem(view: View, item: CheckedConfig) {
            val ctx = view.context
            val flag = item.countryCode?.let {
                VpnGateCountry.flagEmoji(it)
            } ?: "🌐"
            view.findViewById<TextView>(R.id.config_flag).text = flag
            view.findViewById<TextView>(R.id.config_name).text =
                item.config.name
            val city = item.ipInfo?.city
            view.findViewById<TextView>(R.id.config_meta).text =
                buildString {
                    // IR label first (v0.7.2) so the
                    // single-line meta cannot ellipsize
                    // it away; the row itself stays.
                    if (item.groupCountryCode
                            .equals("IR", ignoreCase = true)
                    ) {
                        append(
                            ctx.getString(
                                R.string.config_ir_no_connect,
                            ),
                        )
                        append(" • ")
                    }
                    // Explicit location in the row meta
                    // (v0.7.16): flag alone was not read as
                    // "location" on the phone.
                    if (item.countryCode != null) {
                        append(item.countryCode)
                        val locale = try {
                            ctx.resources.configuration
                                .locales[0]
                        } catch (_: Throwable) {
                            java.util.Locale.getDefault()
                        }
                        append(
                            " " + app.wallweb.vpn.CountryNames
                                .shortName(
                                    item.countryCode, locale,
                                ),
                        )
                        append(" • ")
                    }
                    append(item.config.protocol.uppercase())
                    if (item.config.security != "none") {
                        append(" • ${item.config.security.uppercase()}")
                    }
                    // v0.7.25 Tartarus: server IP/host hidden in rows;
                    // detail dialog is the heavy-on-tap place.
                    if (!city.isNullOrEmpty()) append(" • $city")
                    append(" • ${item.config.source}")
                }
            val riskView = view.findViewById<TextView>(R.id.config_risk)
            val info = item.ipInfo
            if (info != null) {
                riskView.text = "${typeLabel(ctx, info.typeBadge)} • " +
                    if (info.riskScore < 0) {
                        riskLabel(ctx, info)
                    } else {
                        "${riskLabel(ctx, info)} ${info.riskScore}"
                    }
                riskView.setTextColor(
                    ContextCompat.getColor(
                        ctx,
                        when {
                            info.riskScore < 0 -> R.color.ww_text_dim
                            info.riskScore < 34 -> R.color.ww_green
                            info.riskScore <= 66 -> R.color.ww_orange
                            else -> R.color.ww_red
                        },
                    ),
                )
            } else {
                // Honest unknown, not a blank that looks like "clean".
                riskView.text = ctx.getString(R.string.ip_risk_unknown)
                riskView.setTextColor(
                    ContextCompat.getColor(ctx, R.color.ww_text_dim),
                )
            }
            val pingView = view.findViewById<TextView>(R.id.config_ping)
            pingView.setBackgroundResource(R.drawable.bg_badge)
            riskView.setBackgroundResource(R.drawable.bg_badge)
            when {
                item.realDelayMs != null -> {
                    pingView.text = ctx.getString(
                        R.string.ping_real_ms, item.realDelayMs.toInt(),
                    )
                    pingView.setTextColor(
                        ContextCompat.getColor(
                            ctx,
                            when {
                                item.realDelayMs < 230 ->
                                    R.color.ww_green
                                item.realDelayMs < 800 ->
                                    R.color.ww_orange
                                else -> R.color.ww_red
                            },
                        ),
                    )
                }
                item.realDelayFailed -> {
                    pingView.text = ctx.getString(R.string.config_ping_failed)
                    pingView.setTextColor(
                        ContextCompat.getColor(ctx, R.color.ww_red),
                    )
                }
                item.tcpPingMs != null -> {
                    pingView.text = ctx.getString(
                        R.string.ping_tcp_ms, item.tcpPingMs.toInt(),
                    )
                    pingView.setTextColor(
                        ContextCompat.getColor(
                            ctx,
                            when {
                                item.tcpPingMs < 230 ->
                                    R.color.ww_green
                                item.tcpPingMs < 800 ->
                                    R.color.ww_orange
                                else -> R.color.ww_red
                            },
                        ),
                    )
                }
                item.config.isUdpTransport && item.pingable -> {
                    pingView.text =
                        ctx.getString(R.string.config_udp_real_ping)
                    pingView.setTextColor(
                        ContextCompat.getColor(ctx, R.color.ww_orange),
                    )
                }
                else -> {
                    pingView.text = ctx.getString(R.string.config_dead)
                    pingView.setTextColor(
                        ContextCompat.getColor(ctx, R.color.ww_red),
                    )
                }
            }
            // No whole-row alpha (v0.7.23 M13): it
            // crushed text contrast; dead rows use the
            // dim text token instead.
            view.alpha = 1f
            view.findViewById<TextView>(R.id.config_name)
                .setTextColor(
                    ContextCompat.getColor(
                        view.context,
                        if (item.alive) {
                            R.color.ww_text
                        } else {
                            R.color.ww_text_dim
                        },
                    ),
                )
            view.setOnClickListener { onTap(item) }
        }
    }
}
