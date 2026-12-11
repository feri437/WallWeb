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
import app.wallweb.vpn.R
import app.wallweb.vpn.VpnState
import app.wallweb.vpn.configs.CheckedConfig
import app.wallweb.vpn.configs.ConfigChecker
import app.wallweb.vpn.configs.ConfigSources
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

    private var checked: List<CheckedConfig>
        get() = retainedChecked
        set(value) { retainedChecked = value }
    private var selectedCountry: String? // null = all
        get() = retainedSelectedCountry
        set(value) { retainedSelectedCountry = value }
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
        if (result.resultCode == Activity.RESULT_OK) {
            pendingConfig?.let { startConfigService(it) }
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
        val list = view.findViewById<RecyclerView>(R.id.configs_list)
        list.layoutManager = LinearLayoutManager(view.context)
        val configAdapter = ConfigAdapter(emptyList(), ::showDetail)
        adapter = configAdapter
        list.adapter = configAdapter
        view.findViewById<Button>(R.id.configs_refresh)
            .setOnClickListener { load(forceFetch = true, fromUser = true) }
        view.findViewById<Button>(R.id.configs_real_ping)
            .setOnClickListener { realPingAll(view) }
        val showDeadBox = view.findViewById<CheckBox>(R.id.configs_show_dead)
        showDeadBox.isChecked = showDead
        showDeadBox.setOnCheckedChangeListener { _, isChecked ->
            showDead = isChecked
            render(view)
        }
        val chainBox = view.findViewById<CheckBox>(R.id.configs_chain)
        chainBox.isChecked = retainedChain
        chainBox.setOnCheckedChangeListener { _, isChecked ->
            retainedChain = isChecked
        }
        // Retained job callbacks point at the currently visible view.
        val refresh = { if (isAdded && this.view === view) render(view) }
        myRefresh = refresh
        retainedRefresh = refresh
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
        retainedProgress = progress
        // Farham: auto-load ONLY the first time; afterwards the list
        // refreshes only via the Refresh button (no auto-refresh on
        // every tab entry). A retained job already running (tab
        // switch mid-load) just re-renders with its progress.
        when {
            retainedLoadJob?.isActive == true ||
                retainedPingJob?.isActive == true -> render(view)
            retainedLoaded -> render(view)
            else -> load(forceFetch = false, fromUser = false)
        }
    }

    override fun onDestroyView() {
        if (retainedRefresh === myRefresh) retainedRefresh = null
        if (retainedProgress === myProgress) retainedProgress = null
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

    private fun load(forceFetch: Boolean, fromUser: Boolean) {
        val app = context?.applicationContext ?: appContext ?: return
        if (retainedLoadJob?.isActive == true ||
            retainedPingJob?.isActive == true
        ) {
            // Refresh during a load/real-ping: never run two batches
            // against the same list at once.
            if (fromUser) {
                Toast.makeText(app, R.string.configs_busy, Toast.LENGTH_SHORT)
                    .show()
            }
            view?.let { render(it) }
            return
        }
        view?.findViewById<TextView>(R.id.configs_status)
            ?.setText(R.string.configs_loading)
        retainedLoadJob = retainedScope.launch {
            try {
                val result = withContext(Dispatchers.IO) {
                    val cached = if (forceFetch) null else ConfigSources.cached(app)
                    val fresh = if (cached != null &&
                        ConfigSources.cacheAgeMs(app) < 3 * 60 * 60 * 1000L
                    ) {
                        cached
                    } else {
                        ConfigSources.fetch(app)
                    }
                    if (fresh.configs.isEmpty()) {
                        emptyList<CheckedConfig>()
                    } else {
                        val checkedList = ConfigChecker.checkAll(fresh.configs) {
                                done, total ->
                            retainedProgress?.invoke(done, total, false)
                        }
                        // Country/type/risk for every resolved server
                        // (batch, cached) — dead ones too, so country
                        // grouping/filter works with show-dead on.
                        val aliveIps = checkedList.mapNotNull { it.serverIp }
                        val infos = if (aliveIps.isEmpty()) {
                            emptyMap()
                        } else {
                            IpInfoLookup.batchLookup(app, aliveIps)
                        }
                        checkedList.map { item ->
                            item.copy(
                                ipInfo = item.serverIp?.let { infos[it] },
                            )
                        }
                    }
                }
                if (result.isNotEmpty()) {
                    checked = result
                    retainedLoaded = true
                } else if (checked.isEmpty()) {
                    // Empty/failed first load must NOT latch: the next
                    // tab entry auto-retries instead of showing an
                    // empty list forever.
                    retainedLoaded = false
                }
                // Empty refresh with an existing list keeps the old
                // list (and the latch) rather than wiping it.
            } catch (e: CancellationException) {
                throw e
            } catch (t: Throwable) {
                CrashLog.record("configs load", t)
                if (checked.isEmpty()) retainedLoaded = false
            } finally {
                retainedLoadJob = null
                retainedRefresh?.invoke()
            }
        }
        view?.let { render(it) }
    }

    /**
     * v2rayNG-style real ping for every alive config (Farham
     * order): one Xray batch instance, timed HTTPS through each
     * config, no TUN needed. Results sort the list; failures are
     * marked on the card.
     */
    private fun realPingAll(view: View) {
        val app = context?.applicationContext ?: appContext ?: return
        if (retainedPingJob?.isActive == true ||
            retainedLoadJob?.isActive == true
        ) {
            Toast.makeText(app, R.string.configs_busy, Toast.LENGTH_SHORT)
                .show()
            return
        }
        val alive = checked.filter { it.alive }
        if (alive.isEmpty()) return
        retainedPingJob = retainedScope.launch {
            try {
                val results = withContext(Dispatchers.IO) {
                    ConfigChecker.realDelayBatch(app, alive) { done, total ->
                        retainedProgress?.invoke(done, total, true)
                    }
                }
                checked = checked.map { item ->
                    if (item.config.dedupeKey in results) {
                        val delay = results[item.config.dedupeKey]
                        item.copy(
                            realDelayMs = delay,
                            realDelayFailed = delay == null,
                        )
                    } else {
                        item
                    }
                }
            } catch (e: CancellationException) {
                throw e
            } catch (t: Throwable) {
                CrashLog.record("configs real ping", t)
            } finally {
                retainedPingJob = null
                retainedRefresh?.invoke()
            }
        }
        render(view)
    }

    private fun render(view: View) {
        if (!isAdded) return
        val status = view.findViewById<TextView>(R.id.configs_status)
        val loading = retainedLoadJob?.isActive == true
        val pinging = retainedPingJob?.isActive == true
        view.findViewById<Button>(R.id.configs_refresh).isEnabled =
            !loading && !pinging
        view.findViewById<Button>(R.id.configs_real_ping).isEnabled =
            !loading && !pinging
        val alive = checked.count { it.alive }
        val countries = checked
            .filter { it.alive }
            .mapNotNull { it.countryCode }
            .distinct().size
        status.text = when {
            loading && checked.isEmpty() ->
                getString(R.string.configs_loading)
            // Busy with a list on screen: keep the progress text the
            // job callback is writing instead of overwriting it.
            loading || pinging -> status.text
            checked.isEmpty() -> getString(R.string.configs_empty)
            else -> getString(
                R.string.configs_counts,
                alive, checked.size - alive, countries,
            )
        }
        renderChips(view)
        val visible = checked.filter { item ->
            (showDead || item.alive) &&
                (selectedCountry == null ||
                    item.countryCode == selectedCountry)
        }
        // Group by country: best ping first inside, countries by
        // their best ping; unknown country last.
        val grouped = visible.groupBy { it.countryCode }
        val rows = mutableListOf<ConfigRow>()
        val orderedCountries = grouped.keys.sortedWith(
            compareBy<String?> { if (it == null) 1 else 0 }
                .thenBy { code ->
                    grouped[code]?.minOfOrNull {
                        it.tcpPingMs ?: Long.MAX_VALUE
                    } ?: Long.MAX_VALUE
                },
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
                },
            )
            val flag = code?.let { VpnGateCountry.flagEmoji(it) } ?: "🌐"
            val name = items.firstOrNull()?.ipInfo?.countryName
                ?: code ?: getString(R.string.configs_unknown_country)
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
            .groupingBy { it.countryCode }.eachCount()
            .entries.sortedByDescending { it.value }
        fun chip(label: String, code: String?) {
            val button = Button(ctx).apply {
                text = label
                isAllCaps = false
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
            if (code == null) continue
            chip("${VpnGateCountry.flagEmoji(code)} $code ($count)", code)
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
                connect(item)
            }
            .setNeutralButton(R.string.config_real_delay, null)
            .setNegativeButton(R.string.probe_cancel, null)
            .create()
        dialog.show()
        dialog.getButton(AlertDialog.BUTTON_NEUTRAL).setOnClickListener {
            val button = dialog.getButton(AlertDialog.BUTTON_NEUTRAL)
            button.isEnabled = false
            button.text = getString(R.string.config_real_delay_running)
            lifecycleScope.launch {
                val app = ctx.applicationContext
                val delay = withContext(Dispatchers.IO) {
                    ConfigChecker.realDelay(app, item.config, serverIp = item.serverIp)
                }
                if (!isAdded) return@launch
                button.isEnabled = true
                button.text = getString(R.string.config_real_delay)
                if (delay == null) {
                    Toast.makeText(
                        ctx,
                        R.string.config_real_delay_failed,
                        Toast.LENGTH_LONG,
                    ).show()
                } else {
                    currentDelay = delay
                    checked = checked.map {
                        if (it.config.dedupeKey == item.config.dedupeKey) {
                            it.copy(
                                realDelayMs = delay,
                                realDelayFailed = false,
                                ipInfo = currentInfo ?: it.ipInfo,
                            )
                        } else {
                            it
                        }
                    }
                    renderInfo()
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
                currentInfo = full
                checked = checked.map {
                    if (it.config.dedupeKey == item.config.dedupeKey) {
                        it.copy(
                            ipInfo = full,
                            realDelayMs = currentDelay ?: it.realDelayMs,
                        )
                    } else {
                        it
                    }
                }
                renderInfo()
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

    private fun connect(item: CheckedConfig) {
        val ctx = context ?: return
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
                vpnPermissionLauncher.launch(prepareIntent)
            } else {
                startConfigService(item)
            }
        } catch (t: Throwable) {
            CrashLog.record("config VpnService.prepare", t)
            Toast.makeText(
                ctx, R.string.error_connect_failed, Toast.LENGTH_LONG,
            ).show()
        }
    }

    private fun startConfigService(item: CheckedConfig) {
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
                    WallWebVpnService.EXTRA_CONFIG_CHAIN, retainedChain,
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
        private const val KEY_PENDING = "pending_config_key"

        // Retained across tab switches (fragment recreated per tab):
        // first entry auto-loads, later entries render as-is; jobs
        // keep running in a retained scope so a tab switch neither
        // kills nor duplicates them.
        private val retainedScope =
            CoroutineScope(SupervisorJob() + Dispatchers.Main)
        private var retainedChecked: List<CheckedConfig> = emptyList()
        private var retainedLoaded = false
        private var retainedChain = false
        private var retainedSelectedCountry: String? = null
        private var retainedShowDead = false
        private var retainedPendingConfig: CheckedConfig? = null
        private var retainedLoadJob: Job? = null
        private var retainedPingJob: Job? = null
        private var retainedRefresh: (() -> Unit)? = null
        private var retainedProgress: ((Int, Int, Boolean) -> Unit)? = null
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
                    append(item.config.protocol.uppercase())
                    if (item.config.security != "none") {
                        append(" • ${item.config.security.uppercase()}")
                    }
                    append(" • ${item.config.server}:${item.config.port}")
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
            when {
                item.realDelayMs != null -> {
                    pingView.text = "${item.realDelayMs} ms"
                    pingView.setTextColor(
                        ContextCompat.getColor(ctx, R.color.ww_green),
                    )
                }
                item.realDelayFailed -> {
                    pingView.text = ctx.getString(R.string.config_ping_failed)
                    pingView.setTextColor(
                        ContextCompat.getColor(ctx, R.color.ww_red),
                    )
                }
                item.tcpPingMs != null -> {
                    pingView.text = "${item.tcpPingMs} ms"
                    pingView.setTextColor(
                        ContextCompat.getColor(ctx, R.color.ww_green),
                    )
                }
                item.config.network == "kcp" && item.pingable -> {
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
            view.alpha = if (item.alive) 1f else 0.55f
            view.setOnClickListener { onTap(item) }
        }
    }
}
