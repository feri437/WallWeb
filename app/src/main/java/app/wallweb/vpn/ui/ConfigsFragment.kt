package app.wallweb.vpn.ui

import android.app.Activity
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
import app.wallweb.vpn.CrashLog
import app.wallweb.vpn.R
import app.wallweb.vpn.configs.CheckedConfig
import app.wallweb.vpn.configs.ConfigChecker
import app.wallweb.vpn.configs.ConfigSources
import app.wallweb.vpn.configs.IpInfo
import app.wallweb.vpn.configs.IpInfoLookup
import app.wallweb.vpn.vpn.WallWebVpnService
import app.wallweb.vpn.vpngate.VpnGateCountry
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * «کانفیگ‌ها» — public V2Ray configs section (Farham's explicit order
 * 2026-12-12, the one exception to free-methods-only). Fetches from
 * public sources, validates every link (parse + TCP ping), groups by
 * country, shows ipin.io-style IP type/risk badge, tap to connect via
 * Xray core. Public servers, unknown operators — warned in UI.
 */
class ConfigsFragment : Fragment() {

    private var checked: List<CheckedConfig>
        get() = retainedChecked
        set(value) { retainedChecked = value }
    private var selectedCountry: String? = null // null = all
    private var showDead = false
    private var pendingConfig: CheckedConfig? = null
    private var loading = false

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
        val list = view.findViewById<RecyclerView>(R.id.configs_list)
        list.layoutManager = LinearLayoutManager(requireContext())
        list.adapter = ConfigAdapter(emptyList(), ::showDetail)
        view.findViewById<Button>(R.id.configs_refresh)
            .setOnClickListener { load(forceFetch = true) }
        view.findViewById<Button>(R.id.configs_real_ping)
            .setOnClickListener { realPingAll(view) }
        view.findViewById<CheckBox>(R.id.configs_show_dead)
            .setOnCheckedChangeListener { _, isChecked ->
                showDead = isChecked
                render(view)
            }
        val chainBox = view.findViewById<CheckBox>(R.id.configs_chain)
        chainBox.isChecked = retainedChain
        chainBox.setOnCheckedChangeListener { _, isChecked ->
            retainedChain = isChecked
        }
        // Farham: auto-load ONLY the first time; afterwards the list
        // refreshes only via the Refresh button (no auto-refresh on
        // every tab entry).
        if (retainedLoaded) {
            render(view)
        } else {
            load(forceFetch = false)
        }
    }

    private fun load(forceFetch: Boolean) {
        if (loading) return
        loading = true
        val view = view ?: return
        val status = view.findViewById<TextView>(R.id.configs_status)
        status.text = getString(R.string.configs_loading)
        lifecycleScope.launch {
            val app = requireContext().applicationContext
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
                    fresh to emptyList<CheckedConfig>()
                } else {
                    val checkedList = ConfigChecker.checkAll(fresh.configs) {
                        done, total ->
                        lifecycleScope.launch {
                            if (isAdded) {
                                status.text = getString(
                                    R.string.configs_checking, done, total,
                                )
                            }
                        }
                    }
                    // Country/type/risk for alive servers (batch, cached).
                    val aliveIps = checkedList
                        .filter { it.alive }
                        .mapNotNull { it.serverIp }
                    val infos = if (aliveIps.isEmpty()) {
                        emptyMap()
                    } else {
                        IpInfoLookup.batchLookup(app, aliveIps)
                    }
                    fresh to checkedList.map { item ->
                        item.copy(
                            ipInfo = item.serverIp?.let { infos[it] },
                        )
                    }
                }
            }
            loading = false
            retainedLoaded = true
            if (!isAdded) return@launch
            checked = result.second
            render(view)
        }
    }

    /**
     * v2rayNG-style real ping for every alive config (Farham
     * order): one Xray batch instance, timed HTTPS through each
     * config, no TUN needed. Results sort the list; failures are
     * marked on the card.
     */
    private var pinging = false
    private fun realPingAll(view: View) {
        if (pinging || loading) return
        val alive = checked.filter { it.alive }
        if (alive.isEmpty()) return
        pinging = true
        val button = view.findViewById<Button>(R.id.configs_real_ping)
        val status = view.findViewById<TextView>(R.id.configs_status)
        button.isEnabled = false
        lifecycleScope.launch {
            val app = requireContext().applicationContext
            val results = withContext(Dispatchers.IO) {
                ConfigChecker.realDelayBatch(app, alive) { done, total ->
                    lifecycleScope.launch {
                        if (isAdded) {
                            status.text = getString(
                                R.string.configs_real_ping_running,
                                done, total,
                            )
                        }
                    }
                }
            }
            pinging = false
            if (!isAdded) return@launch
            button.isEnabled = true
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
            render(view)
        }
    }

    private fun render(view: View) {
        val status = view.findViewById<TextView>(R.id.configs_status)
        val alive = checked.count { it.alive }
        val countries = checked
            .filter { it.alive }
            .mapNotNull { it.countryCode }
            .distinct().size
        status.text = if (checked.isEmpty()) {
            getString(R.string.configs_empty)
        } else {
            getString(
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
        val list = view.findViewById<RecyclerView>(R.id.configs_list)
        list.adapter = ConfigAdapter(rows, ::showDetail)
    }

    private fun renderChips(view: View) {
        val container = view.findViewById<LinearLayout>(
            R.id.configs_country_chips,
        )
        container.removeAllViews()
        val countries = checked.filter { it.alive }
            .groupingBy { it.countryCode }.eachCount()
            .entries.sortedByDescending { it.value }
        fun chip(label: String, code: String?) {
            val button = Button(requireContext()).apply {
                text = label
                isAllCaps = false
                minHeight = (48 * resources.displayMetrics.density).toInt()
                setTextColor(
                    ContextCompat.getColor(
                        requireContext(),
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
        val ctx = requireContext()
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

        fun renderInfo(info: IpInfo?, realDelay: Long?) {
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
                appendLine("${typeLabel(info?.typeBadge)}")
                appendLine("${getString(R.string.ip_location)}: $flag $location")
                appendLine(
                    "${getString(R.string.ip_network_range)}: " +
                        "${info?.networkRange ?: "?"}",
                )
                appendLine(
                    "${getString(R.string.ip_type_label)}: " +
                        nativeLabel(info?.nativeLabel),
                )
                appendLine("ASN: ${info?.asn ?: "?"} ${info?.org ?: ""}")
                appendLine(
                    "${getString(R.string.ip_risk_score)}: " +
                        "${info?.riskScore ?: "?"} — ${riskLabel(info)}",
                )
                if (realDelay != null) {
                    appendLine(
                        getString(
                            R.string.config_real_delay_result, realDelay,
                        ),
                    )
                }
            }
            riskBar.progress = info?.riskScore ?: 0
            riskBar.progressTintList = android.content.res.ColorStateList
                .valueOf(
                    ContextCompat.getColor(
                        ctx,
                        when {
                            (info?.riskScore ?: 50) < 34 -> R.color.ww_green
                            (info?.riskScore ?: 50) <= 66 -> R.color.ww_orange
                            else -> R.color.ww_red
                        },
                    ),
                )
        }
        renderInfo(item.ipInfo, item.realDelayMs)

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
                    ConfigChecker.realDelay(app, item.config)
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
                    val updated = item.copy(realDelayMs = delay)
                    checked = checked.map {
                        if (it.config.dedupeKey == item.config.dedupeKey) {
                            updated
                        } else {
                            it
                        }
                    }
                    renderInfo(item.ipInfo, delay)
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
                renderInfo(full, item.realDelayMs)
            }
        }
    }

    private fun typeLabel(badge: String?): String = getString(
        when (badge) {
            "Data Center" -> R.string.ip_type_datacenter
            "Residential" -> R.string.ip_type_residential
            "Mobile" -> R.string.ip_type_mobile
            else -> R.string.ip_type_unknown
        },
    )

    private fun nativeLabel(label: String?): String = getString(
        if (label == "Likely Native") {
            R.string.ip_native
        } else {
            R.string.ip_non_native
        },
    )

    private fun riskLabel(info: IpInfo?): String = getString(
        when {
            info == null -> R.string.ip_type_unknown
            info.riskScore < 34 -> R.string.ip_risk_low
            info.riskScore <= 66 -> R.string.ip_risk_medium
            else -> R.string.ip_risk_high
        },
    )

    private fun connect(item: CheckedConfig) {
        val ctx = context ?: return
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
        val ctx = context ?: return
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
        // Retained across tab switches (fragment recreated per tab):
        // first entry auto-loads, later entries render as-is.
        private var retainedChecked: List<CheckedConfig> = emptyList()
        private var retainedLoaded = false
        private var retainedChain = false
    }

    private sealed class ConfigRow {
        data class Header(val title: String) : ConfigRow()
        data class Item(val checked: CheckedConfig) : ConfigRow()
    }

    private inner class ConfigAdapter(
        private val rows: List<ConfigRow>,
        private val onTap: (CheckedConfig) -> Unit,
    ) : RecyclerView.Adapter<RecyclerView.ViewHolder>() {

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
                riskView.text = "${typeLabel(info.typeBadge)} • " +
                    "${riskLabel(info)} ${info.riskScore}"
                riskView.setTextColor(
                    ContextCompat.getColor(
                        view.context,
                        when {
                            info.riskScore < 34 -> R.color.ww_green
                            info.riskScore <= 66 -> R.color.ww_orange
                            else -> R.color.ww_red
                        },
                    ),
                )
            } else {
                riskView.text = ""
            }
            val pingView = view.findViewById<TextView>(R.id.config_ping)
            when {
                item.realDelayMs != null -> {
                    pingView.text = "${item.realDelayMs} ms"
                    pingView.setTextColor(
                        ContextCompat.getColor(view.context, R.color.ww_green),
                    )
                }
                item.realDelayFailed -> {
                    pingView.text = getString(R.string.config_ping_failed)
                    pingView.setTextColor(
                        ContextCompat.getColor(view.context, R.color.ww_red),
                    )
                }
                item.tcpPingMs != null -> {
                    pingView.text = "${item.tcpPingMs} ms"
                    pingView.setTextColor(
                        ContextCompat.getColor(view.context, R.color.ww_green),
                    )
                }
                else -> {
                    pingView.text = getString(R.string.config_dead)
                    pingView.setTextColor(
                        ContextCompat.getColor(view.context, R.color.ww_red),
                    )
                }
            }
            view.alpha = if (item.alive) 1f else 0.55f
            view.setOnClickListener { onTap(item) }
        }
    }
}
