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
import app.wallweb.vpn.LocationKind
import app.wallweb.vpn.Locations
import app.wallweb.vpn.Prefs
import app.wallweb.vpn.R
import app.wallweb.vpn.VpnLocation
import app.wallweb.vpn.VpnState
import app.wallweb.vpn.tor.TorEngine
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
            Locations.all,
            onSelect = { location ->
                Prefs.selectedLocationId = location.id
                list.adapter?.notifyDataSetChanged()
                hintAppliesNextConnect()
            },
            onUnavailable = { location ->
                if (location.kind == LocationKind.PSIPHON) showPsiphonDialog()
            },
        )
        setupVpnGate(view, list)
        setupTorExit(view, list)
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
            val name = Locale("", code).getDisplayCountry(Locale.getDefault())
                .ifBlank { code }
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
                val ping = if (country.bestPingMs == Long.MAX_VALUE) "—"
                else "${country.bestPingMs}ms"
                val row = TextView(requireContext()).apply {
                    text = (if (selected) "✓ " else "") +
                        "${country.flag} ${country.countryLong} • " +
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
                                "${country.flag} ${country.countryLong}",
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
                val fresh = withTimeoutOrNull(VpnGateFeed.FETCH_TIMEOUT_MS) {
                    withContext(Dispatchers.IO) {
                        runCatching { VpnGateFeed.fetch(appContext, force = fetchFresh) }.getOrNull()
                    }
                }
                if (!isAdded) return@launch
                when {
                    !fresh.isNullOrEmpty() -> {
                        render(VpnGateFeed.countries(fresh))
                        status.visibility = View.GONE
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
                refresh.isEnabled = true
            }
        }

        refresh.setOnClickListener { load(fetchFresh = true) }
        load(fetchFresh = false)
    }

    private class LocationAdapter(
        private val items: List<VpnLocation>,
        private val onSelect: (VpnLocation) -> Unit,
        private val onUnavailable: (VpnLocation) -> Unit = {},
    ) : RecyclerView.Adapter<LocationAdapter.Holder>() {

        class Holder(view: View) : RecyclerView.ViewHolder(view) {
            val icon: android.widget.ImageView = view.findViewById(R.id.loc_icon)
            val name: TextView = view.findViewById(R.id.loc_name)
            val desc: TextView = view.findViewById(R.id.loc_desc)
            val ping: TextView = view.findViewById(R.id.loc_ping)
            val check: android.widget.ImageView = view.findViewById(R.id.loc_check)
        }

        override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): Holder {
            val view = LayoutInflater.from(parent.context)
                .inflate(R.layout.item_location, parent, false)
            return Holder(view)
        }

        override fun getItemCount(): Int = items.size

        override fun onBindViewHolder(holder: Holder, position: Int) {
            val location = items[position]
            holder.icon.setImageResource(location.iconRes)
            val selected = location.id == Prefs.selectedLocationId
            holder.itemView.setBackgroundResource(
                if (selected) R.drawable.bg_card_selected else R.drawable.bg_card_clickable
            )
            holder.name.setText(location.nameRes)
            holder.desc.setText(location.descRes)
            // Ping is measured on the active route (Home); list stays clean.
            holder.ping.text = "—"
            holder.check.visibility =
                if (selected) View.VISIBLE else View.GONE
            holder.itemView.alpha = if (location.available) 1f else 0.45f
            holder.itemView.setOnClickListener {
                if (location.available) onSelect(location) else onUnavailable(location)
            }
        }
    }
}
