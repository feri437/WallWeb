package app.wallweb.vpn.ui

import android.os.Bundle
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.widget.TextView
import androidx.fragment.app.Fragment
import androidx.recyclerview.widget.LinearLayoutManager
import androidx.recyclerview.widget.RecyclerView
import app.wallweb.vpn.Locations
import app.wallweb.vpn.Prefs
import app.wallweb.vpn.R
import app.wallweb.vpn.VpnLocation
import app.wallweb.vpn.vpngate.VpnGateCountry
import app.wallweb.vpn.vpngate.VpnGateFeed
import android.graphics.Typeface
import android.widget.Button
import android.widget.LinearLayout
import android.widget.Toast
import androidx.core.content.ContextCompat
import androidx.lifecycle.lifecycleScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * Free routes/locations only (flags + ping). No bundled configs, no
 * add/import UI anywhere — free services only, by design. Psiphon/Tor are
 * shown as coming soon until integrated (no fake locations).
 */
class LocationsFragment : Fragment() {

    override fun onCreateView(
        inflater: LayoutInflater, container: ViewGroup?, savedInstanceState: Bundle?,
    ): View = inflater.inflate(R.layout.fragment_locations, container, false)

    override fun onViewCreated(view: View, savedInstanceState: Bundle?) {
        super.onViewCreated(view, savedInstanceState)
        val list = view.findViewById<RecyclerView>(R.id.locations_list)
        list.layoutManager = LinearLayoutManager(requireContext())
        list.adapter = LocationAdapter(Locations.all) { location ->
            Prefs.selectedLocationId = location.id
            list.adapter?.notifyDataSetChanged()
        }
        setupVpnGate(view)
    }

    /**
     * VPN Gate volunteer servers by country (Farham-approved exception).
     * Feed + cache are real now; the OpenVPN3 core lands in phase 3, so
     * picking a country stores the choice and says so honestly.
     */
    private fun setupVpnGate(view: View) {
        val container = view.findViewById<LinearLayout>(R.id.vpngate_list)
        val status = view.findViewById<TextView>(R.id.vpngate_status)
        val refresh = view.findViewById<Button>(R.id.vpngate_refresh)

        fun render(countries: List<VpnGateCountry>) {
            container.removeAllViews()
            countries.take(30).forEach { country ->
                val selected = Prefs.vpnGateCountry == country.countryShort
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
                        render(countries)
                        Toast.makeText(
                            requireContext(), R.string.vpngate_core_soon, Toast.LENGTH_LONG
                        ).show()
                    }
                }
                container.addView(row)
            }
        }

        fun load(fetchFresh: Boolean) {
            status.visibility = View.VISIBLE
            status.setText(R.string.vpngate_loading)
            refresh.isEnabled = false
            val appContext = requireContext().applicationContext
            viewLifecycleOwner.lifecycleScope.launch {
                val servers = withContext(Dispatchers.IO) {
                    if (fetchFresh) {
                        runCatching { VpnGateFeed.fetch(appContext) }
                            .getOrElse {
                                runCatching { VpnGateFeed.cached(appContext) }
                                    .getOrDefault(emptyList())
                            }
                    } else {
                        runCatching { VpnGateFeed.cached(appContext) }
                            .getOrDefault(emptyList())
                    }
                }
                if (servers.isEmpty() && !fetchFresh) {
                    load(fetchFresh = true)
                    return@launch
                }
                render(VpnGateFeed.countries(servers))
                status.visibility = if (servers.isEmpty()) View.VISIBLE else View.GONE
                if (servers.isEmpty()) status.setText(R.string.vpngate_failed)
                refresh.isEnabled = true
            }
        }

        refresh.setOnClickListener { load(fetchFresh = true) }
        load(fetchFresh = false)
    }

    private class LocationAdapter(
        private val items: List<VpnLocation>,
        private val onSelect: (VpnLocation) -> Unit,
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
                if (location.available) onSelect(location)
            }
        }
    }
}
