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
    }

    private class LocationAdapter(
        private val items: List<VpnLocation>,
        private val onSelect: (VpnLocation) -> Unit,
    ) : RecyclerView.Adapter<LocationAdapter.Holder>() {

        class Holder(view: View) : RecyclerView.ViewHolder(view) {
            val flag: TextView = view.findViewById(R.id.loc_flag)
            val name: TextView = view.findViewById(R.id.loc_name)
            val desc: TextView = view.findViewById(R.id.loc_desc)
            val ping: TextView = view.findViewById(R.id.loc_ping)
            val check: TextView = view.findViewById(R.id.loc_check)
        }

        override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): Holder {
            val view = LayoutInflater.from(parent.context)
                .inflate(R.layout.item_location, parent, false)
            return Holder(view)
        }

        override fun getItemCount(): Int = items.size

        override fun onBindViewHolder(holder: Holder, position: Int) {
            val location = items[position]
            holder.flag.text = location.flag
            holder.name.setText(location.nameRes)
            holder.desc.setText(location.descRes)
            // TODO(phase2): real ping via measureOutboundDelay / Aether probe.
            holder.ping.text = "—"
            holder.check.visibility =
                if (location.id == Prefs.selectedLocationId) View.VISIBLE else View.GONE
            holder.itemView.alpha = if (location.available) 1f else 0.45f
            holder.itemView.setOnClickListener {
                if (location.available) onSelect(location)
            }
        }
    }
}
