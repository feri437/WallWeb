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
import android.widget.Toast
import androidx.activity.result.contract.ActivityResultContracts
import androidx.core.content.ContextCompat
import androidx.fragment.app.Fragment
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.repeatOnLifecycle
import app.wallweb.vpn.ConnectionState
import app.wallweb.vpn.Locations
import app.wallweb.vpn.MainActivity
import app.wallweb.vpn.Prefs
import app.wallweb.vpn.R
import app.wallweb.vpn.VpnState
import app.wallweb.vpn.vpn.WallWebVpnService
import kotlinx.coroutines.launch

/**
 * Home: one obvious connect action, clear state at a glance, location in two
 * taps. No technical jargon. Layout pattern (big central connect control +
 * status + location row) follows proven free-VPN conventions; composition,
 * brand and iconography are WallWeb's own.
 */
class HomeFragment : Fragment() {

    private var ringAnimator: ObjectAnimator? = null

    private val vpnPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
        if (result.resultCode == Activity.RESULT_OK) {
            startVpnService()
        } else {
            Toast.makeText(requireContext(), R.string.vpn_permission_denied, Toast.LENGTH_LONG).show()
        }
    }

    override fun onCreateView(
        inflater: LayoutInflater, container: ViewGroup?, savedInstanceState: Bundle?,
    ): View = inflater.inflate(R.layout.fragment_home, container, false)

    override fun onViewCreated(view: View, savedInstanceState: Bundle?) {
        super.onViewCreated(view, savedInstanceState)

        val statusText = view.findViewById<TextView>(R.id.status_text)
        val connectButton = view.findViewById<Button>(R.id.connect_button)
        val ring = view.findViewById<View>(R.id.connect_ring)
        val locationFlag = view.findViewById<TextView>(R.id.location_flag)
        val locationValue = view.findViewById<TextView>(R.id.location_value)

        val location = Locations.byId(Prefs.selectedLocationId)
        locationFlag.text = location.flag
        locationValue.setText(location.nameRes)

        view.findViewById<View>(R.id.location_row).setOnClickListener {
            (activity as? MainActivity)?.openLocations()
        }

        connectButton.setOnClickListener {
            when (VpnState.state.value) {
                ConnectionState.DISCONNECTED -> requestVpnAndStart()
                ConnectionState.CONNECTING, ConnectionState.CONNECTED -> stopVpnService()
            }
        }

        val methodText = view.findViewById<TextView>(R.id.method_text)
        val statPing = view.findViewById<TextView>(R.id.stat_ping)
        val statDown = view.findViewById<TextView>(R.id.stat_down)
        val statUp = view.findViewById<TextView>(R.id.stat_up)
        viewLifecycleOwner.lifecycleScope.launch {
            viewLifecycleOwner.repeatOnLifecycle(Lifecycle.State.STARTED) {
                launch {
                    VpnState.info.collect { info ->
                        val res = info.methodNameRes
                        if (res != null) {
                            methodText.visibility = View.VISIBLE
                            methodText.text = getString(
                                R.string.current_method, getString(res)
                            ) + (info.pingMs?.let { " • ${it}ms" } ?: "") +
                                (info.exitCountry?.let { " • $it" } ?: "")
                        } else {
                            methodText.visibility = View.GONE
                        }
                        statPing.text = info.pingMs?.let { "${it}ms" } ?: "—"
                        statDown.text = formatBytes(info.bytesDown)
                        statUp.text = formatBytes(info.bytesUp)
                        info.errorRes?.let { errorRes ->
                            Toast.makeText(requireContext(), errorRes, Toast.LENGTH_LONG).show()
                            VpnState.clearError()
                        }
                        if (VpnState.state.value == ConnectionState.CONNECTING) {
                            statusText.setText(
                                when (info.stage) {
                                    app.wallweb.vpn.ConnectStage.FINDING_BEST ->
                                        R.string.finding_best
                                    app.wallweb.vpn.ConnectStage.BYEDPI_PROBING ->
                                        R.string.byedpi_probing
                                    else -> R.string.status_connecting
                                }
                            )
                        }
                    }
                }
                VpnState.state.collect { state ->
                    when (state) {
                        ConnectionState.DISCONNECTED -> {
                            statusText.setText(R.string.status_disconnected)
                            statusText.setTextColor(
                                ContextCompat.getColor(requireContext(), R.color.ww_text)
                            )
                            connectButton.setText(R.string.connect)
                            stopRing(ring)
                        }
                        ConnectionState.CONNECTING -> {
                            statusText.setText(
                                if (Prefs.warpMode == "auto") R.string.finding_best
                                else R.string.status_connecting
                            )
                            statusText.setTextColor(
                                ContextCompat.getColor(requireContext(), R.color.ww_orange)
                            )
                            connectButton.setText(R.string.disconnect)
                            startRing(ring)
                        }
                        ConnectionState.CONNECTED -> {
                            statusText.setText(R.string.status_connected)
                            statusText.setTextColor(
                                ContextCompat.getColor(requireContext(), R.color.ww_green)
                            )
                            connectButton.setText(R.string.disconnect)
                            stopRing(ring)
                        }
                    }
                }
            }
        }
    }

    override fun onDestroyView() {
        ringAnimator?.cancel()
        ringAnimator = null
        super.onDestroyView()
    }

    private fun formatBytes(bytes: Long): String = when {
        bytes <= 0 -> "—"
        bytes < 1024 -> "${bytes}B"
        bytes < 1024 * 1024 -> "${bytes / 1024}KB"
        bytes < 1024L * 1024 * 1024 -> String.format("%.1fMB", bytes / 1048576.0)
        else -> String.format("%.2fGB", bytes / 1073741824.0)
    }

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
            repeatMode = ObjectAnimator.RESTART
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
        val prepareIntent = VpnService.prepare(requireContext())
        if (prepareIntent != null) {
            vpnPermissionLauncher.launch(prepareIntent)
        } else {
            startVpnService()
        }
    }

    private fun startVpnService() {
        val intent = Intent(requireContext(), WallWebVpnService::class.java)
            .setAction(WallWebVpnService.ACTION_START)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            requireContext().startForegroundService(intent)
        } else {
            requireContext().startService(intent)
        }
    }

    private fun stopVpnService() {
        val intent = Intent(requireContext(), WallWebVpnService::class.java)
            .setAction(WallWebVpnService.ACTION_STOP)
        requireContext().startService(intent)
    }
}
