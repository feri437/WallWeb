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
import app.wallweb.vpn.CrashLog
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
            context?.let {
                Toast.makeText(it, R.string.vpn_permission_denied, Toast.LENGTH_LONG).show()
            }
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

        val location = Locations.byId(Prefs.selectedLocationId)
        locationIcon.setImageResource(location.iconRes)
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
                        context?.let { ctx ->
                            statPing.setTextColor(
                                ContextCompat.getColor(
                                    ctx,
                                    when {
                                        info.pingMs == null -> R.color.ww_text
                                        info.pingMs < 150 -> R.color.ww_green
                                        info.pingMs < 400 -> R.color.ww_orange
                                        else -> R.color.ww_red
                                    }
                                )
                            )
                        }
                        val connected = VpnState.state.value == ConnectionState.CONNECTED
                        statDown.text = if (connected) formatSpeed(info.downBps) else "—"
                        statUp.text = if (connected) formatSpeed(info.upBps) else "—"
                        if (info.noticeRes != null) {
                            noticeText.setText(info.noticeRes)
                            noticeText.visibility = View.VISIBLE
                        } else {
                            noticeText.visibility = View.GONE
                        }
                        info.errorRes?.let { errorRes ->
                            errorText.setText(errorRes)
                            errorText.visibility = View.VISIBLE
                            diagButton.visibility = View.VISIBLE
                            context?.let {
                                Toast.makeText(it, errorRes, Toast.LENGTH_LONG).show()
                            }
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
                                ContextCompat.getColor(requireContext(), R.color.ww_orange)
                            )
                            statusText.setText(R.string.status_disconnected)
                            context?.let {
                                statusText.setTextColor(
                                    ContextCompat.getColor(it, R.color.ww_text)
                                )
                            }
                            connectButton.setText(R.string.connect)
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
                            connectButton.setText(R.string.disconnect)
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

    /** Live speed; 0 shows as 0KB/s once connected (dashes are pre-connect). */
    private fun formatSpeed(bytesPerSec: Long): String = when {
        bytesPerSec < 1024 -> "${bytesPerSec}B/s"
        bytesPerSec < 1024 * 1024 -> "${bytesPerSec / 1024}KB/s"
        else -> String.format("%.1fMB/s", bytesPerSec / 1048576.0)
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
