package app.wallweb.vpn.ui

import android.os.Bundle
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.widget.Button
import android.widget.RadioGroup
import android.widget.TextView
import androidx.appcompat.app.AppCompatDelegate
import androidx.core.os.LocaleListCompat
import androidx.fragment.app.Fragment
import android.content.Intent
import android.net.Uri
import androidx.appcompat.app.AlertDialog
import androidx.lifecycle.lifecycleScope
import app.wallweb.vpn.Prefs
import app.wallweb.vpn.R
import app.wallweb.vpn.ConnectionState
import app.wallweb.vpn.UpdateChecker
import app.wallweb.vpn.VpnState
import app.wallweb.vpn.dns.DnsPing
import app.wallweb.vpn.dns.DnsServices
import app.wallweb.vpn.vpn.WallWebVpnService
import android.app.Activity
import android.graphics.Typeface
import android.net.VpnService
import android.os.Build
import android.widget.LinearLayout
import android.widget.Toast
import androidx.activity.result.contract.ActivityResultContracts
import androidx.core.content.ContextCompat
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.repeatOnLifecycle
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

class SettingsFragment : Fragment() {

    private val dnsPingResults = mutableMapOf<String, Long?>()

    private val dnsPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
        if (result.resultCode == Activity.RESULT_OK) {
            startDnsOnlyService()
        } else {
            Toast.makeText(requireContext(), R.string.vpn_permission_denied, Toast.LENGTH_LONG).show()
        }
    }

    override fun onCreateView(
        inflater: LayoutInflater, container: ViewGroup?, savedInstanceState: Bundle?,
    ): View = inflater.inflate(R.layout.fragment_settings, container, false)

    override fun onViewCreated(view: View, savedInstanceState: Bundle?) {
        super.onViewCreated(view, savedInstanceState)

        // Language: system default / فارسی (RTL) / English, persisted by AppCompat.
        val group = view.findViewById<RadioGroup>(R.id.language_group)
        val current = AppCompatDelegate.getApplicationLocales().toLanguageTags()
        group.check(
            when {
                current.startsWith("fa") -> R.id.lang_fa
                current.startsWith("en") -> R.id.lang_en
                else -> R.id.lang_system
            }
        )
        group.setOnCheckedChangeListener { _, checkedId ->
            val locales = when (checkedId) {
                R.id.lang_fa -> LocaleListCompat.forLanguageTags("fa")
                R.id.lang_en -> LocaleListCompat.forLanguageTags("en")
                else -> LocaleListCompat.getEmptyLocaleList()
            }
            AppCompatDelegate.setApplicationLocales(locales)
        }


        val version = try {
            requireContext().packageManager
                .getPackageInfo(requireContext().packageName, 0).versionName
        } catch (e: Exception) {
            "0.2.0"
        }
        view.findViewById<com.google.android.material.switchmaterial.SwitchMaterial>(
            R.id.smart_routing_switch
        ).apply {
            isChecked = Prefs.smartRouting
            setOnCheckedChangeListener { _, checked -> Prefs.smartRouting = checked }
        }
        view.findViewById<com.google.android.material.switchmaterial.SwitchMaterial>(
            R.id.byedpi_switch
        ).apply {
            isChecked = Prefs.byeDpiEnabled
            setOnCheckedChangeListener { _, checked -> Prefs.byeDpiEnabled = checked }
        }

        view.findViewById<TextView>(R.id.about_text).text =
            getString(R.string.about_text, version)

        view.findViewById<Button>(R.id.licenses_button).setOnClickListener {
            AlertDialog.Builder(requireContext())
                .setTitle(R.string.settings_licenses)
                .setMessage(R.string.licenses_body)
                .setPositiveButton(android.R.string.ok, null)
                .show()
        }

        // Connection mode: Auto / WireGuard / MASQUE (Aether --wg / --masque).
        val modeGroup = view.findViewById<RadioGroup>(R.id.mode_group)
        modeGroup.check(
            when (Prefs.warpMode) {
                "wg" -> R.id.mode_wg
                "masque" -> R.id.mode_masque
                else -> R.id.mode_auto
            }
        )
        modeGroup.setOnCheckedChangeListener { _, checkedId ->
            Prefs.warpMode = when (checkedId) {
                R.id.mode_wg -> "wg"
                R.id.mode_masque -> "masque"
                else -> "auto"
            }
        }

        setupDnsSection(view)

        // Update check against GitHub Releases.
        view.findViewById<TextView>(R.id.current_version).text =
            getString(R.string.current_version, version)
        val updateStatus = view.findViewById<TextView>(R.id.update_status)
        val checkButton = view.findViewById<Button>(R.id.check_update_button)
        checkButton.setOnClickListener {
            checkButton.isEnabled = false
            updateStatus.visibility = View.VISIBLE
            updateStatus.setText(R.string.checking_update)
            viewLifecycleOwner.lifecycleScope.launch {
                when (val result = UpdateChecker.check(version ?: "0.2.0")) {
                    is UpdateChecker.Result.UpToDate -> {
                        updateStatus.setText(R.string.up_to_date)
                    }
                    is UpdateChecker.Result.UpdateAvailable -> {
                        updateStatus.text =
                            getString(R.string.update_available, result.latestVersion)
                        val url = result.downloadUrl ?: result.releaseUrl
                        if (url != null) {
                            AlertDialog.Builder(requireContext())
                                .setMessage(
                                    getString(R.string.update_available, result.latestVersion)
                                )
                                .setPositiveButton(R.string.update_download) { _, _ ->
                                    startActivity(
                                        Intent(Intent.ACTION_VIEW, Uri.parse(url))
                                    )
                                }
                                .setNegativeButton(android.R.string.cancel, null)
                                .show()
                        }
                    }
                    is UpdateChecker.Result.Failed -> {
                        updateStatus.setText(R.string.update_failed)
                    }
                }
                checkButton.isEnabled = true
            }
        }
    }

    // ------------------------------------------------------------- DNS section

    private fun setupDnsSection(view: View) {
        val list = view.findViewById<LinearLayout>(R.id.dns_list)
        val pingButton = view.findViewById<Button>(R.id.dns_ping_button)
        val dnsOnlyButton = view.findViewById<Button>(R.id.dns_only_button)

        fun renderDnsList() {
            list.removeAllViews()
            // Auto row first, then each service: name • purpose • ping.
            val rows = listOf<Pair<String, String>>(
                DnsServices.AUTO_ID to getString(R.string.dns_auto)
            ) + DnsServices.all.map { service ->
                val ping = dnsPingResults[service.id]?.let { " • ${it}ms" } ?: ""
                service.id to "${service.name} • ${getString(service.purpose.labelRes)}$ping"
            }
            rows.forEach { (id, label) ->
                val selected = Prefs.dnsServiceId == id
                val row = TextView(requireContext()).apply {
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
                        Prefs.dnsServiceId = id
                        renderDnsList()
                    }
                }
                list.addView(row)
            }
        }
        renderDnsList()

        pingButton.setOnClickListener {
            pingButton.isEnabled = false
            pingButton.setText(R.string.dns_pinging)
            viewLifecycleOwner.lifecycleScope.launch {
                val results = withContext(Dispatchers.IO) {
                    DnsServices.all.map { service ->
                        async { service.id to DnsPing.measureMs(service.primary) }
                    }.awaitAll()
                }
                dnsPingResults.clear()
                dnsPingResults.putAll(results)
                // Auto = fastest responding service.
                results.filter { it.second != null }
                    .minByOrNull { it.second!! }
                    ?.let { Prefs.dnsAutoPickedId = it.first }
                renderDnsList()
                pingButton.isEnabled = true
                pingButton.setText(R.string.dns_ping_test)
            }
        }

        fun renderDnsOnlyButton() {
            val active = VpnState.info.value.dnsOnly &&
                VpnState.state.value == ConnectionState.CONNECTED
            dnsOnlyButton.setText(
                if (active) R.string.dns_only_disable else R.string.dns_only_enable
            )
        }
        renderDnsOnlyButton()
        viewLifecycleOwner.lifecycleScope.launch {
            viewLifecycleOwner.repeatOnLifecycle(Lifecycle.State.STARTED) {
                VpnState.info.collect { renderDnsOnlyButton() }
            }
        }

        dnsOnlyButton.setOnClickListener {
            val active = VpnState.info.value.dnsOnly &&
                VpnState.state.value == ConnectionState.CONNECTED
            when {
                active -> {
                    val intent = Intent(requireContext(), WallWebVpnService::class.java)
                        .setAction(WallWebVpnService.ACTION_STOP)
                    requireContext().startService(intent)
                }
                VpnState.state.value != ConnectionState.DISCONNECTED -> {
                    // Full VPN is running; DNS choice already applies inside it.
                    Toast.makeText(
                        requireContext(), R.string.status_connected, Toast.LENGTH_SHORT
                    ).show()
                }
                else -> {
                    val prepareIntent = VpnService.prepare(requireContext())
                    if (prepareIntent != null) {
                        dnsPermissionLauncher.launch(prepareIntent)
                    } else {
                        startDnsOnlyService()
                    }
                }
            }
        }
    }

    private fun startDnsOnlyService() {
        val intent = Intent(requireContext(), WallWebVpnService::class.java)
            .setAction(WallWebVpnService.ACTION_START_DNS)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            requireContext().startForegroundService(intent)
        } else {
            requireContext().startService(intent)
        }
    }
}
