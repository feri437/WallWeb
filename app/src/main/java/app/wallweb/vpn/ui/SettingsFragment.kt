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
import app.wallweb.vpn.UpdateChecker
import kotlinx.coroutines.launch

class SettingsFragment : Fragment() {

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
            "0.1.0"
        }
        view.findViewById<TextView>(R.id.about_text).text =
            getString(R.string.about_text, version)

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
                when (val result = UpdateChecker.check(version ?: "0.1.0")) {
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
}
