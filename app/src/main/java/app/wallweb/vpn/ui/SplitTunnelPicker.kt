package app.wallweb.vpn.ui

import android.content.Context
import android.content.Intent
import android.graphics.drawable.Drawable
import android.text.Editable
import android.text.TextWatcher
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.widget.BaseAdapter
import android.widget.CheckBox
import android.widget.EditText
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.ListView
import android.widget.TextView
import androidx.appcompat.app.AlertDialog
import androidx.core.content.ContextCompat
import app.wallweb.vpn.CrashLog
import app.wallweb.vpn.Prefs
import app.wallweb.vpn.R
import app.wallweb.vpn.SplitTunnel
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * Split-tunneling app picker (Settings).
 *
 * Lists launcher apps only — MAIN/LAUNCHER intent query
 * plus the matching <queries> element in the manifest —
 * so the app needs no QUERY_ALL_PACKAGES (a Play
 * restricted permission). Our own package is never
 * listed: its TUN policy is fixed per route (see
 * SplitTunnel.apply). A picked app that has since been
 * uninstalled stays listed (package name, "not found")
 * so the pick can be removed instead of lingering.
 *
 * Every toggle persists immediately to the active
 * mode's pick list; [onChanged] refreshes the Settings
 * summary behind the dialog. Design matches Configs:
 * quiet search pill with orange focus ring, tonal
 * orange selected rows.
 */
object SplitTunnelPicker {

    // One picker at a time: the split-mode radio opens
    // it and a queued choose-row tap stacked a second.
    private var showingDialog: AlertDialog? = null

    private data class AppEntry(
        val packageName: String,
        val label: String,
        val icon: Drawable?,
        /** Picked but no longer a launcher app here. */
        val missing: Boolean,
    )

    fun dismiss() {
        showingDialog?.dismiss()
        showingDialog = null
    }

    fun show(
        context: Context,
        scope: CoroutineScope,
        onChanged: () -> Unit,
        onDismiss: () -> Unit = {},
    ) {
        if (showingDialog?.isShowing == true) return
        val mode = SplitTunnel.fromPrefs().mode
        if (mode == SplitTunnel.Mode.ALL) return
        val picked = (
            if (mode == SplitTunnel.Mode.BYPASS) {
                Prefs.splitTunnelBypassApps
            } else {
                Prefs.splitTunnelOnlyApps
            }
            ).toMutableSet()

        fun persist() {
            if (mode == SplitTunnel.Mode.BYPASS) {
                Prefs.splitTunnelBypassApps = picked
            } else {
                Prefs.splitTunnelOnlyApps = picked
            }
            onChanged()
        }

        val density = context.resources.displayMetrics.density
        fun dp(value: Int): Int = (value * density).toInt()

        val search = EditText(context).apply {
            setBackgroundResource(R.drawable.bg_configs_search)
            setHint(R.string.settings_split_search)
            setTextColor(
                ContextCompat.getColor(context, R.color.ww_text),
            )
            setHintTextColor(
                ContextCompat.getColor(
                    context, R.color.ww_text_dim,
                ),
            )
            textSize = 14f
            minHeight = dp(48)
            setPaddingRelative(dp(14), 0, dp(14), 0)
            setCompoundDrawablesRelativeWithIntrinsicBounds(
                R.drawable.ic_configs_search, 0, 0, 0,
            )
            compoundDrawablePadding = dp(8)
            inputType = android.text.InputType.TYPE_CLASS_TEXT or
                android.text.InputType
                    .TYPE_TEXT_FLAG_NO_SUGGESTIONS
            imeOptions =
                android.view.inputmethod.EditorInfo.IME_ACTION_SEARCH
            importantForAutofill =
                View.IMPORTANT_FOR_AUTOFILL_NO
        }
        val status = TextView(context).apply {
            setText(R.string.settings_split_loading)
            textSize = 12f
            setTextColor(
                ContextCompat.getColor(
                    context, R.color.ww_text_dim,
                ),
            )
            setPaddingRelative(dp(4), dp(8), dp(4), dp(2))
        }
        val list = ListView(context).apply {
            divider = null
            dividerHeight = 0
            clipToPadding = false
            setPadding(0, 0, 0, dp(8))
            // Fixed height: the dialog must not resize
            // under the user's finger as search filters.
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                minOf(
                    dp(440),
                    (context.resources.displayMetrics
                        .heightPixels * 0.55f).toInt(),
                ),
            )
        }
        val root = LinearLayout(context).apply {
            orientation = LinearLayout.VERTICAL
            setPaddingRelative(dp(16), dp(10), dp(16), 0)
            addView(search)
            addView(status)
            addView(list)
        }

        var allApps: List<AppEntry> = emptyList()
        var visibleApps: List<AppEntry> = emptyList()

        fun renderStatus() {
            status.text = when {
                allApps.isEmpty() ->
                    context.getString(
                        R.string.settings_split_loading,
                    )
                visibleApps.isEmpty() ->
                    context.getString(
                        R.string.settings_split_none_found,
                    )
                else -> context.getString(
                    R.string.settings_split_picked_count,
                    picked.size,
                )
            }
        }

        val adapter = object : BaseAdapter() {
            override fun getCount(): Int = visibleApps.size
            override fun getItem(position: Int): AppEntry =
                visibleApps[position]

            override fun getItemId(position: Int): Long =
                position.toLong()

            override fun hasStableIds(): Boolean = false

            override fun getView(
                position: Int,
                convertView: View?,
                parent: ViewGroup,
            ): View {
                val row = convertView ?: LayoutInflater
                    .from(context)
                    .inflate(
                        R.layout.item_split_app, parent, false,
                    )
                val app = visibleApps[position]
                val isPicked = app.packageName in picked
                row.setBackgroundResource(
                    if (isPicked) {
                        R.drawable.bg_settings_dns_row_selected
                    } else {
                        R.drawable.bg_settings_dns_row
                    },
                )
                row.isSelected = isPicked
                row.contentDescription =
                    if (isPicked) "✓ ${app.label}" else app.label
                row.findViewById<ImageView>(
                    R.id.split_app_icon,
                ).setImageDrawable(app.icon)
                row.findViewById<TextView>(
                    R.id.split_app_label,
                ).apply {
                    text = app.label
                    setTextColor(
                        ContextCompat.getColor(
                            context,
                            if (isPicked) {
                                R.color.ww_on_primary_container
                            } else {
                                R.color.ww_text
                            },
                        ),
                    )
                }
                row.findViewById<TextView>(
                    R.id.split_app_package,
                ).text = if (app.missing) {
                    context.getString(
                        R.string.settings_split_missing,
                    )
                } else {
                    app.packageName
                }
                row.findViewById<CheckBox>(
                    R.id.split_app_check,
                ).isChecked = isPicked
                row.setOnClickListener {
                    // Toggle from the CURRENT set, not the
                    // bind-time capture: a rapid second tap
                    // before rebind re-added instead of
                    // unpicking.
                    if (app.packageName in picked) {
                        picked.remove(app.packageName)
                    } else if (picked.size < 500) {
                        // Prefs caps the stored list at
                        // 500 (sorted): adding past it
                        // showed picked here while the
                        // stored list silently dropped
                        // the alphabetically-last picks.
                        picked.add(app.packageName)
                    }
                    persist()
                    notifyDataSetChanged()
                    renderStatus()
                }
                return row
            }
        }
        list.adapter = adapter

        fun applyFilter() {
            val query = search.text?.toString()
                ?.trim()?.lowercase().orEmpty()
            visibleApps = if (query.isEmpty()) {
                allApps
            } else {
                allApps.filter {
                    it.label.lowercase().contains(query) ||
                        it.packageName.lowercase()
                            .contains(query)
                }
            }
            adapter.notifyDataSetChanged()
            renderStatus()
        }
        search.addTextChangedListener(object : TextWatcher {
            override fun beforeTextChanged(
                s: CharSequence?, start: Int,
                count: Int, after: Int,
            ) = Unit

            override fun onTextChanged(
                s: CharSequence?, start: Int,
                before: Int, count: Int,
            ) = Unit

            override fun afterTextChanged(s: Editable?) {
                applyFilter()
            }
        })

        val dialog = AlertDialog.Builder(context)
            .setTitle(
                if (mode == SplitTunnel.Mode.BYPASS) {
                    R.string.settings_split_bypass
                } else {
                    R.string.settings_split_only
                },
            )
            .setView(root)
            .setNeutralButton(R.string.settings_split_clear, null)
            .setPositiveButton(android.R.string.ok, null)
            .create()
        showingDialog = dialog
        dialog.setOnDismissListener {
            if (showingDialog === dialog) {
                showingDialog = null
            }
            onDismiss()
        }
        try {
            dialog.show()
        } catch (t: Throwable) {
            if (showingDialog === dialog) {
                showingDialog = null
            }
            CrashLog.record("split picker show", t)
            return
        }
        // Clear keeps the picker open (clear-then-repick
        // is one flow); the stock neutral button would
        // dismiss it.
        dialog.getButton(AlertDialog.BUTTON_NEUTRAL)
            ?.setOnClickListener {
                if (picked.isNotEmpty()) {
                    picked.clear()
                    persist()
                    adapter.notifyDataSetChanged()
                    renderStatus()
                }
            }

        scope.launch {
            val loaded = try {
                withContext(Dispatchers.IO) {
                    // Snapshot: the IO load must not
                    // read the mutable set while Clear
                    // (main thread) mutates it.
                    loadLauncherApps(context, picked.toSet())
                }
            } catch (t: Throwable) {
                CrashLog.record("split-tunnel app list", t)
                emptyList()
            }
            if (!dialog.isShowing) return@launch
            allApps = loaded
            applyFilter()
        }
    }

    /** Launcher apps (deduped, own package excluded),
     *  picked first then alphabetical; picked-but-gone
     *  packages appended so they can be unpicked. Runs
     *  on IO: label/icon loading is binder + decode. */
    private fun loadLauncherApps(
        context: Context,
        picked: Set<String>,
    ): List<AppEntry> {
        val pm = context.packageManager
        val intent = Intent(Intent.ACTION_MAIN)
            .addCategory(Intent.CATEGORY_LAUNCHER)
        val byPackage = linkedMapOf<String, AppEntry>()
        for (resolve in pm.queryIntentActivities(intent, 0)) {
            val info = resolve.activityInfo ?: continue
            val pkg = info.packageName ?: continue
            if (pkg == context.packageName) continue
            if (pkg in byPackage) continue
            val label = try {
                resolve.loadLabel(pm)?.toString()
                    ?.takeIf { it.isNotBlank() } ?: pkg
            } catch (_: Throwable) {
                pkg
            }
            val icon = try {
                resolve.loadIcon(pm)
            } catch (_: Throwable) {
                null
            }
            byPackage[pkg] = AppEntry(
                packageName = pkg,
                label = label,
                icon = icon,
                missing = false,
            )
        }
        val missing = picked
            .filter { it !in byPackage }
            .sorted()
            .map { pkg ->
                AppEntry(
                    packageName = pkg,
                    label = pkg,
                    icon = try {
                        pm.defaultActivityIcon
                    } catch (_: Throwable) {
                        null
                    },
                    missing = true,
                )
            }
        return byPackage.values.sortedWith(
            compareByDescending<AppEntry> {
                it.packageName in picked
            }.thenBy { it.label.lowercase() },
        ) + missing
    }
}
