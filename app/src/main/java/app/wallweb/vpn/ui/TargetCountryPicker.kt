package app.wallweb.vpn.ui

import android.content.Context
import android.content.Intent
import android.graphics.Typeface
import android.view.View
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast
import androidx.core.content.ContextCompat
import app.wallweb.vpn.ConnectionState
import app.wallweb.vpn.CountryNames
import app.wallweb.vpn.ExitPolicy
import app.wallweb.vpn.Prefs
import app.wallweb.vpn.R
import app.wallweb.vpn.VpnState
import app.wallweb.vpn.configs.ConfigCatalog
import app.wallweb.vpn.vpngate.VpnGateCountry
import com.google.android.material.bottomsheet.BottomSheetDialog
import java.util.Locale

/**
 * Target-country picker (Home + Protocols): pick ONE
 * exit country; Connect then tests every method that
 * can exit there and connects the fastest proven one
 * in that country only (Candidates.forCountry).
 * "Off" returns to the normal selected-method connect.
 * Countries with configs come first (count shown);
 * every other ISO country follows (Aether/VPN Gate/
 * Tor can exit where no config exists). RU/CN never
 * offered (ExitPolicy).
 */
object TargetCountryPicker {

    // One sheet at a time: a rapid double-tap on the
    // entry button (Home + Protocols) stacked two.
    private var showingSheet: BottomSheetDialog? = null

    private fun dp(ctx: Context, v: Int): Int =
        (v * ctx.resources.displayMetrics.density).toInt()

    /** Button label for the current pick. */
    fun label(ctx: Context): String {
        val cc = Prefs.targetCountry
            ?: return ctx.getString(R.string.target_country_off)
        val name = CountryNames.shortName(
            cc, ctx.resources.configuration.locales[0],
        )
        return ctx.getString(
            R.string.target_country_on,
            "${VpnGateCountry.flagEmoji(cc)} $name",
        )
    }

    fun dismiss() {
        showingSheet?.dismiss()
        showingSheet = null
    }

    fun show(ctx: Context, onPicked: () -> Unit) {
        if (showingSheet?.isShowing == true) return
        val sheet = BottomSheetDialog(ctx)
        showingSheet = sheet
        sheet.setOnDismissListener {
            if (showingSheet === sheet) showingSheet = null
        }
        val pad = dp(ctx, 16)
        val content = LinearLayout(ctx).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(pad, dp(ctx, 10), pad, pad)
        }
        content.addView(TextView(ctx).apply {
            setText(R.string.target_country_title)
            setCompoundDrawablesRelativeWithIntrinsicBounds(
                R.drawable.ic_location, 0, 0, 0,
            )
            compoundDrawablePadding = dp(ctx, 8)
            gravity = android.view.Gravity.CENTER_VERTICAL
            textSize = 18f
            setTypeface(typeface, Typeface.BOLD)
            setTextColor(
                ContextCompat.getColor(ctx, R.color.ww_text),
            )
        })
        content.addView(TextView(ctx).apply {
            setText(R.string.target_country_hint)
            textSize = 12f
            setTextColor(
                ContextCompat.getColor(
                    ctx, R.color.ww_text_dim,
                ),
            )
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT,
            ).apply { topMargin = dp(ctx, 6) }
        })
        val search = EditText(ctx).apply {
            hint = ctx.getString(R.string.country_picker_search)
            isSingleLine = true
            textSize = 13f
            minHeight = dp(ctx, 48)
            setBackgroundResource(R.drawable.bg_configs_search)
            setPadding(dp(ctx, 14), 0, dp(ctx, 14), 0)
            setTextColor(
                ContextCompat.getColor(ctx, R.color.ww_text),
            )
            setHintTextColor(
                ContextCompat.getColor(
                    ctx, R.color.ww_text_dim,
                ),
            )
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT,
            ).apply { topMargin = dp(ctx, 6) }
        }
        content.addView(search)
        val rows = LinearLayout(ctx).apply {
            orientation = LinearLayout.VERTICAL
        }
        content.addView(ScrollView(ctx).apply {
            addView(rows)
            isVerticalScrollBarEnabled = false
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                minOf(
                    dp(ctx, 420),
                    (ctx.resources.displayMetrics
                        .heightPixels * 0.45).toInt(),
                ),
            ).apply { topMargin = dp(ctx, 6) }
        })
        sheet.setContentView(content)

        var picked = false
        fun pick(code: String?, text: String) {
            if (picked) return
            picked = true
            Prefs.targetCountry = code
            sheet.dismiss()
            onPicked()
            val reconnect = VpnState.state.value !=
                ConnectionState.DISCONNECTED
            var dispatched = false
            if (reconnect) {
                try {
                    ctx.startService(
                        Intent(
                            ctx,
                            app.wallweb.vpn.vpn
                                .WallWebVpnService::class.java,
                        ).setAction(
                            app.wallweb.vpn.vpn
                                .WallWebVpnService.ACTION_START,
                        ),
                    )
                    dispatched = true
                } catch (_: Throwable) {
                }
            }
            // Never claim "reconnecting" when the restart
            // could not even be dispatched: the pick then
            // applies on the next connect, say so.
            Toast.makeText(
                ctx,
                when {
                    dispatched -> ctx.getString(
                        R.string.country_picker_reconnecting,
                        text,
                    )
                    reconnect -> ctx.getString(
                        R.string.applies_next_connect,
                    )
                    else -> ctx.getString(
                        R.string.country_picker_selected, text,
                    )
                },
                Toast.LENGTH_LONG,
            ).show()
        }

        fun row(
            text: String, selected: Boolean,
            onTap: () -> Unit,
        ): View = TextView(ctx).apply {
            this.text = text
            textSize = 15f
            minHeight = dp(ctx, 48)
            gravity = android.view.Gravity.CENTER_VERTICAL
            setPadding(dp(ctx, 14), dp(ctx, 8), dp(ctx, 14), dp(ctx, 8))
            setBackgroundResource(
                if (selected) {
                    R.drawable.bg_protocols_country_selected
                } else {
                    R.drawable.bg_protocols_country
                },
            )
            setTextColor(
                ContextCompat.getColor(ctx, R.color.ww_text),
            )
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT,
            ).apply { topMargin = dp(ctx, 6) }
            setOnClickListener { onTap() }
        }

        val counts = try {
            ConfigCatalog.countryGroups()
                .mapNotNull { g ->
                    g.code?.let { it to g.items.size }
                }.toMap()
        } catch (_: Throwable) {
            emptyMap()
        }
        val all = Locale.getISOCountries()
            .filter { !ExitPolicy.isExcluded(it) }
        val ordered = all.sortedWith(
            compareByDescending<String> { counts[it] ?: 0 }
                .thenBy {
                    CountryNames.shortName(
                        it, ctx.resources.configuration.locales[0],
                    )
                },
        )
        fun render(query: String) {
            rows.removeAllViews()
            val q = query.trim().lowercase()
            if (q.isEmpty()) {
                rows.addView(row(
                    ctx.getString(R.string.target_country_any),
                    Prefs.targetCountry == null,
                ) {
                    pick(
                        null,
                        ctx.getString(
                            R.string.target_country_any,
                        ),
                    )
                })
            }
            var shown = 0
            for (cc in ordered) {
                val name = CountryNames.shortName(
                    cc, ctx.resources.configuration.locales[0],
                )
                val en = CountryNames.shortName(
                    cc, Locale.ENGLISH,
                )
                val fa = CountryNames.shortName(
                    cc, Locale("fa"),
                )
                if (q.isNotEmpty() &&
                    !name.lowercase().contains(q) &&
                    !en.lowercase().contains(q) &&
                    !fa.contains(q) &&
                    !cc.lowercase().contains(q)
                ) {
                    continue
                }
                if (++shown > 80) break
                val count = counts[cc]
                val text = buildString {
                    append(VpnGateCountry.flagEmoji(cc))
                    append("  ").append(name)
                    append("  ").append(cc)
                    if (count != null) {
                        append("  ·  ").append(count)
                    }
                }
                rows.addView(row(
                    text, Prefs.targetCountry == cc,
                ) { pick(cc, text) })
            }
        }
        render("")
        search.addTextChangedListener(
            object : android.text.TextWatcher {
                override fun beforeTextChanged(
                    s: CharSequence?, a: Int, b: Int, c: Int,
                ) = Unit
                override fun onTextChanged(
                    s: CharSequence?, a: Int, b: Int, c: Int,
                ) {
                    render(s?.toString().orEmpty())
                }
                override fun afterTextChanged(
                    s: android.text.Editable?,
                ) = Unit
            },
        )
        try {
            sheet.show()
        } catch (_: Throwable) {
            if (showingSheet === sheet) showingSheet = null
        }
    }

    /** Full-width button opening the picker. */
    fun button(ctx: Context, onPicked: () -> Unit): Button =
        Button(
            ctx, null, 0,
            R.style.Widget_WallWeb_Button_Secondary,
        ).apply {
            text = label(ctx)
            setCompoundDrawablesRelativeWithIntrinsicBounds(
                R.drawable.ic_location, 0, 0, 0,
            )
            compoundDrawablePadding = dp(ctx, 8)
            isAllCaps = false
            textSize = 13f
            minHeight = dp(ctx, 48)
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT,
            ).apply {
                topMargin = dp(ctx, 6)
                bottomMargin = dp(ctx, 0)
            }
            setOnClickListener {
                show(ctx) {
                    text = label(ctx)
                    onPicked()
                }
            }
        }
}
