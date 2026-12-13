package app.wallweb.vpn.ui

import android.content.Context
import android.content.Intent
import android.graphics.Typeface
import android.view.View
import android.widget.ImageView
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
 * Location picker (Home + Protocols): pick ONE exit
 * country without changing the selected protocol.
 * Connect pins that protocol to the country; only
 * Auto/Foreign test every method (their own ladders)
 * and rank by lowest IP risk.
 * "Off" returns to any allowed exit for the protocol.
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

        // Chic row (v0.7.62): flag tile, bold name,
        // code/count pill at the end, check when picked.
        // The old plain text line read as a settings list.
        fun row(
            flag: String?, name: String, meta: String?,
            selected: Boolean, onTap: () -> Unit,
        ): View = LinearLayout(ctx).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = android.view.Gravity.CENTER_VERTICAL
            minimumHeight = dp(ctx, 56)
            setPadding(dp(ctx, 10), dp(ctx, 7), dp(ctx, 12), dp(ctx, 7))
            setBackgroundResource(
                if (selected) {
                    R.drawable.bg_protocols_country_selected
                } else {
                    R.drawable.bg_protocols_country
                },
            )
            isClickable = true
            isFocusable = true
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT,
            ).apply { topMargin = dp(ctx, 6) }
            contentDescription = name +
                (meta?.let { " $it" } ?: "")
            addView(TextView(ctx).apply {
                text = flag ?: "\uD83C\uDF10"
                textSize = 19f
                gravity = android.view.Gravity.CENTER
                setBackgroundResource(
                    R.drawable.bg_settings_icon_tile,
                )
                layoutParams = LinearLayout.LayoutParams(
                    dp(ctx, 40), dp(ctx, 40),
                )
                importantForAccessibility =
                    View.IMPORTANT_FOR_ACCESSIBILITY_NO
            })
            addView(TextView(ctx).apply {
                text = name
                textSize = 15f
                maxLines = 1
                ellipsize = android.text.TextUtils.TruncateAt.END
                if (selected) {
                    setTypeface(typeface, Typeface.BOLD)
                }
                setTextColor(
                    ContextCompat.getColor(ctx, R.color.ww_text),
                )
                layoutParams = LinearLayout.LayoutParams(
                    0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f,
                ).apply { marginStart = dp(ctx, 12) }
                importantForAccessibility =
                    View.IMPORTANT_FOR_ACCESSIBILITY_NO
            })
            if (meta != null) {
                addView(TextView(ctx).apply {
                    text = meta
                    textSize = 11f
                    setTypeface(typeface, Typeface.BOLD)
                    gravity = android.view.Gravity.CENTER
                    setPadding(
                        dp(ctx, 8), dp(ctx, 3),
                        dp(ctx, 8), dp(ctx, 3),
                    )
                    setBackgroundResource(
                        R.drawable.bg_configs_count_pill,
                    )
                    setTextColor(
                        ContextCompat.getColor(
                            ctx, R.color.ww_orange,
                        ),
                    )
                    layoutParams = LinearLayout.LayoutParams(
                        LinearLayout.LayoutParams.WRAP_CONTENT,
                        LinearLayout.LayoutParams.WRAP_CONTENT,
                    ).apply { marginStart = dp(ctx, 8) }
                    importantForAccessibility =
                        View.IMPORTANT_FOR_ACCESSIBILITY_NO
                })
            }
            if (selected) {
                addView(ImageView(ctx).apply {
                    setImageResource(R.drawable.ic_check)
                    layoutParams = LinearLayout.LayoutParams(
                        dp(ctx, 20), dp(ctx, 20),
                    ).apply { marginStart = dp(ctx, 8) }
                    importantForAccessibility =
                        View.IMPORTANT_FOR_ACCESSIBILITY_NO
                })
            }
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
                    null,
                    ctx.getString(R.string.target_country_any),
                    null,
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
                val meta = if (count != null) {
                    "$cc \u00b7 $count"
                } else {
                    cc
                }
                val text = VpnGateCountry.flagEmoji(cc) +
                    "  " + name
                rows.addView(row(
                    VpnGateCountry.flagEmoji(cc), name, meta,
                    Prefs.targetCountry == cc,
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

    /**
     * Entry row opening the picker (Home + Protocols).
     * Chic card (v0.7.62): location icon tile, bold label,
     * one-line subtitle, chevron — the old Material button
     * pinned the icon to the far edge with centred text
     * floating alone. [text] mirrors the label so callers
     * keep syncing it exactly like the old Button.
     */
    class EntryView(ctx: Context) : LinearLayout(ctx) {
        private val titleView: TextView
        private val subtitleView: TextView
        private val iconView: ImageView

        var text: CharSequence
            get() = titleView.text
            set(value) {
                if (titleView.text != value) {
                    titleView.text = value
                }
                refreshStyle()
            }

        init {
            orientation = HORIZONTAL
            gravity = android.view.Gravity.CENTER_VERTICAL
            minimumHeight = dp(ctx, 56)
            setPadding(dp(ctx, 10), dp(ctx, 7), dp(ctx, 12), dp(ctx, 7))
            isClickable = true
            isFocusable = true
            iconView = ImageView(ctx).apply {
                setImageResource(R.drawable.ic_location)
                setBackgroundResource(
                    R.drawable.bg_settings_icon_tile,
                )
                setPadding(
                    dp(ctx, 8), dp(ctx, 8), dp(ctx, 8), dp(ctx, 8),
                )
                layoutParams = LayoutParams(dp(ctx, 38), dp(ctx, 38))
                importantForAccessibility =
                    View.IMPORTANT_FOR_ACCESSIBILITY_NO
            }
            addView(iconView)
            val texts = LinearLayout(ctx).apply {
                orientation = VERTICAL
                layoutParams = LayoutParams(
                    0, LayoutParams.WRAP_CONTENT, 1f,
                ).apply { marginStart = dp(ctx, 12) }
                importantForAccessibility =
                    View.IMPORTANT_FOR_ACCESSIBILITY_NO_HIDE_DESCENDANTS
            }
            titleView = TextView(ctx).apply {
                textSize = 15f
                maxLines = 1
                ellipsize = android.text.TextUtils.TruncateAt.END
                setTypeface(typeface, Typeface.BOLD)
                setTextColor(
                    ContextCompat.getColor(ctx, R.color.ww_text),
                )
            }
            subtitleView = TextView(ctx).apply {
                textSize = 12f
                maxLines = 1
                ellipsize = android.text.TextUtils.TruncateAt.END
                setTextColor(
                    ContextCompat.getColor(
                        ctx, R.color.ww_text_dim,
                    ),
                )
            }
            texts.addView(titleView)
            texts.addView(subtitleView)
            addView(texts)
            addView(ImageView(ctx).apply {
                setImageResource(R.drawable.ic_chevron)
                layoutParams = LayoutParams(dp(ctx, 20), dp(ctx, 20))
                    .apply { marginStart = dp(ctx, 8) }
                importantForAccessibility =
                    View.IMPORTANT_FOR_ACCESSIBILITY_NO
            })
            refreshStyle()
        }

        /** Short-screen home: subtitle drops, row
         *  shrinks so the stats card stays on-screen;
         *  title + contentDescription keep meaning. */
        fun setCompact(compact: Boolean) {
            subtitleView.visibility =
                if (compact) View.GONE else View.VISIBLE
            minimumHeight = dp(context, if (compact) 48 else 56)
            setPadding(
                dp(context, 10), dp(context, if (compact) 4 else 7),
                dp(context, 12), dp(context, if (compact) 4 else 7),
            )
            val icon = dp(context, if (compact) 32 else 38)
            iconView.layoutParams = LayoutParams(icon, icon)
        }

        /** Selected country = tonal fill + orange stroke. */
        fun refreshStyle() {
            val picked = Prefs.targetCountry != null
            setBackgroundResource(
                if (picked) {
                    R.drawable.bg_protocols_country_selected
                } else {
                    R.drawable.bg_card_clickable
                },
            )
            subtitleView.text = context.getString(
                R.string.target_country_subtitle,
            )
            contentDescription = titleView.text.toString() +
                ". " + subtitleView.text
        }
    }

    /** Full-width entry row opening the picker. */
    fun button(ctx: Context, onPicked: () -> Unit): EntryView =
        EntryView(ctx).apply {
            text = label(ctx)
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
