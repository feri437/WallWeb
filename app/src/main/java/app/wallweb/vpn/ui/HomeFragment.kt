package app.wallweb.vpn.ui

import android.animation.ObjectAnimator
import android.animation.PropertyValuesHolder
import android.app.Activity
import android.content.Intent
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.view.animation.AccelerateDecelerateInterpolator
import android.widget.Button
import android.widget.TextView
import android.widget.LinearLayout
import android.widget.Toast
import androidx.activity.result.contract.ActivityResultContracts
import androidx.core.content.ContextCompat
import androidx.fragment.app.Fragment
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.repeatOnLifecycle
import app.wallweb.vpn.ConnectionState
import app.wallweb.vpn.CoreAvailability
import app.wallweb.vpn.CountryNames
import app.wallweb.vpn.CrashLog
import app.wallweb.vpn.Locations
import app.wallweb.vpn.MainActivity
import app.wallweb.vpn.NetworkIdentity
import app.wallweb.vpn.Prefs
import app.wallweb.vpn.Presence
import app.wallweb.vpn.R
import app.wallweb.vpn.RouteProbeUi
import app.wallweb.vpn.VpnState
import app.wallweb.vpn.engine.Candidates
import app.wallweb.vpn.vpngate.VpnGateCountry
import app.wallweb.vpn.vpn.WallWebVpnService
import com.google.android.material.bottomsheet.BottomSheetDialog
import kotlinx.coroutines.launch

/**
 * Home: one obvious connect action, clear state at a glance, location in two
 * taps. No technical jargon. Layout pattern (big central connect control +
 * status + location row) follows proven free-VPN conventions; composition,
 * brand and iconography are WallWeb's own.
 */
class HomeFragment : Fragment() {

    private var ringAnimator: ObjectAnimator? = null
    private var choiceSheet: BottomSheetDialog? = null
    private var choiceSheetKey: String? = null
    // Tested-methods sheet: tracked so a double-tap cannot stack
    // two sheets and rotation dismisses/reopens exactly one
    // (an untracked sheet leaked its window on recreate).
    private var probeSheet: BottomSheetDialog? = null
    // Inbox sheet: tracked like the probe sheet so a
    // double-tap cannot stack two and rotation
    // dismisses exactly one.
    private var inboxSheet: BottomSheetDialog? = null
    private var resultsKey: String? = null
    // Winner ping cell inside the open probe sheet, updated
    // in place from PingState: the row claims «live» but
    // was built once and froze while stats kept moving.
    private var probeWinnerPing: TextView? = null
    private var probeWinnerPingLabel: TextView? = null
    // Last successful online heartbeat: after a long
    // background stay the retained count is stale until
    // the first new heartbeat lands, so it hides first.
    private var lastOnlineAtMs: Long = 0
    private var lastConnectTapMs: Long = 0
    // Suggestion chip one-shot guard: applying is not
    // idempotent (it can restart the live session), and
    // refreshMemoryUi re-renders the chip with a fresh
    // listener, so the guard lives on the fragment keyed
    // by the suggested method, not in the click closure.
    private var suggestionAppliedKey: String? = null
    private var suggestionAppliedMs: Long = 0
    // Target-country button under the method row: its
    // label must follow picks made elsewhere on this
    // screen (suggestion apply clears target mode).
    private var targetButton: TargetCountryPicker.EntryView? = null
    // Physical-network watcher for the operator label:
    // a data-SIM switch (MCI -> SamanTel) must re-label
    // at once, not on the 30 s heartbeat tick.
    private var operatorCallback:
        ConnectivityManager.NetworkCallback? = null

    /** Effective selection, same fallback Protocols hero
     *  and Connect use: a stored method whose core did
     *  not ship for this ABI must not read as selected
     *  on Home while Protocols shows Auto. */
    private fun effectiveLocation(): app.wallweb.vpn.VpnLocation {
        val stored = Locations.byId(Prefs.selectedLocationId)
        val ctx = context ?: return stored
        return if (
            CoreAvailability.locationAvailable(ctx, stored.kind)
        ) {
            stored
        } else {
            Locations.all.first()
        }
    }

    // Notification permission first, then VPN consent: two system
    // dialogs must never race/stack (v0.3.8 audit).
    private val notifPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { requestVpnAndStart() }

    private val vpnPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
        if (result.resultCode == Activity.RESULT_OK) {
            // Consent may return after the session already
            // started another way (tile/notification): never
            // fire a second START over a live session.
            if (VpnState.state.value == ConnectionState.DISCONNECTED) {
                startVpnService()
            }
        } else if (VpnState.state.value == ConnectionState.DISCONNECTED) {
            context?.let {
                Toast.makeText(it, R.string.vpn_permission_denied, Toast.LENGTH_LONG).show()
            }
        }
    }

    /** Localized flag + country exit label, like the notification
     *  (never a bare code, never Tor's T1). */
    private fun exitLabel(code: String?): String? {
        val cc = code?.uppercase()?.takeUnless {
            it == "T1" || it.length != 2
        } ?: return null
        val locale = try {
            resources.configuration.locales[0]
        } catch (_: Throwable) {
            java.util.Locale.getDefault()
        }
        // Short common name (v0.7.17): long official
        // forms wrapped the location/method rows.
        val name = CountryNames.shortName(cc, locale)
        return "${VpnGateCountry.flagEmoji(cc)} $name"
    }

    /** Age of a ping measurement, for honest labelling. */
    private fun pingAgeText(atMs: Long): String {
        if (atMs <= 0) return ""
        val minutes =
            (System.currentTimeMillis() - atMs).coerceAtLeast(0) / 60_000
        return when {
            minutes < 1 -> getString(R.string.method_status_age_now)
            minutes < 60 -> getString(
                R.string.method_status_age_minutes, minutes.toInt(),
            )
            minutes < 60 * 24 -> getString(
                R.string.method_status_age_hours,
                (minutes / 60).toInt(),
            )
            else -> getString(
                R.string.method_status_age_days,
                (minutes / (60 * 24)).toInt(),
            )
        }
    }

    override fun onResume() {
        super.onResume()
        // Bounded radar warm (v1.0.7): Home visible +
        // disconnected only; catalog caps it to one
        // 16-config batch per 10 min, 20 s deadline.
        if (VpnState.state.value ==
            ConnectionState.DISCONNECTED
        ) {
            context?.let {
                app.wallweb.vpn.configs.ConfigCatalog
                    .radarWarm(it)
            }
        }
    }

    override fun onCreateView(
        inflater: LayoutInflater, container: ViewGroup?, savedInstanceState: Bundle?,
    ): View = inflater.inflate(R.layout.fragment_home, container, false)

    override fun onViewCreated(view: View, savedInstanceState: Bundle?) {
        super.onViewCreated(view, savedInstanceState)

        val statusText = view.findViewById<TextView>(R.id.status_text)
        if (Prefs.themeMode == "amoled") {
            // Pure black home (audit): gradient bg_home
            // covered the black root/nav.
            view.setBackgroundColor(android.graphics.Color.BLACK)
        }
        val connectButton = view.findViewById<Button>(R.id.connect_button)
        val ring = view.findViewById<View>(R.id.connect_ring)
        val orbit = view.findViewById<OrbitRingView>(R.id.connect_orbit)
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
        val probeButton = view.findViewById<Button>(
            R.id.probe_results_button,
        )
        val globe = view.findViewById<GlobeView>(R.id.home_globe)
        val locationHint =
            view.findViewById<TextView>(R.id.location_hint)
        val locationRow = view.findViewById<View>(R.id.location_row)
        var lastLocationIconRes = 0
        // Tint is set per state below; mutate so it cannot leak
        // into a recreated view through the shared drawable state.
        statusDot.background = statusDot.background?.mutate()

        // In-app inbox (RahVPN idea): bell overlays the
        // header corner (no height budget change), red
        // badge = unread count, list in a bottom sheet.
        // Local events only; no push, no permission.
        val inboxBell = view.findViewById<View>(R.id.inbox_bell)
        val inboxBadge =
            view.findViewById<TextView>(R.id.inbox_badge)
        var lastInboxRevision = -1
        fun refreshInboxBadge(force: Boolean = false) {
            val revision = Prefs.inboxRevision
            if (!force && revision == lastInboxRevision) return
            lastInboxRevision = revision
            val unread = try {
                Prefs.inboxUnreadCount()
            } catch (_: Throwable) {
                0
            }
            if (unread <= 0) {
                inboxBadge.visibility = View.GONE
                inboxBell.contentDescription =
                    getString(R.string.inbox_bell_desc)
            } else {
                val locale = try {
                    resources.configuration.locales[0]
                } catch (_: Throwable) {
                    java.util.Locale.getDefault()
                }
                val countText = java.text.NumberFormat
                    .getIntegerInstance(locale)
                    .format(unread)
                inboxBadge.text = countText
                inboxBadge.visibility = View.VISIBLE
                inboxBell.contentDescription = getString(
                    R.string.inbox_bell_unread, countText,
                )
            }
        }
        fun showInboxSheet() {
            if (inboxSheet?.isShowing == true) return
            val ctx = requireContext()
            val density = resources.displayMetrics.density
            val sheet = BottomSheetDialog(ctx)
            val pad = (16 * density).toInt()
            val content = LinearLayout(ctx).apply {
                orientation = LinearLayout.VERTICAL
                setPadding(
                    pad, (10 * density).toInt(), pad, pad,
                )
            }
            content.addView(View(ctx).apply {
                setBackgroundResource(
                    R.drawable.bg_configs_count_pill,
                )
                layoutParams = LinearLayout.LayoutParams(
                    (44 * density).toInt(),
                    (5 * density).toInt(),
                ).apply {
                    gravity =
                        android.view.Gravity.CENTER_HORIZONTAL
                    bottomMargin = (12 * density).toInt()
                }
            })
            content.addView(TextView(ctx).apply {
                setText(R.string.inbox_title)
                maxLines = 1
                ellipsize = android.text.TextUtils.TruncateAt.END
                textSize = 20f
                setTypeface(
                    typeface, android.graphics.Typeface.BOLD,
                )
                setTextColor(
                    ContextCompat.getColor(ctx, R.color.ww_text),
                )
            })
            val items = try {
                Prefs.inboxItems()
            } catch (_: Throwable) {
                emptyList()
            }
            if (items.isEmpty()) {
                content.addView(TextView(ctx).apply {
                    setText(R.string.inbox_empty)
                    textSize = 14f
                    setPadding(
                        0, (12 * density).toInt(), 0,
                        (4 * density).toInt(),
                    )
                    setTextColor(
                        ContextCompat.getColor(
                            ctx, R.color.ww_text_dim,
                        ),
                    )
                })
            } else {
                val rowsBox = LinearLayout(ctx).apply {
                    orientation = LinearLayout.VERTICAL
                }
                // Unread dots kept by key so a tap can
                // clear exactly its own dot.
                val dots = mutableMapOf<String, View>()
                items.forEachIndexed { i, item ->
                    val row = LinearLayout(ctx).apply {
                        orientation = LinearLayout.HORIZONTAL
                        gravity =
                            android.view.Gravity.CENTER_VERTICAL
                        val rowPad = (10 * density).toInt()
                        setPadding(rowPad, rowPad, rowPad, rowPad)
                        setBackgroundResource(
                            R.drawable.bg_protocols_country,
                        )
                        layoutParams =
                            LinearLayout.LayoutParams(
                                LinearLayout.LayoutParams
                                    .MATCH_PARENT,
                                LinearLayout.LayoutParams
                                    .WRAP_CONTENT,
                            ).apply {
                                topMargin = if (i == 0) {
                                    (10 * density).toInt()
                                } else {
                                    (8 * density).toInt()
                                }
                            }
                        isClickable = true
                        isFocusable = true
                        contentDescription =
                            item.title + ". " + item.body
                    }
                    val dot = View(ctx).apply {
                        setBackgroundResource(
                            R.drawable.bg_inbox_badge,
                        )
                        layoutParams = LinearLayout.LayoutParams(
                            (8 * density).toInt(),
                            (8 * density).toInt(),
                        ).apply {
                            marginEnd = (10 * density).toInt()
                        }
                        visibility = if (item.read) {
                            View.INVISIBLE
                        } else {
                            View.VISIBLE
                        }
                    }
                    dots[item.key] = dot
                    row.addView(dot)
                    val texts = LinearLayout(ctx).apply {
                        orientation = LinearLayout.VERTICAL
                        layoutParams = LinearLayout.LayoutParams(
                            0,
                            LinearLayout.LayoutParams
                                .WRAP_CONTENT,
                            1f,
                        )
                    }
                    texts.addView(TextView(ctx).apply {
                        text = item.title
                        maxLines = 2
                        ellipsize =
                            android.text.TextUtils.TruncateAt.END
                        textSize = 15f
                        setTypeface(
                            typeface,
                            android.graphics.Typeface.BOLD,
                        )
                        setTextColor(
                            ContextCompat.getColor(
                                ctx, R.color.ww_text,
                            ),
                        )
                    })
                    texts.addView(TextView(ctx).apply {
                        text = item.body
                        maxLines = 3
                        ellipsize =
                            android.text.TextUtils.TruncateAt.END
                        textSize = 13f
                        setTextColor(
                            ContextCompat.getColor(
                                ctx, R.color.ww_text_dim,
                            ),
                        )
                    })
                    texts.addView(TextView(ctx).apply {
                        text = pingAgeText(item.atMs)
                        maxLines = 1
                        textSize = 12f
                        setTextColor(
                            ContextCompat.getColor(
                                ctx, R.color.ww_text_dim,
                            ),
                        )
                    })
                    row.addView(texts)
                    row.setOnClickListener {
                        // Per-item read: tap clears its
                        // dot + badge count at once.
                        try {
                            Prefs.inboxMarkRead(item.key)
                        } catch (_: Throwable) {
                        }
                        dots[item.key]?.visibility =
                            View.INVISIBLE
                        refreshInboxBadge()
                    }
                    rowsBox.addView(row)
                }
                val maxRowsH = minOf(
                    (resources.displayMetrics.heightPixels *
                        0.55).toInt(),
                    (items.size * 96 * density).toInt(),
                    (resources.displayMetrics.heightPixels -
                        230 * resources.configuration.fontScale *
                        density).toInt()
                        .coerceAtLeast((96 * density).toInt()),
                )
                content.addView(
                    android.widget.ScrollView(ctx).apply {
                        isVerticalScrollBarEnabled = false
                        addView(rowsBox)
                        layoutParams = LinearLayout.LayoutParams(
                            LinearLayout.LayoutParams.MATCH_PARENT,
                            maxRowsH,
                        )
                    },
                )
                content.addView(Button(
                    ctx, null, 0,
                    R.style.Widget_WallWeb_Button_Outlined,
                ).apply {
                    setText(R.string.inbox_mark_all_read)
                    isAllCaps = false
                    minimumHeight = (48 * density).toInt()
                    layoutParams = LinearLayout.LayoutParams(
                        LinearLayout.LayoutParams.MATCH_PARENT,
                        LinearLayout.LayoutParams.WRAP_CONTENT,
                    ).apply {
                        topMargin = (12 * density).toInt()
                    }
                    setOnClickListener {
                        try {
                            Prefs.inboxMarkAllRead()
                        } catch (_: Throwable) {
                        }
                        dots.values.forEach {
                            it.visibility = View.INVISIBLE
                        }
                        refreshInboxBadge()
                    }
                })
            }
            content.addView(Button(
                ctx, null, 0,
                R.style.Widget_WallWeb_Button_Outlined,
            ).apply {
                setText(R.string.probe_close)
                isAllCaps = false
                minimumHeight = (48 * density).toInt()
                layoutParams = LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.MATCH_PARENT,
                    LinearLayout.LayoutParams.WRAP_CONTENT,
                ).apply {
                    topMargin = (12 * density).toInt()
                }
                setOnClickListener { sheet.dismiss() }
            })
            sheet.setContentView(content)
            sheet.setOnDismissListener {
                if (inboxSheet === sheet) inboxSheet = null
                refreshInboxBadge()
            }
            inboxSheet = sheet
            sheet.show()
        }
        inboxBell.setOnClickListener { showInboxSheet() }
        // 40dp visual, 48dp touch target (a11y floor):
        // expand the hit rect without growing the
        // header / shrinking the one-page budget.
        (inboxBell.parent as? View)?.post {
            val parent = inboxBell.parent as? View
                ?: return@post
            val extra = (4 * resources.displayMetrics.density)
                .toInt()
            val rect = android.graphics.Rect()
            inboxBell.getHitRect(rect)
            rect.inset(-extra, -extra)
            parent.touchDelegate =
                android.view.TouchDelegate(rect, inboxBell)
        }
        refreshInboxBadge(force = true)

        fun probeRow(
            result: RouteProbeUi, clickable: Boolean,
            first: Boolean = false,
        ): View {
            val ctx = requireContext()
            val row = LinearLayout(ctx).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = android.view.Gravity.CENTER_VERTICAL
                minimumHeight = (52 * resources.displayMetrics.density).toInt()
                val pad = (8 * resources.displayMetrics.density).toInt()
                setPadding(pad, pad, pad, pad)
                // Every row carries the card drawable: winner-only
                // background left clickable rows with no ripple or
                // focus ring (keyboard/TalkBack saw no target).
                setBackgroundResource(
                    if (result.winner) {
                        R.drawable.bg_card_selected
                    } else {
                        R.drawable.bg_protocols_country
                    },
                )
                // Rows are separate cards: 8dp gap, not a
                // merged stack with double borders.
                layoutParams = LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.MATCH_PARENT,
                    LinearLayout.LayoutParams.WRAP_CONTENT,
                ).apply {
                    if (!first) {
                        topMargin =
                            (8 * resources.displayMetrics.density).toInt()
                    }
                }
            }
            val texts = LinearLayout(ctx).apply {
                orientation = LinearLayout.VERTICAL
                layoutParams = LinearLayout.LayoutParams(
                    0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f
                )
            }
            val badges = buildList {
                if (result.recommended) add(getString(R.string.probe_recommended))
                if (result.winner) add(getString(R.string.probe_winner))
            }
            texts.addView(TextView(ctx).apply {
                // Method name alone: badges inline truncated it
                // ("MASQUE TCP (fast) • Rec..."). Badges move to
                // the subtitle line below.
                text = getString(result.methodNameRes)
                maxLines = 1
                ellipsize = android.text.TextUtils.TruncateAt.END
                textSize = 15f
                setTypeface(typeface, android.graphics.Typeface.BOLD)
                setTextColor(
                    ContextCompat.getColor(
                        ctx,
                        when {
                            !result.success -> R.color.ww_text_dim
                            result.winner -> R.color.ww_green
                            result.recommended -> R.color.ww_orange
                            else -> R.color.ww_text
                        }
                    )
                )
            })
            var subtitleText = ""
            texts.addView(TextView(ctx).apply {
                // Subtitle: badges + exit (ping is at the row end).
                text = if (result.success) {
                    (badges + listOfNotNull(
                        result.exitCountry?.let {
                            getString(
                                R.string.probe_ping_exit,
                                exitLabel(it) ?: it,
                            )
                        },
                        result.ipRiskScore?.let {
                            getString(
                                R.string.probe_ip_risk, it,
                            )
                        },
                    )).joinToString("  •  ")
                } else {
                    getString(R.string.probe_failed) + " — " +
                        getString(result.failureReasonRes ?: R.string.probe_fail_timeout)
                }
                maxLines = 1
                ellipsize = android.text.TextUtils.TruncateAt.END
                textSize = 13f
                setTextColor(ContextCompat.getColor(ctx, R.color.ww_text_dim))
                subtitleText = text.toString()
            })
            row.addView(texts)
            if (result.success) {
                // Single source of truth: the WINNER row
                // reads the live PingState — the exact
                // value+timestamp home stats and the
                // notification show — never its frozen
                // test-time number (1500 in the list vs
                // 130 live was the complaint). Other rows
                // keep their test-time real delay, labelled
                // with its age. Unmeasured shows —.
                val live = result.winner &&
                    VpnState.state.value ==
                    ConnectionState.CONNECTED &&
                    !VpnState.info.value.reconnecting
                val shownPing = if (live) {
                    VpnState.info.value.pingMs
                } else {
                    result.pingMs
                }
                val pingCol = LinearLayout(ctx).apply {
                    orientation = LinearLayout.VERTICAL
                    gravity = android.view.Gravity.END
                    layoutParams = LinearLayout.LayoutParams(
                        LinearLayout.LayoutParams.WRAP_CONTENT,
                        LinearLayout.LayoutParams.WRAP_CONTENT,
                    ).apply {
                        marginStart =
                            (12 * resources.displayMetrics.density).toInt()
                    }
                }
                val pingValueView = TextView(ctx).apply {
                    maxLines = 1
                    text = shownPing?.let {
                        getString(R.string.ping_real_ms, it.toInt())
                    } ?: "—"
                    textSize = 15f
                    setTypeface(typeface, android.graphics.Typeface.BOLD)
                    setTextColor(
                        ContextCompat.getColor(
                            ctx,
                            when {
                                shownPing == null -> R.color.ww_text_dim
                                shownPing < 400 -> R.color.ww_green
                                shownPing < 900 -> R.color.ww_orange
                                else -> R.color.ww_red
                            }
                        )
                    )
                }
                pingCol.addView(pingValueView)
                val pingLabelView = TextView(ctx).apply {
                    gravity = android.view.Gravity.END
                    maxLines = 1
                    ellipsize = android.text.TextUtils.TruncateAt.END
                    text = if (live) {
                        getString(R.string.probe_ping_live)
                    } else {
                        getString(R.string.probe_ping_at_test) +
                            pingAgeText(result.pingMeasuredAtMs)
                                .takeIf { it.isNotEmpty() }
                                ?.let { " • $it" }.orEmpty()
                    }
                    textSize = 12f
                    setTextColor(
                        ContextCompat.getColor(ctx, R.color.ww_text_dim)
                    )
                }
                pingCol.addView(pingLabelView)
                if (!clickable && result.winner) {
                    // Open probe sheet: renderProbeResults
                    // keeps this cell on the live PingState.
                    probeWinnerPing = pingValueView
                    probeWinnerPingLabel = pingLabelView
                }
                row.addView(pingCol)
            }
            // One TalkBack stop per row (name + subtitle), not
            // disconnected fragments; children hidden from a11y.
            row.contentDescription =
                getString(result.methodNameRes) +
                    if (subtitleText.isNotBlank()) {
                        ". $subtitleText"
                    } else {
                        ""
                    }
            for (i in 0 until row.childCount) {
                row.getChildAt(i).importantForAccessibility =
                    View.IMPORTANT_FOR_ACCESSIBILITY_NO_HIDE_DESCENDANTS
            }
            if (clickable && result.success) {
                row.isClickable = true
                row.isFocusable = true
                row.setOnClickListener {
                    // One-shot: a rapid second tap during the
                    // dismiss animation must not re-send the pick.
                    row.isClickable = false
                    choiceSheet?.dismiss()
                    sendChooseRoute(result.candidateId)
                }
            }
            return row
        }

        // Tested methods behind a tap (one-page home): a compact
        // button on home, the full list in a bottom sheet. The
        // sheet explains test ping vs live ping once, at the top.
        fun showProbeResultsSheet() {
            if (probeSheet?.isShowing == true) return
            val results = VpnState.info.value.probeResults
            if (results.isEmpty()) return
            val ctx = requireContext()
            val sheet = BottomSheetDialog(ctx)
            val pad = (16 * resources.displayMetrics.density).toInt()
            val content = LinearLayout(ctx).apply {
                orientation = LinearLayout.VERTICAL
                setPadding(
                    pad,
                    (10 * resources.displayMetrics.density).toInt(),
                    pad, pad,
                )
            }
            // Drag handle, same pill as the country picker:
            // this sheet swipe-dismisses, so say so visually.
            content.addView(View(ctx).apply {
                setBackgroundResource(
                    R.drawable.bg_configs_count_pill,
                )
                layoutParams = LinearLayout.LayoutParams(
                    (44 * resources.displayMetrics.density).toInt(),
                    (5 * resources.displayMetrics.density).toInt(),
                ).apply {
                    gravity = android.view.Gravity.CENTER_HORIZONTAL
                    bottomMargin =
                        (12 * resources.displayMetrics.density).toInt()
                }
            })
            content.addView(TextView(ctx).apply {
                setText(R.string.probe_results_title)
                maxLines = 2
                ellipsize = android.text.TextUtils.TruncateAt.END
                textSize = 20f
                setTypeface(typeface, android.graphics.Typeface.BOLD)
                setTextColor(ContextCompat.getColor(ctx, R.color.ww_text))
            })
            content.addView(TextView(ctx).apply {
                setText(R.string.probe_sheet_note)
                textSize = 13f
                setPadding(0, (4 * resources.displayMetrics.density).toInt(), 0, (8 * resources.displayMetrics.density).toInt())
                setTextColor(
                    ContextCompat.getColor(ctx, R.color.ww_text_dim)
                )
            })
            val rowsBox = LinearLayout(ctx).apply {
                orientation = LinearLayout.VERTICAL
            }
            results.forEachIndexed { i, it ->
                rowsBox.addView(
                    probeRow(it, clickable = false, first = i == 0),
                )
            }
            val maxRowsH = minOf(
                (resources.displayMetrics.heightPixels * 0.55).toInt(),
                (results.size * 84 * resources.displayMetrics.density).toInt(),
                // Landscape: title + note + close must stay
                // on-screen, rows scroll in what is left.
                // Reserve scales with font size: at 1.3x the
                // fixed 230dp pushed Close off-screen.
                (resources.displayMetrics.heightPixels -
                    230 * resources.configuration.fontScale *
                    resources.displayMetrics.density).toInt()
                    .coerceAtLeast(
                        (96 * resources.displayMetrics.density).toInt(),
                    ),
            )
            content.addView(
                android.widget.ScrollView(ctx).apply {
                    isVerticalScrollBarEnabled = false
                    addView(rowsBox)
                    layoutParams = LinearLayout.LayoutParams(
                        LinearLayout.LayoutParams.MATCH_PARENT,
                        maxRowsH,
                    )
                },
            )
            content.addView(Button(
                ctx, null, 0,
                R.style.Widget_WallWeb_Button_Outlined,
            ).apply {
                setText(R.string.probe_close)
                isAllCaps = false
                minimumHeight =
                    (48 * resources.displayMetrics.density).toInt()
                layoutParams = LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.MATCH_PARENT,
                    LinearLayout.LayoutParams.WRAP_CONTENT,
                ).apply {
                    topMargin = (12 * resources.displayMetrics.density).toInt()
                }
                setOnClickListener { sheet.dismiss() }
            })
            sheet.setContentView(content)
            sheet.setOnDismissListener {
                if (probeSheet === sheet) {
                    probeSheet = null
                    probeWinnerPing = null
                    probeWinnerPingLabel = null
                }
            }
            probeSheet = sheet
            sheet.show()
        }

        fun renderProbeResults() {
            val info = VpnState.info.value
            val results = info.probeResults
            if (results.isEmpty()) {
                probeButton.visibility = View.GONE
                resultsKey = null
                // An open sheet over cleared results would
                // keep showing a dead session's winner.
                probeSheet?.dismiss()
                return
            }
            // Keep the open sheet's winner cell on the
            // same live PingState as the stats card;
            // during reconnect/failover it must not read
            // «live» for a tunnel that is down.
            if (probeSheet?.isShowing == true) {
                val livePing = if (
                    VpnState.state.value ==
                    ConnectionState.CONNECTED &&
                    !info.reconnecting
                ) {
                    info.pingMs
                } else {
                    null
                }
                probeWinnerPing?.text = livePing?.let {
                    getString(R.string.ping_real_ms, it.toInt())
                } ?: "—"
                context?.let { ctx ->
                    probeWinnerPing?.setTextColor(
                        ContextCompat.getColor(
                            ctx,
                            when {
                                livePing == null ->
                                    R.color.ww_text_dim
                                livePing < 400 -> R.color.ww_green
                                livePing < 900 -> R.color.ww_orange
                                else -> R.color.ww_red
                            },
                        ),
                    )
                }
                probeWinnerPingLabel?.text = if (livePing != null) {
                    getString(R.string.probe_ping_live)
                } else {
                    getString(R.string.probe_ping_at_test)
                }
            }
            val key = results.joinToString("|") {
                "${it.candidateId}:${it.success}:${it.pingMs}:${it.winner}"
            }
            resultsKey = key
            // One compact entry row while connecting/connected;
            // hidden when disconnected (results would be stale).
            if (VpnState.state.value == ConnectionState.DISCONNECTED) {
                probeButton.visibility = View.GONE
                probeSheet?.dismiss()
            } else {
                probeButton.visibility = View.VISIBLE
                // Localized digits: a raw Int showed Latin
                // digits inside the Persian UI.
                val locale = try {
                    resources.configuration.locales[0]
                } catch (_: Throwable) {
                    java.util.Locale.getDefault()
                }
                probeButton.text = getString(
                    R.string.probe_results_title,
                ) + " (" + java.text.NumberFormat
                    .getIntegerInstance(locale)
                    .format(results.size) + ")"
                probeButton.setOnClickListener {
                    showProbeResultsSheet()
                }
            }
            // Ask-after-test sheet.
            if (info.awaitingChoice) {
                if (choiceSheet?.isShowing != true || choiceSheetKey != key) {
                    choiceSheet?.dismiss()
                    val ctx = requireContext()
                    val sheet = BottomSheetDialog(ctx)
                    // Swipe/back dismiss must not strand awaitingChoice
                    // until the 90 s timeout (audit UI-6); the sheet has
                    // an explicit Cancel button.
                    sheet.setCancelable(false)
                    sheet.setCanceledOnTouchOutside(false)
                    val pad = (16 * resources.displayMetrics.density).toInt()
                    val content = LinearLayout(ctx).apply {
                        orientation = LinearLayout.VERTICAL
                        setPadding(pad, pad, pad, pad)
                    }
                    content.addView(TextView(ctx).apply {
                        setText(R.string.probe_choose_title)
                        maxLines = 2
                        ellipsize =
                            android.text.TextUtils.TruncateAt.END
                        textSize = 20f
                        setTypeface(typeface, android.graphics.Typeface.BOLD)
                        setTextColor(ContextCompat.getColor(ctx, R.color.ww_text))
                    })
                    content.addView(TextView(ctx).apply {
                        setText(R.string.probe_choose_desc)
                        textSize = 13f
                        setPadding(0, (4 * resources.displayMetrics.density).toInt(), 0, (8 * resources.displayMetrics.density).toInt())
                        setTextColor(ContextCompat.getColor(ctx, R.color.ww_text_dim))
                    })
                    // Scrollable rows, Cancel pinned at the
                    // bottom (v0.7.23 H6): many results
                    // pushed Cancel off-screen.
                    val rowsBox = LinearLayout(ctx).apply {
                        orientation = LinearLayout.VERTICAL
                    }
                    results.forEachIndexed { i, it ->
                        rowsBox.addView(
                            probeRow(
                                it, clickable = true, first = i == 0,
                            ),
                        )
                    }
                    val maxRowsH = minOf(
                        (resources.displayMetrics.heightPixels * 0.55).toInt(),
                        (results.size * 84 * resources.displayMetrics.density).toInt(),
                        (resources.displayMetrics.heightPixels -
                            230 * resources.configuration.fontScale *
                            resources.displayMetrics.density).toInt()
                            .coerceAtLeast(
                                (96 * resources.displayMetrics.density)
                                    .toInt(),
                            ),
                    )
                    content.addView(
                        android.widget.ScrollView(ctx).apply {
                            addView(rowsBox)
                            layoutParams =
                                LinearLayout.LayoutParams(
                                    LinearLayout.LayoutParams
                                        .MATCH_PARENT,
                                    maxRowsH,
                                )
                        },
                    )
                    content.addView(Button(
                        ctx, null, 0,
                        R.style.Widget_WallWeb_Button_Outlined,
                    ).apply {
                        setText(R.string.probe_cancel)
                        isAllCaps = false
                        minimumHeight = (48 * resources.displayMetrics.density).toInt()
                        layoutParams = LinearLayout.LayoutParams(
                            LinearLayout.LayoutParams.MATCH_PARENT,
                            LinearLayout.LayoutParams.WRAP_CONTENT,
                        ).apply {
                            topMargin = (12 * resources.displayMetrics.density).toInt()
                        }
                        setOnClickListener {
                            sheet.dismiss()
                            stopVpnService()
                        }
                    })
                    sheet.setContentView(content)
                    sheet.setOnDismissListener {
                        if (choiceSheet === sheet) {
                            choiceSheet = null
                            choiceSheetKey = null
                        }
                    }
                    choiceSheet = sheet
                    choiceSheetKey = key
                    sheet.show()
                }
            } else {
                choiceSheet?.dismiss()
                choiceSheet = null
                choiceSheetKey = null
            }
        }

        fun refreshLocationRow() {
            val location = effectiveLocation()
            val iconRes = location.iconRes
            if (lastLocationIconRes != iconRes) {
                lastLocationIconRes = iconRes
                locationIcon.setImageResource(iconRes)
            }
            // Chain/config/VPNBook show the picked country so
            // one-tap Connect is unambiguous (v0.6.4).
            val target = Prefs.targetCountry
            val country = target ?: when (location.id) {
                "chain" -> Prefs.chainCountry
                "config" -> Prefs.configCountry
                "vpnbook" -> Prefs.vpnBookCountry
                else -> null
            }
            val hint = locationHint
            // Method alone on the value line (one line, never
            // wraps mid-name: "Config connection \u2022 Japan"
            // used to break awkwardly); country + tap hint ride
            // the smaller hint line below it.
            // Location never replaces the protocol name;
            // the country rides the hint/target button.
            val locationName = getString(location.nameRes)
            if (locationValue.text != locationName) {
                locationValue.text = locationName
            }
            when {
                target != null -> {
                    hint.text = exitLabel(target) ?: target
                    hint.visibility = View.VISIBLE
                }
                country == null &&
                    (location.id == "chain" ||
                        location.id == "config") -> {
                    hint.text = getString(
                        R.string.home_country_auto_hint,
                    )
                    hint.visibility = View.VISIBLE
                }
                country != null &&
                    (location.id == "chain" ||
                        location.id == "config") -> {
                    hint.text = exitLabel(country) ?: country
                    hint.visibility = View.VISIBLE
                }
                country != null -> {
                    // VPNBook: country shown, tap opens methods.
                    hint.text = (exitLabel(country) ?: country) +
                        "  \u2022  " + getString(
                            R.string.home_protocol_pick_hint,
                        )
                    hint.visibility = View.VISIBLE
                }
                else -> {
                    // First launch: the row must say it is
                    // tappable, not just name the protocol.
                    hint.text = getString(
                        R.string.home_protocol_pick_hint,
                    )
                    hint.visibility = View.VISIBLE
                }
            }
            if (VpnState.state.value != ConnectionState.DISCONNECTED) {
                // Picking another protocol/country switches
                // the live session instantly; the hint
                // invites that tap.
                hint.text = if (country != null) {
                    (exitLabel(country) ?: country) + "  \u2022  " +
                        getString(R.string.home_protocol_pick_hint)
                } else {
                    getString(R.string.home_protocol_pick_hint)
                }
                hint.visibility = View.VISIBLE
            }
            // One TalkBack stop for the whole card (icon and
            // chevron are decorative); without this the row
            // read as disconnected text fragments.
            // Keep the separate location button in sync.
            context?.let { ctx ->
                val label = TargetCountryPicker.label(ctx)
                if (targetButton?.text != label) {
                    targetButton?.text = label
                }
            }
            val rowDescription =
                getString(R.string.selected_location) + ": " +
                    locationValue.text + ". " + hint.text
            if (locationRow.contentDescription != rowDescription) {
                locationRow.contentDescription = rowDescription
            }
        }
        refreshLocationRow()
        // Location entry on Home, under the protocol
        // row: pick a country without changing protocol.
        (locationRow.parent as? android.widget.LinearLayout)
            ?.let { parent ->
                val idx = parent.indexOfChild(locationRow)
                val button = TargetCountryPicker.button(
                    view.context,
                ) { refreshLocationRow() }
                targetButton = button
                parent.addView(button, idx + 1)
            }
        if (savedInstanceState?.getBoolean(KEY_PROBE_SHEET) == true) {
            view.post { if (isAdded) showProbeResultsSheet() }
        }

        val lastUsedText = view.findViewById<TextView>(R.id.last_used_text)
        val suggestionButton = view.findViewById<Button>(R.id.suggestion_button)
        // Home size tier + intended visibility of the
        // droppable rows (audit 125): the emergency tier
        // hides notice/last-used/suggestion, but render
        // ticks kept re-showing the notice and the next
        // size pass saw its old key and returned early,
        // defeating the hide and re-clipping the bottom.
        // Intended (not actual) visibility now drives
        // the height budget and the size key, so the
        // emergency tier is stable until rows truly fit.
        var homeSizeTier = -1
        var lastUsedIntended = false
        var suggestionIntended = false

        fun methodNameRes(candidateId: String): Int? = when (candidateId) {
            "byedpi" -> R.string.method_byedpi
            // Not in Candidates.all (never in auto ladders), but a
            // remembered config win still deserves its real name.
            "xray_config" -> R.string.method_xray
            "config_chain" -> R.string.method_config_chain
            "config_direct" -> R.string.method_config_direct
            "vpnbook" -> R.string.method_vpnbook
            else -> Candidates.byId(candidateId)?.plainNameRes
        }

        fun refreshMemoryUi() {
            val ctx = context ?: return
            val connected =
                VpnState.state.value == ConnectionState.CONNECTED
            val last = Prefs.lastUsed()
            val lastRes = last?.let { methodNameRes(it.candidateId) }
            if (!connected && last != null && lastRes != null) {
                lastUsedText.text = if (last.pingMs in 1..600_000) {
                    getString(
                        R.string.last_used, getString(lastRes),
                        last.pingMs.toInt(),
                    ) + " • " + pingAgeText(last.atMs)
                } else {
                    getString(
                        R.string.last_used_no_ping,
                        getString(lastRes),
                    ) + " • " + pingAgeText(last.atMs)
                }
                lastUsedIntended = true
                lastUsedText.visibility =
                    if (homeSizeTier == 6) {
                        View.GONE
                    } else {
                        View.VISIBLE
                    }
            } else {
                lastUsedIntended = false
                lastUsedText.visibility = View.GONE
            }
            // Suggestion chip: only when the remembered fastest would NOT
            // already be tried first under the current selection.
            suggestionIntended = false
            suggestionButton.visibility = View.GONE
            if (VpnState.state.value != ConnectionState.DISCONNECTED) return
            // A location pick keeps the selected protocol,
            // so a method suggestion remains meaningful:
            // applying it changes protocol only, not country.
            val snapshot = NetworkIdentity.snapshot(ctx)
            val best = Prefs.bestForNetwork(snapshot.key) ?: return
            val bestId = best.record.candidateId
            val bestRes = methodNameRes(bestId) ?: return
            val currentLadder =
                Candidates.forSelectionAndCountry(
                    Locations.byId(
                        Prefs.selectedLocationId,
                    ).kind,
                    Prefs.warpModeEnum,
                    Prefs.targetCountry,
                ).map { it.id }
            // "Already first" means head of the ladder, not merely
            // present somewhere in it.
            // Chain/direct also need the Configs-tab toggle
            // synced (v0.7.3): location alone left
            // configChainEnabled pointing at the other
            // method, so the chip hid as "already first"
            // while the toggle disagreed.
            val alreadyFirst = when (bestId) {
                // ByeDPI only runs first on Auto location +
                // Auto mode (service byeDpiApplies, v0.7.7):
                // the toggle alone does not make it first.
                "byedpi" -> Prefs.byeDpiEnabled &&
                    Prefs.selectedLocationId == "auto" &&
                    Prefs.warpMode == "auto"
                "config_chain" ->
                    Prefs.selectedLocationId == "chain"
                "config_direct" ->
                    Prefs.selectedLocationId == "config"
                else -> currentLadder.firstOrNull() == bestId
            }
            if (alreadyFirst) return
            // Explicit selection that puts this method in the ladder
            // (at its head where a selection can do that). No honest
            // selection exists for a specific public config
            // (xray_config) or an unknown id: hide the suggestion
            // instead of applying some other method and claiming
            // success.
            var targetLocation: String? = null
            var targetMode: String? = null
            var targetByeDpi: Boolean? = null
            var targetChain: Boolean? = null
            when (bestId) {
                "byedpi" -> {
                    // Apply must set all three (v0.7.7):
                    // location=auto + mode=auto + toggle on,
                    // or ByeDPI never actually runs first.
                    targetByeDpi = true
                    targetLocation = "auto"
                    targetMode = "auto"
                }
                "tor" -> {
                    targetByeDpi = false
                    targetLocation = "tor"
                }
                "config_chain" -> {
                    targetByeDpi = false
                    targetLocation = "chain"
                    targetChain = true
                }
                "config_direct" -> {
                    targetByeDpi = false
                    targetLocation = "config"
                    targetChain = false
                }
                "vpnbook", "vpnbook_wg", "vpnbook_outline" -> {
                    targetByeDpi = false
                    targetLocation = "vpnbook"
                }
                "warp_in_warp" -> {
                    targetByeDpi = false
                    targetLocation = "warp2"
                }
                "amneziawg" -> {
                    targetByeDpi = false
                    targetLocation = "amneziawg"
                }
                "warp_scan" -> {
                    targetByeDpi = false
                    targetLocation = "warp"
                    targetMode = "wg"
                }
                "openvpn_vpngate", "sstp_vpngate", "softether_vpngate" -> {
                    targetByeDpi = false
                    targetLocation = "vpngate"
                }
                "gool_classic" -> {
                    targetByeDpi = false
                    targetLocation = "foreign"
                    targetMode = "wg"
                }
                "masque_foreign", "mim", "gool" -> {
                    targetByeDpi = false
                    targetLocation = "foreign"
                    targetMode = "masque"
                }
                "wg" -> {
                    targetByeDpi = false
                    targetLocation = "warp"
                    targetMode = "wg"
                }
                "masque_h2", "masque_h3" -> {
                    targetByeDpi = false
                    targetLocation = "warp"
                    targetMode = "masque"
                }
                else -> return // xray_config / unknown: no honest mapping
            }
            // A remembered win on a method whose core did
            // not ship for this ABI (record from another
            // device/restore) must not be offered: applying
            // it would select a method Protocols shows as
            // unavailable and Connect falls back from.
            val targetLoc = targetLocation?.let {
                Locations.byId(it)
            }
            if (targetLoc != null &&
                !CoreAvailability.locationAvailable(
                    ctx, targetLoc.kind,
                )
            ) {
                return
            }
            // If that selection is already in effect there is nothing
            // to apply; showing the chip would promise a change that
            // tapping it cannot make.
            val alreadyApplied =
                (targetLocation == null ||
                    Prefs.selectedLocationId == targetLocation) &&
                    (targetMode == null || Prefs.warpMode == targetMode) &&
                    (targetByeDpi == null ||
                        Prefs.byeDpiEnabled == targetByeDpi) &&
                    (targetChain == null ||
                        (Prefs.selectedLocationId == "chain") ==
                        targetChain)
            if (alreadyApplied) return
            suggestionButton.text = (if (
                best.record.pingMs in 1..600_000
            ) {
                getString(
                    R.string.suggestion_fastest, getString(bestRes),
                    best.record.pingMs.toInt(),
                )
            } else {
                getString(
                    R.string.suggestion_fastest_no_ping,
                    getString(bestRes),
                )
            }) + " • " + pingAgeText(best.record.atMs) +
                if (bestId.startsWith("vpnbook")) {
                // Trust note on the chip itself (v0.6.6).
                "\n" + getString(R.string.suggestion_vpnbook_trust)
            } else {
                ""
            }
            // Suggestion already names a method + ping; the
            // last-used line would repeat the same kind of info.
            lastUsedIntended = false
            lastUsedText.visibility = View.GONE
            suggestionIntended = true
            suggestionButton.visibility =
                if (homeSizeTier == 6) {
                    View.GONE
                } else {
                    View.VISIBLE
                }
            suggestionButton.isEnabled = true
            suggestionButton.setOnClickListener {
                // One-shot: a double-tap (or a re-rendered
                // chip tapped again at once) must not apply
                // twice and restart the session twice.
                val applyKey = bestId + "|" + targetLocation
                val nowMs = android.os.SystemClock.elapsedRealtime()
                if (applyKey == suggestionAppliedKey &&
                    nowMs - suggestionAppliedMs < 1_500
                ) {
                    return@setOnClickListener
                }
                suggestionAppliedKey = applyKey
                suggestionAppliedMs = nowMs
                suggestionButton.isEnabled = false
                suggestionIntended = false
                suggestionButton.visibility = View.GONE
                // State may have flipped since render (tile /
                // notification connect): applying switches
                // the live session instantly.
                targetByeDpi?.let { Prefs.byeDpiEnabled = it }
                targetLocation?.let { Prefs.selectLocation(it) }
                targetMode?.let { Prefs.warpMode = it }
                // Restore the record's country only when
                // no location is picked: applying a
                // protocol suggestion must not move the
                // user's chosen location.
                if (Prefs.targetCountry == null) {
                    best.record.exitCountry?.let { cc ->
                    when (bestId) {
                        "config_chain" -> Prefs.chainCountry = cc
                        "config_direct" -> Prefs.configCountry = cc
                        "vpnbook", "vpnbook_wg",
                        "vpnbook_outline" ->
                            Prefs.vpnBookCountry = cc
                        "openvpn_vpngate", "sstp_vpngate",
                        "softether_vpngate" ->
                            Prefs.vpnGateCountry = cc
                        "tor" -> Prefs.torExitCountry = cc
                        else -> Unit
                    }
                    }
                }
                refreshLocationRow()
                suggestionIntended = false
                suggestionButton.visibility = View.GONE
                if (!SwitchDispatch.switchNow(
                        ctx, getString(bestRes),
                    )
                ) {
                    Toast.makeText(
                        ctx, R.string.suggestion_applied,
                        Toast.LENGTH_SHORT,
                    ).show()
                }
            }
        }
        // No explicit refreshMemoryUi() here: the first
        // renderInfo emission (and the 30 s heartbeat)
        // runs it; calling it in onViewCreated too did
        // the network snapshot + scoring twice per entry.

        locationRow.setOnClickListener {
            // This row is the protocol: it ALWAYS opens
            // Protocols, whatever is selected — chain/config
            // included. It never opens the country picker;
            // location has its own button below (and the
            // Protocols cards carry their own location
            // affordance), so a protocol tap cannot be
            // hijacked into a country pick.
            (activity as? MainActivity)?.openLocations()
        }

        connectButton.setOnClickListener {
            // Double-tap guard: the second tap of an accidental
            // double-tap landed after the state flipped to
            // CONNECTING and cancelled the connect the user
            // had just asked for (or re-launched the permission
            // dialogs). A deliberate cancel/disconnect still
            // works after this short window.
            val nowMs = android.os.SystemClock.elapsedRealtime()
            if (nowMs - lastConnectTapMs < 700) return@setOnClickListener
            lastConnectTapMs = nowMs
            when (VpnState.state.value) {
                ConnectionState.DISCONNECTED -> {
                    val ctx = context
                    if (android.os.Build.VERSION.SDK_INT >= 33 && ctx != null &&
                        ContextCompat.checkSelfPermission(
                            ctx, android.Manifest.permission.POST_NOTIFICATIONS,
                        ) != android.content.pm.PackageManager.PERMISSION_GRANTED
                    ) {
                        notifPermissionLauncher.launch(
                            android.Manifest.permission.POST_NOTIFICATIONS,
                        )
                    } else {
                        requestVpnAndStart()
                    }
                }
                ConnectionState.CONNECTING, ConnectionState.CONNECTED -> stopVpnService()
            }
        }

        val methodText = view.findViewById<TextView>(R.id.method_text)
        val statPing = view.findViewById<TextView>(R.id.stat_ping)
        val statPingLabel =
            view.findViewById<TextView>(R.id.stat_ping_label)
        val statDown = view.findViewById<TextView>(R.id.stat_down)
        val statUp = view.findViewById<TextView>(R.id.stat_up)
        val statSession =
            view.findViewById<TextView>(R.id.stat_session)
        // Anonymous online count: heartbeat only while home is
        // visible, every 30 s; silent/hidden on any failure.
        val onlineText = view.findViewById<TextView>(R.id.online_text)
        // Operator of the physical network (MCI /
        // Irancell / Rightel / SamanTel / Shatel /
        // modem): shown always, refreshed by a network
        // callback the moment the physical network (or
        // data SIM) changes, with the 30 s tick as a
        // backstop. The same classification drives
        // MASQUE SNI and the ByeDPI operator prior.
        val operatorText =
            view.findViewById<TextView>(R.id.operator_text)
        var lastOperatorAtMs = 0L
        fun refreshOperator(force: Boolean = false) {
            val now = System.currentTimeMillis()
            if (!force && now - lastOperatorAtMs < 5_000) {
                return
            }
            lastOperatorAtMs = now
            val ctx = context ?: return
            val persian = try {
                resources.configuration.locales[0]
                    .language == "fa"
            } catch (_: Throwable) {
                false
            }
            val label = getString(
                R.string.home_operator,
                NetworkIdentity.snapshot(ctx)
                    .operatorDisplayName(persian),
            )
            if (operatorText.text != label) {
                operatorText.text = label
            }
        }
        refreshOperator(force = true)
        // Re-label the operator as soon as the physical
        // network changes (Wi-Fi<->mobile, data-SIM
        // switch MCI -> SamanTel): waiting for the 30 s
        // heartbeat read as "stuck on MCI". Capability
        // churn (signal/bandwidth) is signature-filtered
        // like the service watcher; the cellular
        // subscription id is part of the signature so a
        // same-network SIM switch still counts.
        try {
            val cm = context?.getSystemService(
                ConnectivityManager::class.java,
            )
            val signatures =
                java.util.concurrent.ConcurrentHashMap<
                    Network, String>()
            fun signature(caps: NetworkCapabilities): String {
                val subId = if (
                    Build.VERSION.SDK_INT >=
                    Build.VERSION_CODES.R
                ) {
                    (caps.transportInfo as?
                        android.net.TelephonyNetworkSpecifier)
                        ?.subscriptionId
                } else {
                    null
                }
                return listOf(
                    caps.hasCapability(
                        NetworkCapabilities
                            .NET_CAPABILITY_INTERNET,
                    ),
                    caps.hasCapability(
                        NetworkCapabilities
                            .NET_CAPABILITY_VALIDATED,
                    ),
                    caps.hasCapability(
                        NetworkCapabilities
                            .NET_CAPABILITY_CAPTIVE_PORTAL,
                    ),
                    caps.hasTransport(
                        NetworkCapabilities.TRANSPORT_WIFI,
                    ),
                    caps.hasTransport(
                        NetworkCapabilities.TRANSPORT_CELLULAR,
                    ),
                    caps.hasTransport(
                        NetworkCapabilities.TRANSPORT_ETHERNET,
                    ),
                    subId ?: -1,
                ).joinToString("|")
            }
            val callback =
                object : ConnectivityManager.NetworkCallback() {
                    override fun onAvailable(network: Network) {
                        view.post { refreshOperator(force = true) }
                    }

                    override fun onLost(network: Network) {
                        signatures.remove(network)
                        view.post { refreshOperator(force = true) }
                    }

                    override fun onCapabilitiesChanged(
                        network: Network,
                        caps: NetworkCapabilities,
                    ) {
                        val sig = signature(caps)
                        if (signatures.put(network, sig) != sig) {
                            view.post {
                                refreshOperator(force = true)
                            }
                        }
                    }
                }
            operatorCallback = callback
            cm?.registerNetworkCallback(
                NetworkRequest.Builder()
                    .addCapability(
                        NetworkCapabilities
                            .NET_CAPABILITY_INTERNET,
                    )
                    .addCapability(
                        NetworkCapabilities
                            .NET_CAPABILITY_NOT_VPN,
                    )
                    .build(),
                callback,
            )
        } catch (_: Throwable) {
            operatorCallback = null
        }
        // One-page fit on short screens (visual audit): the fixed
        // rows alone exceed a short portrait height once optional
        // rows (notice/probe/error/suggestion) appear, which used
        // to cut the bottom cards off-screen (globe weight cannot
        // go below zero). Shrink the connect cluster first, then
        // drop the tagline/protocol caption and the reserved
        // session/ping-label lines. Landscape has its own layout;
        // only a very short/large-font landscape shrinks further.
        var sessionReserve = true
        // Emergency tier sticks while the error row is
        // up: hiding droppable rows shrinks the next
        // measurement, which would bounce tier 6<->4
        // and loop layout forever.
        var emergencySticky = false
        val locationCaption =
            view.findViewById<View>(R.id.location_caption)
        val locationIconView =
            view.findViewById<View>(R.id.location_icon)
        val statsCard =
            view.findViewById<View>(R.id.stats_card)
        val homeTitle = view.findViewById<TextView>(R.id.home_title)
        val connectFrame = view.findViewById<View>(R.id.connect_frame)
        // Last measured inputs: applyHomeSize runs on every
        // layout change and every 1 s stats render, and
        // measuring 7 optional rows each time was pure
        // main-thread churn when nothing they depend on
        // (size, font scale, row visibility/text) changed.
        var lastHomeSizeKey: String? = null
        val optionalRows = listOf(
            methodText, noticeText, lastUsedText,
            suggestionButton, probeButton, errorText, diagButton,
            targetButton,
        )
        fun applyHomeSize() {
            if (view.width == 0 || view.height == 0) return
            val density = resources.displayMetrics.density
            val heightDp = view.height / density
            val widthDp = view.width / density
            val fontScale = resources.configuration.fontScale
            val effective = heightDp -
                ((fontScale - 1f) * 340f).coerceAtLeast(0f)
            val landscape = widthDp > heightDp
            // Optional rows (route/notice/suggestion/probe/
            // error/diagnostics) count toward the tier: several
            // at once overflowed the one-page layout and cut
            // the bottom cards off-screen, because the globe
            // weight cannot go below zero. Measure them for
            // real (text, font scale and column width all
            // count; fixed allowances under-counted the route
            // line and 4-line suggestion). The globe absorbs
            // the first ~60dp by shrinking before the connect
            // cluster steps down a tier.
            fun intendedOf(row: View): Boolean = when (row) {
                noticeText ->
                    VpnState.info.value.noticeRes != null
                lastUsedText -> lastUsedIntended
                suggestionButton -> suggestionIntended
                else -> row.visibility == View.VISIBLE
            }
            val sizeKey = buildString {
                append(view.width).append('x').append(view.height)
                append('/').append(resources.configuration.fontScale)
                for (row in optionalRows.filterNotNull()) {
                    append('|').append(intendedOf(row))
                    append(':')
                    val rowText = (row as? TextView)?.text
                        ?: (row as?
                            TargetCountryPicker.EntryView)?.text
                    append(rowText?.length ?: 0)
                    append(':').append(rowText?.hashCode() ?: 0)
                }
            }
            if (sizeKey == lastHomeSizeKey) return
            lastHomeSizeKey = sizeKey
            fun extraDp(child: View): Int {
                if (!intendedOf(child)) return 0
                val parent = child.parent as? View
                val availW = if (parent != null &&
                    parent.width > 0
                ) {
                    parent.width - parent.paddingLeft -
                        parent.paddingRight
                } else {
                    view.width - view.paddingLeft -
                        view.paddingRight
                }
                child.measure(
                    View.MeasureSpec.makeMeasureSpec(
                        availW.coerceAtLeast(1),
                        View.MeasureSpec.EXACTLY,
                    ),
                    View.MeasureSpec.makeMeasureSpec(
                        0, View.MeasureSpec.UNSPECIFIED,
                    ),
                )
                val margin = (child.layoutParams as?
                    ViewGroup.MarginLayoutParams)?.topMargin ?: 0
                return ((child.measuredHeight + margin) / density)
                    .toInt()
            }
            val optionalExtra = optionalRows.filterNotNull().sumOf { extraDp(it) }
            // v1.0.22 height budget (Farham screenshot
            // 2026-12-14: disconnected 2-line error +
            // diagnostics button clipped above the tab
            // bar). Threshold tiers under-counted the
            // fixed rows, so pick the largest tier whose
            // REAL total fits the measured fragment
            // height: fixed rows at tier sizes (map
            // stays fixed 224dp) + measured optional
            // rows + font-scale growth of fixed text.
            // Tier 6 (emergency) also drops last-used/
            // notice/suggestion and shrinks error/diag
            // so the bottom is never clipped.
            val fontExtra =
                ((fontScale - 1f) * 130f).coerceAtLeast(0f)
            fun fixedDp(t: Int): Float = when (t) {
                // pad + header + map228 + frame + cards.
                // Connected-state truth (Farham screenshot
                // 2026-12-14 17:16, MASQUE connected): the
                // tested-methods button was pushed below
                // the fold. Optional rows (route, target
                // row, probe button) were measured, but
                // fixed rows under-counted connected
                // extras by ~45dp: header (title +
                // online/operator + status pill) and the
                // stats card (value + 2-line live-ping
                // label + session line) are taller than
                // the old allowances, and the location
                // hint line appears while connected.
                // Budgets below use the screenshot's real
                // row heights; compact tiers also shrink
                // for real (1-line ping label/hint, 44dp
                // probe/target rows, smaller disc) so the
                // whole connected page — route, disc,
                // Auto, location, stats, tested methods —
                // fits above the bottom nav, no scrolling.
                // Map stays fixed 224dp + 4dp margin.
                0 -> 12f + 72f + 228f + 120f + 78f + 96f
                1 -> 12f + 72f + 228f + 108f + 78f + 96f
                5 -> 10f + 76f + 228f + 96f + 66f + 84f
                4 -> 8f + 72f + 228f + 86f + 62f + 80f
                else -> 8f + 64f + 228f + 74f + 52f + 72f
            } + fontExtra
            if (errorText.visibility != View.VISIBLE) {
                emergencySticky = false
            }
            val tier = when {
                landscape &&
                    (effective < 250f || optionalExtra > 110) -> 3
                landscape -> 2
                emergencySticky -> 6
                // 6dp safety: never pick a tier that only
                // fits on paper — the last row (tested
                // methods / diagnostics) must be fully
                // visible, not a sliver above the nav.
                fixedDp(0) + optionalExtra <= heightDp - 6f -> 0
                fixedDp(1) + optionalExtra <= heightDp - 6f -> 1
                fixedDp(5) + optionalExtra <= heightDp - 6f -> 5
                fixedDp(4) + optionalExtra <= heightDp - 6f -> 4
                else -> 6
            }
            if (tier == 6) emergencySticky = true
            val emergency = tier == 6
            if (emergency) {
                // Non-essential rows yield to error/diag.
                lastUsedText.visibility = View.GONE
                noticeText.visibility = View.GONE
                suggestionButton.visibility = View.GONE
                errorText.textSize = 13f
                errorText.maxLines = 2
                diagButton.minimumHeight =
                    (44 * density).toInt()
            } else {
                errorText.textSize = 14f
                errorText.maxLines = 3
                diagButton.minimumHeight =
                    (48 * density).toInt()
                // Rows the emergency tier hid come back
                // as soon as they fit again (audit 125);
                // intended visibility was already counted
                // in this tier's budget, so no re-clip.
                noticeText.visibility =
                    if (VpnState.info.value.noticeRes != null) {
                        View.VISIBLE
                    } else {
                        View.GONE
                    }
                lastUsedText.visibility =
                    if (lastUsedIntended) {
                        View.VISIBLE
                    } else {
                        View.GONE
                    }
                suggestionButton.visibility =
                    if (suggestionIntended) {
                        View.VISIBLE
                    } else {
                        View.GONE
                    }
            }
            // Short-screen emergency (visual audit code
            // 124): even tier 6 overflowed a <=600dp
            // fragment with optional rows up (small
            // phone / split-screen), clipping the
            // tested-methods button above the nav. The
            // map is fixed 224dp at every normal tier;
            // only here it yields exactly the overflow
            // (floor 140dp) so the bottom row stays
            // fully visible instead of a sliver.
            if (!landscape) {
                val overflow = fixedDp(tier) +
                    optionalExtra - (heightDp - 6f)
                val globeDp = if (tier == 6 &&
                    overflow > 0f
                ) {
                    (224f - overflow).coerceAtLeast(96f)
                } else {
                    224f
                }
                val globePx = (globeDp * density).toInt()
                if (globe.layoutParams.height != globePx) {
                    globe.layoutParams =
                        globe.layoutParams.apply {
                            height = globePx
                        }
                }
            }
            if (landscape) {
                // Landscape start column (header + fixed
                // 160dp globe + optional rows) clipped the
                // tested-methods / diagnostics button on
                // short landscape phones (audit 1.1): the
                // globe yields exactly the overflow, floor
                // 96dp, mirroring portrait tier 6.
                val startExtra = listOf(
                    methodText, noticeText, lastUsedText,
                    suggestionButton, probeButton, errorText,
                    diagButton,
                ).sumOf { extraDp(it) }
                val overflow = 64f + 166f + startExtra -
                    (heightDp - 6f)
                val globeDp = (160f - overflow)
                    .coerceIn(96f, 160f)
                val globePx = (globeDp * density).toInt()
                if (globe.layoutParams.height != globePx) {
                    globe.layoutParams =
                        globe.layoutParams.apply {
                            height = globePx
                        }
                }
            }
            if (tier == homeSizeTier) return
            homeSizeTier = tier
            // Smaller disc, bigger globe (Farham):
            // frame/button stepped down ~36dp at the
            // full tier; the globe weight absorbs it.
            // Label is one line + autosize (style), so
            // Disconnect never wraps at these sizes.
            val (frameDp, buttonDp, ringDp, progressDp) = when (tier) {
                0 -> listOf(116, 98, 108, 102)
                1 -> listOf(104, 90, 98, 92)
                2 -> listOf(88, 76, 80, 76)
                3 -> listOf(80, 70, 74, 70)
                5 -> listOf(92, 82, 88, 84)
                6 -> listOf(70, 62, 66, 62)
                else -> listOf(82, 74, 80, 76)
            }
            fun resize(child: View, sizeDp: Int) {
                child.layoutParams = child.layoutParams.apply {
                    width = (sizeDp * density).toInt()
                    height = (sizeDp * density).toInt()
                }
            }
            connectFrame.layoutParams =
                connectFrame.layoutParams.apply {
                    height = (frameDp * density).toInt()
                }
            resize(connectButton, buttonDp)
            resize(ring, ringDp)
            resize(progress, progressDp)
            (progress as? com.google.android.material.progressindicator
                .CircularProgressIndicator)?.indicatorSize =
                (progressDp * density).toInt()
            // Session line reserve follows the tier both ways:
            // dropping it must not leave a stale GONE (stats
            // card jumping on the next info tick) when the
            // screen grows back to a full tier.
            fun syncSessionReserve() {
                if (!sessionReserve &&
                    statSession.visibility == View.INVISIBLE
                ) {
                    statSession.visibility = View.GONE
                } else if (sessionReserve &&
                    statSession.visibility == View.GONE
                ) {
                    statSession.visibility = View.INVISIBLE
                }
            }
            if (!landscape) {
                val compact = tier == 4 || tier == 6
                val mid = tier == 5
                locationCaption.visibility =
                    if (compact || mid) View.GONE
                    else View.VISIBLE
                // Cards compact with the tier (map stays
                // fixed 224dp): protocol/location/stats
                // padding, icon and min-height step down
                // so the stats card is never cut off.
                val cardPad = ((when {
                    compact -> 4
                    mid -> 5
                    else -> 7
                }) * density).toInt()
                locationRow.minimumHeight =
                    ((when {
                        tier == 6 -> 44
                        compact || mid -> 52
                        else -> 58
                    }) * density).toInt()
                locationRow.setPadding(
                    locationRow.paddingLeft, cardPad,
                    locationRow.paddingRight, cardPad,
                )
                val iconDp = if (compact || mid) 34 else 40
                locationIconView.layoutParams =
                    locationIconView.layoutParams.apply {
                        width = (iconDp * density).toInt()
                        height = (iconDp * density).toInt()
                    }
                statsCard.minimumHeight =
                    ((when {
                        tier == 6 -> 44
                        compact || mid -> 50
                        else -> 58
                    }) * density).toInt()
                statsCard.setPadding(
                    statsCard.paddingLeft, cardPad,
                    statsCard.paddingRight, cardPad,
                )
                targetButton?.setCompact(compact || mid)
                homeTitle.textSize = when {
                        tier == 6 -> 18f
                        compact -> 20f
                        mid -> 22f
                        else -> 24f
                    }
                statPingLabel.minLines =
                    if (compact || mid) 1 else 2
                // Connected extras shrink for real in
                // compact/mid tiers (17:16 screenshot):
                // the live-ping label wrapped to 2 lines
                // and the location hint added a line,
                // pushing tested-methods off-screen.
                // One line each (ellipsized) + a 44dp
                // probe row reclaim ~30dp; full tiers
                // keep the roomy two-line labels.
                statPingLabel.maxLines =
                    if (compact || mid) 1 else 2
                locationHint.maxLines =
                    if (compact || mid) 1 else 2
                probeButton.minimumHeight =
                    ((if (compact || mid) 44 else 48) *
                        density).toInt()
                sessionReserve = tier == 0
                syncSessionReserve()
                val pad = ((when {
                    compact -> 4
                    mid -> 5
                    else -> 6
                }) * density).toInt()
                view.setPadding(
                    view.paddingLeft, pad, view.paddingRight, pad,
                )
            } else {
                // Landscape tier 3 (short height or several
                // optional rows in the start column): drop the
                // tagline, the reserved session line and the
                // online count so error/diagnostics and the
                // stats card stay on-screen; globe absorbs rest.
                val compact = tier == 3
                homeTitle.textSize = if (compact) 20f else 24f
                statPingLabel.minLines = if (compact) 1 else 2
                sessionReserve = !compact
                syncSessionReserve()
                targetButton?.setCompact(compact)
                if (compact) {
                    onlineText.visibility = View.INVISIBLE
                }
            }
        }
        view.addOnLayoutChangeListener { _, _, _, _, _, _, _, _, _ ->
            applyHomeSize()
        }
        viewLifecycleOwner.lifecycleScope.launch {
            viewLifecycleOwner.repeatOnLifecycle(Lifecycle.State.STARTED) {
                var onlineMisses = 0
                // Returning from a long background stay:
                // the retained count predates the server
                // presence window (90 s) and must not read
                // as current until a heartbeat lands.
                if (System.currentTimeMillis() - lastOnlineAtMs >
                    90_000
                ) {
                    onlineText.visibility = View.INVISIBLE
                }
                var firstTick = true
                while (true) {
                    // 30 s tick also re-syncs the memory
                    // rows: a network switch (Wi-Fi <->
                    // mobile) while Home sits disconnected
                    // otherwise left the previous network's
                    // suggestion/last-used age on screen
                    // until a tab switch.
                    // First tick: renderInfo just did both.
                    if (firstTick) {
                        firstTick = false
                    } else {
                        refreshMemoryUi()
                        refreshOperator()
                        refreshInboxBadge()
                        applyHomeSize()
                    }
                    // Battery saver / thermal: the online
                    // count is optional; skip its radio
                    // wake while constrained (count hides
                    // at once, like opt-out).
                    val presenceConstrained =
                        Prefs.batteryAware &&
                            context?.let {
                                NetworkIdentity
                                    .qosConstrained(it)
                            } == true
                    if (!Prefs.presenceEnabled() ||
                        presenceConstrained) {
                        // Opt-out must hide the count at once,
                        // not after 3 "misses" (90 s of stale
                        // count), and must not even call the
                        // heartbeat path.
                        onlineMisses = 0
                        onlineText.visibility = View.INVISIBLE
                        kotlinx.coroutines.delay(Presence.HEARTBEAT_MS)
                        continue
                    }
                    val online = kotlinx.coroutines.withContext(
                        kotlinx.coroutines.Dispatchers.IO,
                    ) { Presence.heartbeat() }
                    // INVISIBLE (not GONE): reserve the row
                    // height so the globe never resizes on flap.
                    // One failed heartbeat must not blink the
                    // count off: hide only after 3 misses (90 s,
                    // matching the server-side presence window).
                    if (online != null && online > 0) {
                        onlineMisses = 0
                        lastOnlineAtMs =
                            System.currentTimeMillis()
                        // Tier 3 landscape dropped the count
                        // for height; do not resurrect it.
                        if (homeSizeTier != 3) {
                            onlineText.visibility = View.VISIBLE
                        }
                        onlineText.text =
                            getString(R.string.online_count, online)
                    } else if (++onlineMisses >= 3) {
                        onlineText.visibility = View.INVISIBLE
                    }
                    kotlinx.coroutines.delay(Presence.HEARTBEAT_MS)
                }
            }
        }
        viewLifecycleOwner.lifecycleScope.launch {
            viewLifecycleOwner.repeatOnLifecycle(Lifecycle.State.STARTED) {
                // ONE info render, called from both flows:
                // a state flip with no info change (StateFlow
                // does not re-emit an equal value) used to
                // leave method/ping/stats rendered for the
                // previous state until the next stats tick.
                // Stats emissions land ~1/s while connected.
                // renderInfo must stay cheap on that tick:
                // identical info+state is skipped outright
                // (state collector + info collector both call
                // it on a flip), memory/probe work runs only
                // when its inputs change (age text still
                // refreshes on the 30 s heartbeat), and view
                // writes are guarded so unchanged text/
                // visibility does not re-layout the page.
                var lastRenderedInfo: app.wallweb.vpn.ConnectionInfo? =
                    null
                var lastRenderedState: ConnectionState? = null
                var lastMemoryKey: String? = null
                var lastProbeKey: String? = null
                fun TextView.setTextIfChanged(value: CharSequence) {
                    if (text != value) text = value
                }
                fun View.setVisIfChanged(value: Int) {
                    if (visibility != value) visibility = value
                }
                fun renderInfo() {
                    // Inbox badge tracks its own revision:
                    // a disconnect/update entry can land
                    // while VPN info is unchanged.
                    refreshInboxBadge()
                    val info = VpnState.info.value
                    val stateNow = VpnState.state.value
                    if (info === lastRenderedInfo &&
                        stateNow == lastRenderedState
                    ) {
                        return
                    }
                    lastRenderedInfo = info
                    lastRenderedState = stateNow
                        // Dedupe (v0.7.28): route line is the one
                        // place method + exit appear above the
                        // button. Ping lives once, in the stats
                        // card (labelled live); the button carries
                        // no ping; quality rides the stats caption.
                        // Live tunnel only: in-place failover
                        // keeps state CONNECTED with
                        // reconnecting=true, and the retained
                        // method/exit/ping/stats then describe
                        // a tunnel that is already down.
                        val connected =
                            VpnState.state.value ==
                                ConnectionState.CONNECTED &&
                                !info.reconnecting
                        val res = info.methodNameRes
                        val exit = exitLabel(info.exitCountry)
                        // Route line only while actually
                        // connected: during reconnect/failover
                        // the retained method+exit described a
                        // tunnel that was already down.
                        if (connected && res != null) {
                            methodText.setVisIfChanged(View.VISIBLE)
                            methodText.setTextIfChanged(
                                if (exit != null) {
                                    getString(
                                        R.string.route_path,
                                        getString(res), exit,
                                    )
                                } else {
                                    getString(
                                        R.string.current_method,
                                        getString(res),
                                    )
                                },
                            )
                        } else {
                            methodText.setVisIfChanged(View.GONE)
                        }
                        // Globe pin/arc follows the exit country;
                        // static redraw only on change.
                        globe.exitCountry = if (connected) {
                            info.exitCountry
                        } else {
                            null
                        }
                        val globeDescription = if (connected) {
                            exit?.let {
                                getString(R.string.home_globe_exit, it)
                            }
                        } else {
                            null
                        }
                        if (globe.contentDescription !=
                            globeDescription
                        ) {
                            globe.contentDescription = globeDescription
                        }
                        // Ping only while connected, like
                        // down/up: a retained fresh ping during
                        // reconnect read as live for a dead
                        // tunnel.
                        val pingNow = if (connected) info.pingMs else null
                        statPing.setTextIfChanged(
                            pingNow?.let {
                                getString(R.string.ping_ms, it.toInt())
                            } ?: "—",
                        )
                        // Quality word in the live-ping caption
                        // (was its own line above the button).
                        statPingLabel.setTextIfChanged(
                            if (pingNow != null) {
                            getString(R.string.stat_ping) + " \u00b7 " +
                                getString(
                                    when {
                                        pingNow < 400 ->
                                            R.string.quality_short_excellent
                                        pingNow < 900 ->
                                            R.string.quality_short_good
                                        else ->
                                            R.string.quality_short_weak
                                    },
                                ) + if (info.ping.ageMs() > 45_000) {
                                    " \u00b7 " + pingAgeText(
                                        info.ping.measuredAtMs,
                                    )
                                } else {
                                    ""
                                }
                            } else {
                                getString(R.string.stat_ping)
                            },
                        )
                        context?.let { ctx ->
                            val pingColor = ContextCompat.getColor(
                                ctx,
                                when {
                                    pingNow == null -> R.color.ww_text
                                    pingNow < 400 -> R.color.ww_green
                                    pingNow < 900 -> R.color.ww_orange
                                    else -> R.color.ww_red
                                },
                            )
                            if (statPing.currentTextColor != pingColor) {
                                statPing.setTextColor(pingColor)
                            }
                        }
                        val memoryKey = listOf(
                            stateNow.name,
                            info.errorRes.toString(),
                            Prefs.selectedLocationId,
                            Prefs.warpMode,
                            Prefs.byeDpiEnabled.toString(),
                            Prefs.targetCountry.orEmpty(),
                        ).joinToString("|")
                        if (memoryKey != lastMemoryKey) {
                            lastMemoryKey = memoryKey
                            refreshMemoryUi()
                        }
                        val probeKey = listOf(
                            stateNow.name,
                            info.awaitingChoice.toString(),
                            info.reconnecting.toString(),
                            System.identityHashCode(
                                info.probeResults,
                            ).toString(),
                            info.probeResults.size.toString(),
                            // Open sheet's winner cell tracks
                            // live ping; closed sheet does not.
                            if (probeSheet?.isShowing == true) {
                                info.pingMs.toString()
                            } else {
                                "-"
                            },
                        ).joinToString("|")
                        if (probeKey != lastProbeKey) {
                            lastProbeKey = probeKey
                            renderProbeResults()
                        }
                        statDown.setTextIfChanged(
                            if (connected) {
                                formatSpeed(info.downBps)
                            } else {
                                "—"
                            },
                        )
                        statUp.setTextIfChanged(
                            if (connected) {
                                formatSpeed(info.upBps)
                            } else {
                                "—"
                            },
                        )
                        // Session data counter (data pass):
                        // same counters as the notification,
                        // every method. DNS-only moves only
                        // queries, so no byte counter there.
                        if (connected && !info.dnsOnly) {
                            statSession.setVisIfChanged(View.VISIBLE)
                            statSession.setTextIfChanged(
                                getString(
                                    R.string.stat_session,
                                    formatBytes(info.bytesDown),
                                    formatBytes(info.bytesUp),
                                ),
                            )
                        } else {
                            // Reserved (INVISIBLE) on normal
                            // heights so connecting does not grow
                            // the stats card and jump the globe.
                            statSession.setVisIfChanged(
                                if (sessionReserve) {
                                    View.INVISIBLE
                                } else {
                                    View.GONE
                                },
                            )
                        }
                        if (info.noticeRes != null) {
                            noticeText.setTextIfChanged(
                                if (info.noticeArgRes != null) {
                                    getString(
                                        info.noticeRes,
                                        getString(info.noticeArgRes),
                                    )
                                } else {
                                    getString(info.noticeRes)
                                },
                            )
                            // Emergency tier hides the
                            // notice; a render tick must
                            // not resurrect it (audit 125).
                            noticeText.setVisIfChanged(
                                if (homeSizeTier == 6) {
                                    View.GONE
                                } else {
                                    View.VISIBLE
                                },
                            )
                        } else {
                            noticeText.setVisIfChanged(View.GONE)
                        }
                        if (info.errorRes != null) {
                            errorText.setTextIfChanged(
                                getString(info.errorRes),
                            )
                            errorText.setVisIfChanged(View.VISIBLE)
                            diagButton.setVisIfChanged(View.VISIBLE)
                            // Not cleared here: switching tabs
                            // and back must not erase the
                            // failure + diagnostics entry.
                            // Cleared on the next attempt.
                        } else {
                            // Cleared elsewhere (next attempt /
                            // success): a stale failure +
                            // diagnostics entry must not linger
                            // just because no state transition
                            // happened on this screen.
                            errorText.setVisIfChanged(View.GONE)
                            diagButton.setVisIfChanged(View.GONE)
                        }
                        if (info.reconnecting) {
                            statusText.setTextIfChanged(
                                getString(R.string.status_connecting),
                            )
                            context?.let {
                                val c = ContextCompat.getColor(
                                    it, R.color.ww_orange,
                                )
                                if (statusText.currentTextColor != c) {
                                    statusText.setTextColor(c)
                                }
                            }
                        } else if (VpnState.state.value == ConnectionState.CONNECTED) {
                            // Failover/reconnect ends with an
                            // info update only (state stayed
                            // CONNECTED): without this branch
                            // «connecting» stayed on screen
                            // over a live tunnel until a tab
                            // switch.
                            statusText.setTextIfChanged(
                                getString(R.string.status_connected),
                            )
                            context?.let {
                                val c = ContextCompat.getColor(
                                    it, R.color.ww_green,
                                )
                                if (statusText.currentTextColor != c) {
                                    statusText.setTextColor(c)
                                }
                            }
                        } else if (VpnState.state.value == ConnectionState.CONNECTING) {
                            val methodRes = info.attemptMethodRes
                            statusText.setTextIfChanged(when {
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
                                info.stage == app.wallweb.vpn.ConnectStage.TOR_BRIDGES ->
                                    getString(R.string.stage_tor_bridges)
                                info.stage == app.wallweb.vpn.ConnectStage.TOR_STARTING ->
                                    getString(R.string.stage_tor_starting)
                                info.stage == app.wallweb.vpn.ConnectStage.TOR_BOOTSTRAP ->
                                    getString(
                                        R.string.stage_tor_bootstrap,
                                        info.torBootstrapPct ?: 0,
                                    )
                                info.stage == app.wallweb.vpn.ConnectStage.AWAITING_CHOICE ->
                                    getString(R.string.stage_awaiting_choice)
                                info.stage == app.wallweb.vpn.ConnectStage.FINDING_BEST ->
                                    getString(R.string.finding_best)
                                else -> getString(R.string.status_connecting)
                            })
                        }
                        // Optional-row visibility just changed;
                        // re-tier so they cannot push the
                        // bottom cards off-screen.
                        applyHomeSize()
                }
                launch {
                    VpnState.info.collect { renderInfo() }
                }
                VpnState.state.collect { state ->
                    // Location hint carries the applies-next
                    // note while busy; globe pin must not
                    // outlive the connected state waiting for
                    // the next info emission.
                    refreshLocationRow()
                    globe.exitCountry =
                        if (state == ConnectionState.CONNECTED &&
                            !VpnState.info.value.reconnecting
                        ) {
                            VpnState.info.value.exitCountry
                        } else {
                            null
                        }
                    if (state != ConnectionState.CONNECTED ||
                        VpnState.info.value.reconnecting
                    ) {
                        globe.contentDescription = null
                    }
                    when (state) {
                        ConnectionState.DISCONNECTED -> {
                            progress.visibility = View.INVISIBLE
                            statusDot.background?.setTint(
                                ContextCompat.getColor(requireContext(), R.color.ww_text_dim)
                            )
                            connectButton.setBackgroundResource(R.drawable.bg_connect_button)
                            connectButton.setTextColor(
                                ContextCompat.getColor(requireContext(), R.color.ww_on_orange)
                            )
                            statusText.setText(R.string.status_disconnected)
                            context?.let {
                                statusText.setTextColor(
                                    ContextCompat.getColor(it, R.color.ww_text)
                                )
                            }
                            connectButton.setText(R.string.connect)
                            orbit.mode = OrbitRingView.MODE_IDLE
                            stopRing(ring)
                        }
                        ConnectionState.CONNECTING -> {
                            // Error visibility is owned by
                            // renderInfo (info.errorRes);
                            // clearing here wiped errors set
                            // during connecting (shutdown
                            // recheck) and on rotation.
                            // VpnState.set clears at the
                            // attempt/success transition.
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
                            // While connecting the button cancels.
                            connectButton.setText(R.string.cancel)
                            orbit.mode = OrbitRingView.MODE_CONNECTING
                            startRing(ring)
                        }
                        ConnectionState.CONNECTED -> {
                            // Error visibility is owned by
                            // renderInfo (info.errorRes);
                            // clearing here wiped errors set
                            // during connecting (shutdown
                            // recheck) and on rotation.
                            // VpnState.set clears at the
                            // attempt/success transition.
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
                            orbit.mode = OrbitRingView.MODE_CONNECTED
                            stopRing(ring)
                        }
                    }
                    // Info rows follow the new state even
                    // when info itself did not change;
                    // after the when() so the stage line
                    // wins over the generic connecting text.
                    renderInfo()
                    applyHomeSize()
                }
            }
        }
    }

    override fun onStop() {
        // Ring pulse must not run while the app is in the
        // background; repeatOnLifecycle re-emits CONNECTING
        // on return and startRing restarts it.
        ringAnimator?.cancel()
        ringAnimator = null
        super.onStop()
    }

    override fun onSaveInstanceState(outState: Bundle) {
        super.onSaveInstanceState(outState)
        outState.putBoolean(
            KEY_PROBE_SHEET, probeSheet?.isShowing == true,
        )
    }

    override fun onDestroyView() {
        operatorCallback?.let { callback ->
            try {
                context?.getSystemService(
                    ConnectivityManager::class.java,
                )?.unregisterNetworkCallback(callback)
            } catch (_: Throwable) {
            }
        }
        operatorCallback = null
        targetButton = null
        TargetCountryPicker.dismiss()
        choiceSheet?.dismiss()
        choiceSheet = null
        choiceSheetKey = null
        probeSheet?.dismiss()
        probeSheet = null
        inboxSheet?.dismiss()
        inboxSheet = null
        probeWinnerPing = null
        probeWinnerPingLabel = null
        ringAnimator?.cancel()
        ringAnimator = null
        super.onDestroyView()
    }

    /** Live speed; 0 shows as 0B/s once connected (dashes are pre-connect).
     *  Persian digits in FA locale, matching the notification. */
    private fun formatSpeed(bytesPerSec: Long): String {
        val bps = bytesPerSec.coerceAtLeast(0)
        // One decimal at every tier (KB used to truncate while MB
        // rounded), with a GB tier for very fast links.
        // Tier edges sit at the rounding boundary, so a
        // value just under 1MB shows 1.0MB/s, never
        // 1024.0KB/s.
        val raw = when {
            bps < 1024 -> "${bps}B/s"
            bps < 1023.5 * 1024 -> String.format(
                java.util.Locale.US, "%.1fKB/s", bps / 1024.0,
            )
            bps < 1023.5 * 1024 * 1024 -> String.format(
                java.util.Locale.US, "%.1fMB/s", bps / 1048576.0,
            )
            else -> String.format(
                java.util.Locale.US, "%.1fGB/s", bps / 1073741824.0,
            )
        }
        val lang = try {
            resources.configuration.locales[0].language
        } catch (_: Throwable) {
            ""
        }
        if (lang != "fa") return raw
        val fa = "۰۱۲۳۴۵۶۷۸۹"
        return raw.map { c ->
            when {
                c in '0'..'9' -> fa[c - '0']
                c == '.' -> '٫'
                else -> c
            }
        }.joinToString("")
    }

    /** Session bytes, same tiers/digits as [formatSpeed]. */
    private fun formatBytes(bytes: Long): String =
        formatSpeed(bytes).removeSuffix("/s")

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
            repeatMode = ObjectAnimator.REVERSE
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
        // Notification-permission callback can arrive after a
        // session started another way; do not stack consent
        // dialogs or a second START over it.
        if (VpnState.state.value != ConnectionState.DISCONNECTED) return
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
        // Guard window runs from the actual dispatch, not the
        // first tap: after slow permission dialogs a second tap
        // could otherwise re-send START over the fresh session
        // (service treats that as a switch/restart).
        lastConnectTapMs = android.os.SystemClock.elapsedRealtime()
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

    private fun sendChooseRoute(candidateId: String) {
        val ctx = context ?: return
        try {
            val intent = Intent(ctx, WallWebVpnService::class.java)
                .setAction(WallWebVpnService.ACTION_CHOOSE_ROUTE)
                .putExtra(WallWebVpnService.EXTRA_CANDIDATE_ID, candidateId)
            ctx.startService(intent)
        } catch (t: Throwable) {
            CrashLog.record("startService CHOOSE_ROUTE", t)
            Toast.makeText(
                ctx, R.string.error_connect_failed, Toast.LENGTH_LONG,
            ).show()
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
            Toast.makeText(
                ctx, R.string.error_connect_failed, Toast.LENGTH_LONG,
            ).show()
        }
    }

    private companion object {
        const val KEY_PROBE_SHEET = "probe_sheet_showing"
    }
}
