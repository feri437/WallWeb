package app.wallweb.vpn.ui

import android.os.Bundle
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.widget.TextView
import androidx.fragment.app.Fragment
import androidx.recyclerview.widget.LinearLayoutManager
import androidx.recyclerview.widget.RecyclerView
import android.content.Intent
import android.net.Uri
import androidx.appcompat.app.AlertDialog
import app.wallweb.vpn.ConnectionState
import app.wallweb.vpn.CrashLog
import app.wallweb.vpn.CoreAvailability
import app.wallweb.vpn.LocationKind
import app.wallweb.vpn.MainActivity
import app.wallweb.vpn.NetworkIdentity
import app.wallweb.vpn.engine.Candidates
import app.wallweb.vpn.Locations
import app.wallweb.vpn.Prefs
import app.wallweb.vpn.R
import app.wallweb.vpn.VpnLocation
import app.wallweb.vpn.VpnState
import app.wallweb.vpn.configs.ConfigCatalog
import app.wallweb.vpn.dns.DnsServices
import app.wallweb.vpn.tor.TorEngine
import com.google.android.material.bottomsheet.BottomSheetDialog
import app.wallweb.vpn.vpngate.VpnGateCountry
import app.wallweb.vpn.vpngate.VpnGateFeed
import java.util.Locale
import android.graphics.Typeface
import android.widget.Button
import android.widget.LinearLayout
import android.widget.Toast
import androidx.core.content.ContextCompat
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.repeatOnLifecycle
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull

/**
 * Protocols tab: free methods only, grouped cards (Recommended /
 * Foreign exit / Light) matching the globe home/configs/settings
 * design — hero header with the selected-method pill, icon tiles,
 * status pills. No bundled configs, no add/import UI anywhere.
 * A card tap selects the protocol only; chain/config open
 * their country picker sheet only from the card's explicit
 * location badge. VPN Gate / Tor / VPNBook expand their
 * country card below the list. Psiphon stays
 * unavailable with an honest permission explanation (no fake route).
 * New methods slot into the adapter row list in their group (see
 * the slot comments there); country sections reuse [countryRow].
 */
class LocationsFragment : Fragment() {

    companion object {
        /** Explicit picker entry / rotation restore:
         *  open picker on arrival. Never set by a card
         *  tap or the Home protocol row. */
        @Volatile var pendingPickerChain: Boolean? = null
        // Scroll retained across tab switches (fragments
        // are replaced, not kept): leaving Protocols to
        // check Home/Configs and coming back landed at
        // the top every time. Main-thread only.
        private var retainedScrollY: Int = 0
        private const val KEY_PICKER_CHAIN = "picker_chain"
        private const val KEY_PICKER_QUERY = "picker_query"
        private const val KEY_DIALOG = "dialog_kind"
        private const val KEY_WG_DRAFT = "wg_draft"
    }

    /** First VPN Gate load, armed by setupVpnGate and fired
     *  only when the method is actually selected: opening
     *  the tab to pick Tor/chain must not spend a feed
     *  fetch (up to 30 s ladder) on a hidden section. */
    private var vpnGateLoadOnce: (() -> Unit)? = null

    // Tor/VPNBook country rows are built lazily on first
    // expansion (like the VPN Gate feed): building ~25
    // rows + reading stored WireGuard configs on the main
    // thread for sections that stay GONE made every entry
    // to this tab pay for methods never opened.
    private var torSectionBuilt = false
    private var vpnBookSectionBuilt = false
    private var locationsListRef: RecyclerView? = null
    // Retained-scroll restore gate: the scroll listener
    // must not record the fresh view's initial 0 over
    // the retained position before the restore lands.
    private var scrollRestoreDone = false
    // Target-country button at the top: label synced in
    // updateSections (a method-card tap clears target
    // mode without touching the button).
    private var targetButton: TargetCountryPicker.EntryView? = null

    // Core presence cannot change within a process, but
    // every row bind stat()ed the native libs again.
    private val coreAvailableCache =
        mutableMapOf<LocationKind, Boolean>()
    private fun coreAvailable(
        ctx: android.content.Context, kind: LocationKind,
    ): Boolean = coreAvailableCache.getOrPut(kind) {
        CoreAvailability.locationAvailable(ctx, kind)
    }

    // methodStatusText runs per row bind; the network
    // snapshot behind it is several binder IPCs. One
    // snapshot serves a whole bind pass (2 s window; the
    // 30 s poll still catches a real network switch).
    private var cachedNetworkKey: String? = null
    private var cachedNetworkKeyAtMs = 0L
    private fun networkKey(ctx: android.content.Context): String {
        val now = android.os.SystemClock.elapsedRealtime()
        val cached = cachedNetworkKey
        if (cached != null && now - cachedNetworkKeyAtMs < 2_000) {
            return cached
        }
        val key = NetworkIdentity.snapshot(ctx).key
        cachedNetworkKey = key
        cachedNetworkKeyAtMs = now
        return key
    }

    // Sheets/dialogs tracked so rotation dismisses the old
    // window (no leak) and onSaveInstanceState can reopen
    // exactly one on the recreated fragment. Untracked, a
    // picker/import dialog vanished on rotate and its
    // catalog listener outlived the fragment.
    private var pickerSheet: BottomSheetDialog? = null
    private var pickerChain: Boolean = true
    private var pickerSearch: android.widget.EditText? = null
    private var pendingPickerQuery: String? = null
    private var activeDialog: AlertDialog? = null
    private var activeDialogKind: String? = null
    private var wgImportInput: android.widget.EditText? = null

    private fun trackDialog(kind: String, dialog: AlertDialog) {
        activeDialog = dialog
        activeDialogKind = kind
        dialog.setOnDismissListener {
            if (activeDialog === dialog) {
                activeDialog = null
                activeDialogKind = null
            }
        }
    }

    // Same-target double-tap guard: a rapid second tap stacked
    // a second picker/dialog, or toggled ByeDPI straight back
    // off. Distinct targets are never blocked.
    private var lastTapKey: String? = null
    private var lastTapMs: Long = 0
    private fun tapAllowed(key: String): Boolean {
        val now = android.os.SystemClock.elapsedRealtime()
        if (key == lastTapKey && now - lastTapMs < 500) return false
        lastTapKey = key
        lastTapMs = now
        return true
    }

    override fun onSaveInstanceState(outState: Bundle) {
        super.onSaveInstanceState(outState)
        if (pickerSheet?.isShowing == true) {
            outState.putBoolean(KEY_PICKER_CHAIN, pickerChain)
            outState.putString(
                KEY_PICKER_QUERY, pickerSearch?.text?.toString(),
            )
        }
        activeDialogKind?.let { outState.putString(KEY_DIALOG, it) }
        wgImportInput?.text?.toString()?.let {
            outState.putString(KEY_WG_DRAFT, it)
        }
    }

    override fun onDestroyView() {
        // Capture for the next visit (the live listener
        // already keeps it current; this covers a scroll
        // that never fired a change event).
        if (scrollRestoreDone) {
            (view as? androidx.core.widget.NestedScrollView)
                ?.let {
                    // maxOf: a restore clamped by not-yet-
                    // loaded country rows must not shrink
                    // the retained position (the live
                    // listener already recorded real scrolls).
                    retainedScrollY =
                        maxOf(retainedScrollY, it.scrollY)
                }
        }
        locationsListRef = null
        targetButton = null
        torSectionBuilt = false
        vpnBookSectionBuilt = false
        pickerSheet?.dismiss()
        pickerSheet = null
        // Static target-country sheet: rotation from
        // Protocols leaked it and blocked later taps.
        TargetCountryPicker.dismiss()
        pickerSearch = null
        activeDialog?.dismiss()
        activeDialog = null
        activeDialogKind = null
        wgImportInput = null
        super.onDestroyView()
    }

    /** Saved-next hint only for picks that do not switch
     *  instantly (e.g. ByeDPI outside the Auto ladder). */
    private fun hintAppliesNextConnect() {
        if (VpnState.state.value == ConnectionState.DISCONNECTED) return
        context?.let {
            Toast.makeText(it, R.string.applies_next_connect, Toast.LENGTH_LONG)
                .show()
        }
    }

    override fun onCreateView(
        inflater: LayoutInflater, container: ViewGroup?, savedInstanceState: Bundle?,
    ): View = inflater.inflate(R.layout.fragment_locations, container, false)

    override fun onViewCreated(view: View, savedInstanceState: Bundle?) {
        super.onViewCreated(view, savedInstanceState)
        // Wide/landscape: cap the column at 640dp centered
        // instead of stretching cards edge to edge.
        val widthDp = view.resources.configuration.screenWidthDp
        if (widthDp > 640) {
            val density = view.resources.displayMetrics.density
            val pad = ((widthDp - 640) / 2 + 12) * density
            val content = view.findViewById<View>(
                R.id.protocols_content,
            )
            content?.setPadding(
                pad.toInt(), content.paddingTop,
                pad.toInt(), content.paddingBottom,
            )
        }
        val list = view.findViewById<RecyclerView>(R.id.locations_list)
        locationsListRef = list
        // All rows are measured anyway (wrap_content inside
        // the page scroll): fixed size skips re-measure
        // passes when only row contents change.
        list.setHasFixedSize(true)
        list.layoutManager = LinearLayoutManager(view.context)
        list.adapter = LocationAdapter(
            statusFor = { candidateIds -> methodStatusText(candidateIds) },
            coreAvailableFor = { ctx, kind ->
                coreAvailable(ctx, kind)
            },
            onSelect = onSelectLabel@{ location ->
                if (!tapAllowed("select:" + location.id)) {
                    return@onSelectLabel
                }
                val changed =
                    Prefs.selectedLocationId != location.id
                // Protocol and location are independent:
                // picking a protocol keeps the location.
                // Tapping a protocol must not jump the
                // page (v1.0.4): no auto-scroll to the
                // expanded section, and the rebind keeps
                // the exact scroll position.
                val scroller = view as?
                    androidx.core.widget.NestedScrollView
                val keepScrollY = scroller?.scrollY ?: 0
                Prefs.selectLocation(location.id)
                list.adapter?.notifyDataSetChanged()
                updateSections(view)
                if (location.id == "vpngate") {
                    vpnGateLoadOnce?.invoke()
                }
                view.post {
                    if (isAdded) {
                        scroller?.scrollTo(0, keepScrollY)
                    }
                }
                // Instant switch: a changed method while
                // connected/connecting restarts on it NOW,
                // chain/config included (on their saved
                // country). Re-tapping the selected card
                // changes nothing and restarts nothing.
                if (changed) {
                    context?.let { ctx ->
                        SwitchDispatch.switchNow(
                            ctx, ctx.getString(location.nameRes),
                        )
                    }
                }
                // Say where Connect lives, like the country
                // toasts do. Country methods expand below,
                // so their own feedback follows; chain/config
                // select only here (picker is the badge).
                if (changed &&
                    VpnState.state.value ==
                    ConnectionState.DISCONNECTED &&
                    location.kind !in listOf(
                        LocationKind.VPNGATE, LocationKind.TOR,
                        LocationKind.VPNBOOK,
                    )
                ) {
                    context?.let { ctx ->
                        Toast.makeText(
                            ctx,
                            ctx.getString(
                                R.string.country_picker_selected,
                                ctx.getString(location.nameRes),
                            ),
                            Toast.LENGTH_LONG,
                        ).show()
                    }
                }
                // Card tap selects ONLY: chain/config do
                // not open the country picker here. The
                // card's location badge (onOpenCountryPicker)
                // and the location button above are the
                // explicit country entries.
            },
            onOpenCountryPicker = { location ->
                // Explicit secondary affordance: open the
                // picker WITHOUT selecting first, so
                // dismissing it changes neither protocol
                // nor country. Only an actual pick inside
                // the sheet selects chain/config.
                if (tapAllowed("picker:" + location.id)) {
                    showCountryPicker(view, list, location.kind)
                }
            },
            onUnavailable = { location ->
                if (tapAllowed("unavailable:" + location.id)) {
                if (location.kind == LocationKind.PSIPHON) {
                    showPsiphonDialog()
                } else {
                    showCoreMissingDialog(location)
                }
                }
            },
            onToggleByeDpi = {
                if (tapAllowed("byedpi")) {
                Prefs.byeDpiEnabled = !Prefs.byeDpiEnabled
                list.adapter?.notifyDataSetChanged()
                // ByeDPI only rides the Auto ladder: switch
                // instantly there, saved-next elsewhere.
                val relevant =
                    Prefs.selectedLocationId == "auto" &&
                        (Prefs.targetCountry == null ||
                            Prefs.targetCountry == "IR")
                val handled = relevant && context?.let { ctx ->
                    SwitchDispatch.switchNow(
                        ctx,
                        ctx.getString(R.string.method_byedpi),
                    )
                } == true
                if (!handled) hintAppliesNextConnect()
                }
            },
            onOpenDns = {
                if (tapAllowed("dns")) {
                    (activity as? MainActivity)
                        ?.openSettings(scrollToDns = true)
                }
            },
        )
        // Target-country entry at the top of Protocols.
        (view.findViewById<View>(R.id.protocols_content)
            as? LinearLayout)?.let { content ->
            val idx = content.indexOfChild(list)
            val button = TargetCountryPicker.button(
                view.context,
            ) {
                list.adapter?.notifyDataSetChanged()
                updateSections(view)
            }
            targetButton = button
            content.addView(button, if (idx >= 0) idx else 0)
        }
        setupVpnGate(view, list)
        // Tor/VPNBook rows build on first expansion in
        // updateSections, not on every tab entry.
        updateSections(view)
        // Retain scroll across tab switches: record live
        // (replace-transaction order does not guarantee
        // onDestroyView runs before the next onViewCreated)
        // and restore once sections have built, so the
        // content height already includes the expansion.
        val scroller = view as?
            androidx.core.widget.NestedScrollView
        if (scroller == null) {
            scrollRestoreDone = true
        } else {
            scroller.setOnScrollChangeListener {
                    _: androidx.core.widget.NestedScrollView,
                    _: Int, scrollY: Int, _: Int, _: Int ->
                if (scrollRestoreDone) {
                    retainedScrollY = scrollY
                }
            }
            val restoreY = retainedScrollY
            scroller.post {
                if (isAdded && restoreY > 0) {
                    scroller.scrollTo(0, restoreY)
                }
                scrollRestoreDone = true
                if (isAdded) {
                    // Clamped by async country rows not yet
                    // loaded: keep the deeper retained value
                    // for the next visit instead of the clamp.
                    retainedScrollY =
                        maxOf(restoreY, scroller.scrollY)
                }
            }
        }
        // Live sync (inter-section audit): this tab used
        // to render once, so connect/disconnect/failover
        // from the tile, notification or smart reconnect
        // left the DNS card, method-status pills (ping +
        // age + successes are recorded at connect) and
        // hero stale until a tab switch. Rebind only
        // when a displayed fact changes — stats emissions
        // (1/s) must not churn the list. A network switch
        // changes every status pill's network, so it is
        // polled on the same 30 s cadence as Home.
        viewLifecycleOwner.lifecycleScope.launch {
            viewLifecycleOwner.repeatOnLifecycle(
                Lifecycle.State.STARTED,
            ) {
                var lastKey: String? = null
                var lastNetworkKey: String? = null
                fun syncKey(): String {
                    val info = VpnState.info.value
                    return listOf(
                        VpnState.state.value.name,
                        info.dnsOnly.toString(),
                        info.reconnecting.toString(),
                        info.methodNameRes.toString(),
                        info.exitCountry.orEmpty(),
                        Prefs.selectedLocationId,
                        Prefs.byeDpiEnabled.toString(),
                        Prefs.dnsServiceId,
                        Prefs.chainCountry.orEmpty(),
                        Prefs.configCountry.orEmpty(),
                        Prefs.targetCountry.orEmpty(),
                        Prefs.vpnGateCountry.orEmpty(),
                        Prefs.torExitCountry.orEmpty(),
                        Prefs.vpnBookCountry.orEmpty(),
                        Prefs.warpMode,
                    ).joinToString("|")
                }
                launch {
                    VpnState.info.collect {
                        val key = syncKey()
                        if (key != lastKey) {
                            lastKey = key
                            list.adapter?.notifyDataSetChanged()
                            updateSections(view)
                        }
                    }
                }
                launch {
                    VpnState.state.collect {
                        val key = syncKey()
                        if (key != lastKey) {
                            lastKey = key
                            list.adapter?.notifyDataSetChanged()
                            updateSections(view)
                        }
                    }
                }
                while (true) {
                    val networkKey = context?.let {
                        NetworkIdentity.snapshot(it).key
                    }
                    if (lastNetworkKey != null &&
                        networkKey != lastNetworkKey
                    ) {
                        list.adapter?.notifyDataSetChanged()
                    }
                    lastNetworkKey = networkKey
                    delay(30_000)
                }
            }
        }
        // Rotation restore: reopen the picker/dialog that was
        // showing, with its search query / import draft.
        if (savedInstanceState?.containsKey(KEY_PICKER_CHAIN) == true) {
            pendingPickerChain =
                savedInstanceState.getBoolean(KEY_PICKER_CHAIN)
            pendingPickerQuery =
                savedInstanceState.getString(KEY_PICKER_QUERY)
        }
        savedInstanceState?.getString(KEY_DIALOG)?.let { kind ->
            val draft = savedInstanceState.getString(KEY_WG_DRAFT)
            view.post {
                if (!isAdded) return@post
                when {
                    kind == "psiphon" -> showPsiphonDialog()
                    kind.startsWith("core:") ->
                        Locations.all.firstOrNull {
                            it.id == kind.removePrefix("core:")
                        }?.let { showCoreMissingDialog(it) }
                    kind == "wg_import" -> showVpnBookWgImport(
                        onDone = {
                            list.adapter?.notifyDataSetChanged()
                            refreshHero(view)
                            setupVpnBook(view, list)
                        },
                        draft = draft,
                    )
                    kind.startsWith("wg_delete:") -> {
                        val host = kind.removePrefix("wg_delete:")
                        val ctx = context ?: return@post
                        app.wallweb.vpn.vpnbook.VpnBookWireGuard
                            .stored(ctx)
                            .firstOrNull { it.hostName == host }
                            ?.let { config ->
                                showWgDeleteDialog(
                                    ctx, config,
                                ) { setupVpnBook(view, list) }
                            }
                    }
                }
            }
        }
        pendingPickerChain?.let { chain ->
            pendingPickerChain = null
            view.post {
                if (!isAdded) return@post
                val kind = if (chain) {
                    LocationKind.CHAIN
                } else {
                    LocationKind.CONFIG
                }
                val ctx = context ?: return@post
                // Same core gate as the card tap: a stored
                // chain/config selection restored onto a
                // core-missing ABI must not open the picker
                // and re-pin a method that cannot run.
                if (!CoreAvailability.locationAvailable(ctx, kind)) {
                    showCoreMissingDialog(
                        Locations.all.first { it.kind == kind },
                    )
                } else {
                    showCountryPicker(view, list, kind)
                }
            }
        }
    }


    private fun showCoreMissingDialog(location: VpnLocation) {
        val ctx = context ?: return
        if (activeDialog?.isShowing == true) return
        trackDialog(
            "core:" + location.id,
            AlertDialog.Builder(ctx)
                .setTitle(location.nameRes)
                .setMessage(R.string.error_core_missing)
                .setPositiveButton(android.R.string.ok, null)
                .show(),
        )
    }

    /** Hero pill: the currently selected method, by name. */
    private fun refreshHero(view: View) {
        val ctx = context ?: return
        val pill = view.findViewById<TextView>(
            R.id.protocols_selected,
        ) ?: return
        // Effective selection, same fallback Connect uses:
        // a stored unavailable id (Psiphon / removed method)
        // or a method whose core did not ship for this ABI
        // must not read as selected here while the card
        // shows no check and Connect cannot run it.
        val stored = Locations.byId(Prefs.selectedLocationId)
        val selected = if (coreAvailable(ctx, stored.kind)) {
            stored
        } else {
            Locations.all.first()
        }
        // Location is shown on its own button and never
        // replaces the selected protocol in the hero.
        pill.setCompoundDrawablesRelativeWithIntrinsicBounds(
            0, 0, 0, 0,
        )
        pill.text = ctx.getString(
            R.string.protocols_selected,
            ctx.getString(selected.nameRes),
        )
        val label = TargetCountryPicker.label(ctx)
        if (targetButton?.text != label) {
            targetButton?.text = label
        }
    }

    private fun dp(ctx: android.content.Context, value: Int): Int =
        (value * ctx.resources.displayMetrics.density).toInt()

    /**
     * One country row, shared by the VPN Gate / Tor / VPNBook
     * cards and the chain/config picker sheet: flag tile (globe
     * tile when [flag] is null = best/auto), title, optional meta
     * line (server/config count, ping), check when selected.
     * Whole row is the tap target; selection is bold + check +
     * tonal fill, never color alone.
     */
    private fun countryRow(
        ctx: android.content.Context,
        flag: String?,
        title: String,
        meta: String?,
        selected: Boolean,
        iconRes: Int? = null,
        onClick: () -> Unit,
    ): View {
        val row = LinearLayout(ctx).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = android.view.Gravity.CENTER_VERTICAL
            isClickable = true
            isFocusable = true
            minimumHeight = dp(ctx, 56)
            setPadding(dp(ctx, 12), dp(ctx, 8), dp(ctx, 12), dp(ctx, 8))
            setBackgroundResource(
                if (selected) {
                    R.drawable.bg_protocols_country_selected
                } else {
                    R.drawable.bg_protocols_country
                },
            )
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT,
            ).apply { bottomMargin = dp(ctx, 6) }
            isSelected = selected
        }
        var lastRowTapMs = 0L
        row.setOnClickListener {
            // Double-tap on an action row (import/open site)
            // stacked dialogs / fired two intents; on a country
            // row it queued duplicate toasts.
            val now = android.os.SystemClock.elapsedRealtime()
            if (now - lastRowTapMs < 500) return@setOnClickListener
            lastRowTapMs = now
            // Rows rebuild after a pick, so the fresh row
            // at the same spot has a zeroed guard and a
            // double-tap re-picked (duplicate toast).
            if (!tapAllowed("country:" + title)) {
                return@setOnClickListener
            }
            onClick()
        }
        // Tile fill follows the row: tonal on the quiet row,
        // surface on the selected tonal row, so flag/globe
        // tiles keep their shape in both states (the globe
        // tile used to blend into the selected fill, and the
        // flag tile had a different radius/fill than it).
        val tileRes = if (selected) {
            R.drawable.bg_protocols_tile_surface
        } else {
            R.drawable.bg_settings_icon_tile
        }
        val tileView: View = if (flag != null) {
            TextView(ctx).apply {
                text = flag
                textSize = 20f
                includeFontPadding = false
                gravity = android.view.Gravity.CENTER
                setBackgroundResource(tileRes)
                layoutParams = LinearLayout.LayoutParams(
                    dp(ctx, 40), dp(ctx, 40),
                )
            }
        } else {
            android.widget.ImageView(ctx).apply {
                setImageResource(iconRes ?: R.drawable.ic_globe)
                setBackgroundResource(tileRes)
                setPadding(dp(ctx, 9), dp(ctx, 9), dp(ctx, 9), dp(ctx, 9))
                layoutParams = LinearLayout.LayoutParams(
                    dp(ctx, 40), dp(ctx, 40),
                )
            }
        }
        row.addView(tileView)
        val texts = LinearLayout(ctx).apply {
            orientation = LinearLayout.VERTICAL
            layoutParams = LinearLayout.LayoutParams(
                0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f,
            ).apply { marginStart = dp(ctx, 10) }
        }
        val titleView = TextView(ctx).apply {
            text = title
            textSize = 15f
            maxLines = 3
            setLineSpacing(0f, 1.05f)
            if (selected) setTypeface(typeface, Typeface.BOLD)
            setTextColor(
                ContextCompat.getColor(ctx, R.color.ww_text),
            )
        }
        texts.addView(titleView)
        val metaView = TextView(ctx).apply {
            text = meta.orEmpty()
            textSize = 12f
            maxLines = 3
            setLineSpacing(0f, 1.1f)
            visibility = if (meta.isNullOrBlank()) {
                View.GONE
            } else {
                View.VISIBLE
            }
            setTextColor(
                ContextCompat.getColor(ctx, R.color.ww_text_dim),
            )
        }
        texts.addView(metaView)
        row.addView(texts)
        val checkView = android.widget.ImageView(ctx).apply {
            setImageResource(R.drawable.ic_check_circle)
            visibility = if (selected) View.VISIBLE else View.GONE
            layoutParams = LinearLayout.LayoutParams(
                dp(ctx, 24), dp(ctx, 24),
            ).apply { marginStart = dp(ctx, 8) }
        }
        row.addView(checkView)
        // One TalkBack stop: title + meta + selected, children
        // hidden (flag emoji/check were read as fragments).
        row.contentDescription = countryRowDescription(
            ctx, title, meta, selected,
        )
        for (i in 0 until row.childCount) {
            row.getChildAt(i).importantForAccessibility =
                View.IMPORTANT_FOR_ACCESSIBILITY_NO_HIDE_DESCENDANTS
        }
        // Refs for in-place updates (picker sheet stable rows).
        row.tag = CountryRowRefs(tileView, titleView, metaView, checkView)
        return row
    }

    private fun countryRowDescription(
        ctx: android.content.Context,
        title: String,
        meta: String?,
        selected: Boolean,
    ): String = listOfNotNull(
        title,
        meta?.takeIf { it.isNotBlank() },
        if (selected) ctx.getString(R.string.probe_winner) else null,
    ).joinToString(". ")

    /** Country sections rebuild all rows on a pick, which dropped
     *  keyboard/TalkBack focus to the top of the screen. If focus
     *  was inside, land it on the newly selected row. */
    private fun restoreRowFocus(
        container: LinearLayout, hadFocus: Boolean,
    ) {
        if (!hadFocus) return
        for (i in 0 until container.childCount) {
            val child = container.getChildAt(i)
            if (child.isSelected && child.isFocusable) {
                child.requestFocus()
                return
            }
        }
    }

    private class CountryRowRefs(
        val tile: View,
        val title: TextView,
        val meta: TextView,
        val check: View,
    )

    /** Country/exit cards expand only when their method is selected. */
    private fun updateSections(view: View) {
        refreshHero(view)
        // Country sections belong to the selected
        // protocol; choosing a location does not hide
        // or change that protocol.
        view.findViewById<View>(R.id.vpngate_section)?.visibility =
            if (Prefs.selectedLocationId == "vpngate") {
                View.VISIBLE
            } else {
                View.GONE
            }
        // Status line (v0.7.23 M11): restore visibility
        // when the section returns and it has text —
        // hiding was one-way before.
        val gateStatus =
            view.findViewById<TextView>(R.id.vpngate_status)
        gateStatus?.visibility = if (
            Prefs.selectedLocationId == "vpngate" &&
            !gateStatus.text.isNullOrBlank()
        ) {
            View.VISIBLE
        } else {
            View.GONE
        }
        // Tor section only when Tor can run here: a stored
        // Tor selection on a core-missing ABI otherwise
        // expanded and re-pinned a dead method.
        val showTor =
            Prefs.selectedLocationId == "tor" &&
            coreAvailable(view.context, LocationKind.TOR)
        view.findViewById<View>(R.id.tor_section)?.visibility =
            if (showTor) View.VISIBLE else View.GONE
        val showVpnBook =
            Prefs.selectedLocationId == "vpnbook"
        view.findViewById<View>(R.id.vpnbook_section)?.visibility =
            if (showVpnBook) View.VISIBLE else View.GONE
        // First expansion builds the rows (see fields).
        val list = locationsListRef
        if (list != null && this.view === view) {
            if (showTor && !torSectionBuilt) {
                torSectionBuilt = true
                setupTorExit(view, list)
            }
            if (showVpnBook && !vpnBookSectionBuilt) {
                vpnBookSectionBuilt = true
                setupVpnBook(view, list)
            }
        }
    }

    /**
     * Country picker sheet for chain/config (v0.6.4): Auto/
     * best + grouped countries with flag, config count and
     * best real ping (— when untested). No configs yet ->
     * fetch first with progress; empty state is honest.
     * Opening/dismissing changes nothing (no pre-select);
     * only picking persists the country and selects the
     * method.
     */
    private fun showCountryPicker(
        view: View,
        locationsList: RecyclerView,
        kind: LocationKind,
    ) {
        val ctx = context ?: return
        if (pickerSheet?.isShowing == true) return
        val chain = kind == LocationKind.CHAIN
        val sheet = BottomSheetDialog(ctx)
        pickerSheet = sheet
        pickerChain = chain
        val pad = dp(ctx, 16)
        // Wide/landscape: same 640dp centered column as the
        // tab itself, instead of rows stretching edge to edge.
        val widthDp = ctx.resources.configuration.screenWidthDp
        val sidePad = if (widthDp > 640) {
            dp(ctx, (widthDp - 640) / 2 + 16)
        } else {
            pad
        }
        val content = LinearLayout(ctx).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(sidePad, dp(ctx, 10), sidePad, pad)
        }
        // Drag handle, visible on the sheet in both themes.
        content.addView(View(ctx).apply {
            setBackgroundResource(R.drawable.bg_protocols_sheet_handle)
            layoutParams = LinearLayout.LayoutParams(
                dp(ctx, 44), dp(ctx, 5),
            ).apply {
                gravity = android.view.Gravity.CENTER_HORIZONTAL
                bottomMargin = dp(ctx, 12)
            }
        })
        val header = LinearLayout(ctx).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = android.view.Gravity.CENTER_VERTICAL
        }
        header.addView(android.widget.ImageView(ctx).apply {
            setImageResource(
                if (chain) {
                    R.drawable.ic_proto_chain
                } else {
                    R.drawable.ic_proto_config
                },
            )
            setBackgroundResource(R.drawable.bg_settings_icon_tile)
            setPadding(dp(ctx, 9), dp(ctx, 9), dp(ctx, 9), dp(ctx, 9))
            layoutParams = LinearLayout.LayoutParams(
                dp(ctx, 40), dp(ctx, 40),
            )
        })
        header.addView(TextView(ctx).apply {
            setText(
                if (chain) {
                    R.string.country_picker_chain_title
                } else {
                    R.string.country_picker_config_title
                },
            )
            textSize = 19f
            maxLines = 3
            setLineSpacing(0f, 1.05f)
            setTypeface(typeface, Typeface.BOLD)
            setTextColor(
                ContextCompat.getColor(ctx, R.color.ww_text),
            )
            layoutParams = LinearLayout.LayoutParams(
                0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f,
            ).apply { marginStart = dp(ctx, 12) }
        })
        content.addView(header)
        val status = TextView(ctx).apply {
            accessibilityLiveRegion = View.ACCESSIBILITY_LIVE_REGION_POLITE
            textSize = 12f
            setLineSpacing(0f, 1.15f)
            setBackgroundResource(R.drawable.bg_settings_inset)
            setPadding(dp(ctx, 12), dp(ctx, 8), dp(ctx, 12), dp(ctx, 8))
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT,
            ).apply { topMargin = dp(ctx, 10) }
            setTextColor(
                ContextCompat.getColor(ctx, R.color.ww_text_dim),
            )
        }
        content.addView(status)
        val search = android.widget.EditText(ctx).apply {
            hint = ctx.getString(R.string.country_picker_search)
            isSingleLine = true
            inputType = android.text.InputType.TYPE_CLASS_TEXT or
                android.text.InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
            importantForAutofill =
                View.IMPORTANT_FOR_AUTOFILL_NO
            imeOptions =
                android.view.inputmethod.EditorInfo.IME_ACTION_SEARCH
            textSize = 14f
            minHeight = dp(ctx, 48)
            setBackgroundResource(R.drawable.bg_configs_search)
            compoundDrawablePadding = dp(ctx, 8)
            setPadding(dp(ctx, 14), 0, dp(ctx, 14), 0)
            setTextColor(
                ContextCompat.getColor(ctx, R.color.ww_text),
            )
            setHintTextColor(
                ContextCompat.getColor(ctx, R.color.ww_text_dim),
            )
            layoutParams = android.widget.FrameLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT,
            )
        }
        val clearSearch = android.widget.ImageButton(ctx).apply {
            setImageResource(R.drawable.ic_configs_clear)
            setBackgroundResource(R.drawable.bg_icon_button)
            contentDescription = ctx.getString(R.string.error_log_clear)
            setPadding(dp(ctx, 12), dp(ctx, 12), dp(ctx, 12), dp(ctx, 12))
            visibility = View.GONE
            layoutParams = android.widget.FrameLayout.LayoutParams(
                dp(ctx, 48), dp(ctx, 48),
                android.view.Gravity.END or
                    android.view.Gravity.CENTER_VERTICAL,
            )
            setOnClickListener { search.setText("") }
        }
        fun paintSearchClear() {
            val hasText = !search.text.isNullOrEmpty()
            search.setCompoundDrawablesRelativeWithIntrinsicBounds(
                R.drawable.ic_configs_search, 0, 0, 0,
            )
            clearSearch.visibility =
                if (hasText) View.VISIBLE else View.GONE
            // Text must not run under the clear button.
            search.setPaddingRelative(
                dp(ctx, 14), 0,
                if (hasText) dp(ctx, 52) else dp(ctx, 14), 0,
            )
        }
        paintSearchClear()
        search.setOnEditorActionListener { v, _, _ ->
            val imm = v.context.getSystemService(
                android.view.inputmethod.InputMethodManager::class.java,
            )
            imm?.hideSoftInputFromWindow(v.windowToken, 0)
            true
        }
        content.addView(android.widget.FrameLayout(ctx).apply {
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT,
            ).apply { topMargin = dp(ctx, 10) }
            addView(search)
            addView(clearSearch)
        })
        pickerSearch = search
        pendingPickerQuery?.let { query ->
            pendingPickerQuery = null
            if (query.isNotEmpty()) {
                search.setText(query)
                search.setSelection(query.length)
                paintSearchClear()
            }
        }
        val rowsContainer = LinearLayout(ctx).apply {
            orientation = LinearLayout.VERTICAL
        }
        val scroll = android.widget.ScrollView(ctx).apply {
            addView(rowsContainer)
            isVerticalScrollBarEnabled = false
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                minOf(
                    dp(ctx, 420),
                    (ctx.resources.displayMetrics.heightPixels * 0.45).toInt(),
                ),
            ).apply { topMargin = dp(ctx, 10) }
        }
        content.addView(scroll)
        val refresh = Button(
            ctx, null, 0, R.style.Widget_WallWeb_Button_Secondary,
        ).apply {
            setText(R.string.country_picker_refresh)
            isAllCaps = false
            textSize = 14f
            minHeight = dp(ctx, 48)
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT,
            ).apply { topMargin = dp(ctx, 10) }
            setOnClickListener {
                // Disable at once: the re-render that greys it is
                // posted, so a double-tap fired two force loads.
                isEnabled = false
                setText(R.string.country_picker_refreshing)
                if (!ConfigCatalog.load(ctx, forceFetch = true) &&
                    !ConfigCatalog.loading && !ConfigCatalog.pinging
                ) {
                    isEnabled = true
                    setText(R.string.country_picker_refresh)
                }
            }
        }
        content.addView(refresh)
        // Whole sheet scrolls on short/landscape screens:
        // header+status+search+list+refresh overflowed a
        // 320dp-high landscape phone and clipped Refresh.
        sheet.setContentView(
            androidx.core.widget.NestedScrollView(ctx).apply {
                addView(content)
            },
        )

        fun selectedCountry(): String? =
            if (chain) Prefs.chainCountry else Prefs.configCountry

        var picked = false
        fun pick(code: String?, label: String) {
            // One-shot: a second row tap during dismiss must not
            // re-pick and restart the tunnel again.
            if (picked) return
            picked = true
            // One location truth: a country picked inside
            // a protocol is the location; protocol stays.
            Prefs.targetCountry = code
            if (chain) {
                Prefs.chainCountry = code
                Prefs.selectLocation("chain")
            } else {
                Prefs.configCountry = code
                Prefs.selectLocation("config")
            }
            // The sheet can outlive the fragment (nav /
            // recreate while it shows): a row tap then
            // crashed in fragment string lookup "not
            // attached to a context". Persist the pick
            // and toast via the captured ctx; only the
            // fragment UI refresh needs attachment.
            if (isAdded) {
                locationsList.adapter?.notifyDataSetChanged()
                updateSections(view)
            }
            sheet.dismiss()
            val reconnect = VpnState.state.value !=
                ConnectionState.DISCONNECTED
            var dispatched = false
            if (reconnect) {
                // Change location while connected (v0.7.14):
                // restart the session aimed at the picked
                // country instead of silently applying it
                // next time.
                try {
                    val intent = Intent(
                        ctx,
                        app.wallweb.vpn.vpn.WallWebVpnService::class.java,
                    ).setAction(
                        app.wallweb.vpn.vpn.WallWebVpnService.ACTION_START,
                    )
                    ctx.startService(intent)
                    dispatched = true
                } catch (_: Throwable) {
                }
            }
            Toast.makeText(
                ctx,
                when {
                    dispatched -> ctx.getString(
                        R.string.country_picker_reconnecting, label,
                    )
                    reconnect -> ctx.getString(
                        R.string.applies_next_connect,
                    )
                    else -> ctx.getString(
                        R.string.country_picker_selected, label,
                    )
                },
                Toast.LENGTH_LONG,
            ).show()
        }

        // Stable rows (v0.6.5): progressive publishes update
        // row text in place and append new countries; rows are
        // never rebuilt, so scroll position survives a load.
        val rowViews = linkedMapOf<String, View>()
        val rowLabels = linkedMapOf<String, String>()
        // One filter for the watcher AND render(): rows
        // appended by a progressive load while a query is
        // typed used to appear unfiltered.
        fun applySearchFilter() {
            val q = search.text?.toString()?.trim()
                ?.lowercase().orEmpty()
            for ((key, rowView) in rowViews) {
                // Search FA + EN names in either UI
                // language (v0.7.31).
                val label = (rowLabels[key].orEmpty() +
                    " " + app.wallweb.vpn.CountryNames
                        .shortName(
                            key, java.util.Locale.ENGLISH,
                        ) + " " +
                    app.wallweb.vpn.CountryNames
                        .shortName(
                            key,
                            java.util.Locale("fa"),
                        )).lowercase()
                rowView.visibility = if (
                    q.isEmpty() || key == "__best__" ||
                    label.contains(q) ||
                    key.lowercase().contains(q)
                ) View.VISIBLE else View.GONE
            }
        }
        fun render() {
            if (!isAdded) return
            val groups = ConfigCatalog.countryGroups()
                .filter { it.code != null }
            // Rows actually rendered (verified configs only):
            // status country count and the vanished check
            // must match what the user can see/pick. A pin
            // whose group has only unverified configs has
            // no row and no check — it vanished too.
            val visibleGroups =
                groups.filter { it.verifiedCount > 0 }
            val selected = selectedCountry()
            // Vanished needs no non-empty list (v0.7.2):
            // a load that came back empty vanished the
            // saved country too.
            val vanished = selected != null &&
                !ConfigCatalog.loading && !ConfigCatalog.pinging &&
                visibleGroups.none { it.code == selected }
            // Incomplete finished load (v0.7.3): counts /
            // vanished from a truncated list must not read
            // as the full picture. Atomic snapshot so the
            // flag/counters pair with the same publish.
            // Empty truncated load counts too (v0.7.4):
            // checked-empty used to suppress the label,
            // so a fetch that died truncated read as a
            // plain "no configs". Truncation evidence
            // (truncated/failures/unchecked) labels even
            // empty; bare !loadComplete only labels a
            // non-empty list, so the never-loaded state
            // stays unlabelled.
            val snap = ConfigCatalog.snapshot()
            val incomplete = !ConfigCatalog.loading &&
                !ConfigCatalog.pinging &&
                (snap.counters.truncated ||
                    snap.counters.sourceFailures.isNotEmpty() ||
                    snap.counters.unchecked > 0 ||
                    (snap.checked.isNotEmpty() &&
                        !snap.loadComplete))
            status.text = (when {
                // Loading label only while actually loading/
                // pinging (v0.7.2): an empty/failed load
                // (checked empty, loaded false, nothing
                // running) must show empty/vanished below,
                // not spin as "Fetching…" forever.
                ConfigCatalog.loading || ConfigCatalog.pinging ->
                    ctx.getString(
                        R.string.country_picker_locating,
                        snap.counters.country.coerceAtMost(
                            snap.counters.alive,
                        ),
                        snap.counters.alive,
                    )
                vanished -> ctx.getString(
                    R.string.country_picker_vanished,
                    // Flag + name like every other row,
                    // not the bare ISO code.
                    VpnGateCountry.flagEmoji(selected!!) + " " +
                        app.wallweb.vpn.CountryNames.shortName(
                            selected,
                            ctx.resources.configuration.locales[0],
                        ),
                )
                // "No configs" only when nothing is alive:
                // alive configs with unknown country still
                // serve the Best row, so counts must show.
                visibleGroups.isEmpty() &&
                    snap.counters.alive == 0 ->
                    ctx.getString(R.string.country_picker_empty)
                else -> ctx.getString(
                    R.string.configs_counts,
                    snap.counters.alive,
                    // Dead excludes unchecked/unsupported.
                    snap.counters.dead,
                    visibleGroups.size,
                )
            }) + if (incomplete) {
                "\n" + ctx.getString(R.string.country_picker_incomplete)
            } else {
                ""
            } + if (
                // Saved list labelled (v0.7.6): a
                // fromCache catalog read as a fresh
                // fetch. Only once loading finished —
                // during a load the loading label wins.
                snap.counters.fromCache &&
                !ConfigCatalog.loading &&
                !ConfigCatalog.pinging &&
                snap.checked.isNotEmpty()
            ) {
                "\n" + ctx.getString(R.string.country_picker_cached)
            } else {
                ""
            }
            // Refresh during a real-ping run could only
            // bounce off the catalog busy guard (v0.7.3).
            refresh.isEnabled = !ConfigCatalog.loading &&
                !ConfigCatalog.pinging
            // Greyed refresh explains itself (v0.7.17).
            refresh.setText(
                if (refresh.isEnabled) {
                    R.string.country_picker_refresh
                } else {
                    R.string.country_picker_refreshing
                },
            )
            fun row(
                flag: String?,
                title: String,
                meta: String?,
                label: String,
                code: String?,
            ) {
                val key = code ?: "__best__"
                val isSelected = selected == code
                rowLabels[key] = label
                val existing = rowViews[key]
                if (existing != null) {
                    // Update in place (v0.6.5/6): text, bold,
                    // check and fill follow selection/counts
                    // without rebuilding the row (scroll kept).
                    val refs = existing.tag as? CountryRowRefs
                    refs?.title?.text = title
                    // Keep the Vazirmatn family: a null
                    // typeface here dropped every picker
                    // title to the system font.
                    refs?.title?.setTypeface(
                        refs.title.typeface,
                        if (isSelected) {
                            Typeface.BOLD
                        } else {
                            Typeface.NORMAL
                        },
                    )
                    existing.isSelected = isSelected
                    existing.contentDescription =
                        countryRowDescription(
                            ctx, title, meta, isSelected,
                        )
                    refs?.meta?.text = meta.orEmpty()
                    refs?.meta?.visibility =
                        if (meta.isNullOrBlank()) {
                            View.GONE
                        } else {
                            View.VISIBLE
                        }
                    refs?.check?.visibility =
                        if (isSelected) View.VISIBLE else View.GONE
                    refs?.tile?.setBackgroundResource(
                        if (isSelected) {
                            R.drawable.bg_protocols_tile_surface
                        } else {
                            R.drawable.bg_settings_icon_tile
                        },
                    )
                    existing.setBackgroundResource(
                        if (isSelected) {
                            R.drawable.bg_protocols_country_selected
                        } else {
                            R.drawable.bg_protocols_country
                        },
                    )
                    return
                }
                val rowView = countryRow(
                    ctx, flag, title, meta, isSelected,
                ) {
                    pick(code, rowLabels[key] ?: label)
                }
                rowViews[key] = rowView
                rowsContainer.addView(rowView)
            }
            // Smart country only when the picker can
            // actually serve it: naming a country with
            // no verified configs in the current catalog
            // promised an exit the list does not contain.
            val smartCc = try {
                app.wallweb.vpn.Prefs.smartCountrySuggestion()
                    ?.takeIf { cc ->
                        visibleGroups.any { it.code == cc }
                    }
            } catch (_: Throwable) { null }
            val bestLabel = ctx.getString(
                R.string.country_picker_best,
            ) + (smartCc?.let {
                " • " + VpnGateCountry.flagEmoji(it) + " " +
                    app.wallweb.vpn.CountryNames.shortName(
                        it,
                        ctx.resources.configuration.locales[0],
                    )
            } ?: "")
            row(null, bestLabel, null, bestLabel, null)
            // Drop rows whose country vanished (only removals
            // touch the view tree; survivors keep scroll).
            val present = groups.mapNotNull { it.code }.toSet()
            for (key in rowViews.keys.toList()) {
                if (key != "__best__" && key !in present &&
                    !ConfigCatalog.loading
                ) {
                    rowLabels.remove(key)
                    rowViews.remove(key)?.let {
                        rowsContainer.removeView(it)
                    }
                }
            }
            for (group in groups) {
                if (group.verifiedCount == 0) continue
                val code = group.code ?: continue
                // Short common name in the UI language
                // (v0.7.17): provider names are long
                // official forms that wrapped every row.
                val locale = try {
                    ctx.resources.configuration.locales[0]
                } catch (_: Throwable) {
                    Locale.getDefault()
                }
                val name = app.wallweb.vpn.CountryNames
                    .shortName(code, locale)
                val flag = VpnGateCountry.flagEmoji(code)
                // Best FRESH real ping only, with its age;
                // stale/untested rows carry no ping number.
                val bestPingText = group.bestRealPingMs?.let { ms ->
                    ctx.getString(R.string.ping_real_ms, ms.toInt()) +
                        if (System.currentTimeMillis() -
                            group.bestRealPingAtMs > 600_000
                        ) {
                            " • " + ageText(
                                ctx, group.bestRealPingAtMs,
                            )
                        } else {
                            ""
                        }
                }
                val label = when {
                    bestPingText != null &&
                        group.verifiedCount == 1 -> ctx.getString(
                        R.string.country_picker_row_one_ping,
                        flag, name, bestPingText,
                    )
                    bestPingText != null -> ctx.getString(
                        R.string.country_picker_row_ping,
                        flag, name, group.verifiedCount,
                        bestPingText,
                    )
                    group.verifiedCount == 1 -> ctx.getString(
                        R.string.country_picker_row_one,
                        flag, name,
                    )
                    else -> ctx.getString(
                        R.string.country_picker_row,
                        flag, name, group.verifiedCount,
                    )
                }
                val meta = (if (group.verifiedCount == 1) {
                    ctx.getString(R.string.protocols_configs_one)
                } else {
                    ctx.getString(
                        R.string.protocols_configs_count,
                        group.verifiedCount,
                    )
                }) + (bestPingText?.let {
                    " • " + ctx.getString(
                        R.string.protocols_best_ping, it,
                    )
                } ?: "")
                row(flag, name, meta, label, code)
            }
            // Stable during load, re-sorted once complete
            // (v0.6.6): progressive appends keep scroll, the
            // finished list is best-ping ordered. Reorder by
            // moving views (no rebuild) only if order differs.
            if (!ConfigCatalog.loading &&
                !ConfigCatalog.pinging
            ) {
                // Only rendered rows (verified>0): including
                // skipped groups made reorder never happen.
                val desiredKeys = listOf("__best__") +
                    groups.filter { it.verifiedCount > 0 }
                        .mapNotNull { it.code }
                val currentKeys = rowViews.entries
                    .sortedBy {
                        rowsContainer.indexOfChild(it.value)
                    }.map { it.key }
                if (currentKeys != desiredKeys &&
                    desiredKeys.all { it in rowViews }
                ) {
                    val ordered = desiredKeys.mapNotNull {
                        rowViews[it]
                    }
                    ordered.forEach { rowsContainer.removeView(it) }
                    ordered.forEach { rowsContainer.addView(it) }
                }
            }
            applySearchFilter()
        }

        search.addTextChangedListener(
            object : android.text.TextWatcher {
                override fun beforeTextChanged(
                    s: CharSequence?, a: Int, b: Int, c: Int,
                ) = Unit
                override fun onTextChanged(
                    s: CharSequence?, a: Int, b: Int, c: Int,
                ) = Unit
                override fun afterTextChanged(
                    s: android.text.Editable?,
                ) {
                    paintSearchClear()
                    applySearchFilter()
                }
            },
        )
        val listener: () -> Unit = {
            view.post { if (isAdded && sheet.isShowing) render() }
        }
        ConfigCatalog.addListener(listener)
        sheet.setOnDismissListener {
            ConfigCatalog.removeListener(listener)
            if (pickerSheet === sheet) {
                pickerSheet = null
                pickerSearch = null
            }
        }
        // Fetch first when we have nothing to pick from —
        // started BEFORE the first render (v0.7.2) so that
        // render honestly shows loading (load() flips the
        // flag synchronously) instead of flashing empty/
        // vanished for a load that has not run yet. After
        // it finishes, the listener re-renders empty/
        // vanished if it came back with nothing.
        if (ConfigCatalog.checked.isEmpty() &&
            !ConfigCatalog.loading
        ) {
            ConfigCatalog.load(ctx, forceFetch = false)
        }
        render()
        sheet.show()
    }

    /** VPNBook country rows (all 6: US/CA/UK/DE/FR/PL + best). */
    private fun setupVpnBook(view: View, locationsList: RecyclerView) {
        vpnBookSectionBuilt = true
        val container = view.findViewById<LinearLayout>(
            R.id.vpnbook_list,
        ) ?: return
        val countries =
            app.wallweb.vpn.vpnbook.VpnBookFeed.COUNTRY_CODES
        fun render() {
            // Re-entered from row clicks: no-op detached.
            val ctx = context ?: return
            val hadFocus = container.findFocus() != null
            container.removeAllViews()
            fun row(flag: String?, label: String, code: String?) {
                val selected = Prefs.vpnBookCountry == code &&
                    Prefs.selectedLocationId == "vpnbook"
                container.addView(
                    countryRow(ctx, flag, label, null, selected) {
                        val changed = Prefs.vpnBookCountry != code ||
                            Prefs.selectedLocationId != "vpnbook"
                        Prefs.vpnBookCountry = code
                        Prefs.targetCountry = code
                        Prefs.selectLocation("vpnbook")
                        locationsList.adapter?.notifyDataSetChanged()
                        refreshHero(view)
                        render()
                        if (!changed ||
                            !SwitchDispatch.switchNow(ctx, label)
                        ) {
                            Toast.makeText(
                                ctx,
                                ctx.getString(
                                    R.string.vpnbook_selected, label,
                                ),
                                Toast.LENGTH_LONG,
                            ).show()
                        }
                    },
                )
            }
            row(null, ctx.getString(R.string.vpnbook_best_any), null)
            for (code in countries) {
                val name = app.wallweb.vpn.CountryNames
                    .shortName(code, ctx.resources.configuration.locales[0])
                row(VpnGateCountry.flagEmoji(code), name, code)
            }
            // WireGuard import (2026-12-12): generation on
            // vpnbook.com is check-gated, so the user makes
            // the 7-day config in the browser once and
            // pastes it here. Status rows show days left;
            // long-press deletes. Outline/OpenVPN need no
            // import (keys/password fetched at connect).
            val wg = app.wallweb.vpn.vpnbook.VpnBookWireGuard
            container.addView(TextView(ctx).apply {
                setText(R.string.vpnbook_wg_title)
                textSize = 15f
                setTypeface(typeface, Typeface.BOLD)
                setTextColor(
                    ContextCompat.getColor(ctx, R.color.ww_text),
                )
                val pad = (16 *
                    ctx.resources.displayMetrics.density).toInt()
                setPadding(0, pad, 0, 0)
            })
            container.addView(TextView(ctx).apply {
                setText(R.string.vpnbook_wg_desc)
                textSize = 13f
                setLineSpacing(0f, 1.2f)
                setPadding(0, dp(ctx, 4), 0, dp(ctx, 10))
                setTextColor(
                    ContextCompat.getColor(
                        ctx, R.color.ww_text_dim,
                    ),
                )
            })
            for (config in wg.stored(ctx)) {
                val name = app.wallweb.vpn.CountryNames
                    .shortName(
                        config.countryCode,
                        ctx.resources.configuration.locales[0],
                    )
                val flag = VpnGateCountry.flagEmoji(
                    config.countryCode,
                )
                val label = if (config.isExpired()) {
                    ctx.getString(
                        R.string.vpnbook_wg_status_expired,
                        flag,
                        name,
                    )
                } else {
                    ctx.getString(
                        R.string.vpnbook_wg_status,
                        flag,
                        name,
                        config.daysLeft(),
                    )
                }
                // Selected like the country row above it:
                // tapping this row pins the country, so it
                // must carry the check too, not stay plain.
                val statusSelected =
                    Prefs.vpnBookCountry == config.countryCode &&
                        Prefs.selectedLocationId == "vpnbook"
                // Flag tile like the country rows above;
                // the title drops the flag the label carries
                // for the toast, so it is not shown twice.
                val statusRow = countryRow(
                    ctx, flag,
                    label.removePrefix("$flag ").trimStart(),
                    config.hostName,
                    statusSelected,
                ) {
                    val changed =
                        Prefs.vpnBookCountry != config.countryCode ||
                            Prefs.selectedLocationId != "vpnbook"
                    Prefs.vpnBookCountry = config.countryCode
                    Prefs.targetCountry = config.countryCode
                    Prefs.selectLocation("vpnbook")
                    locationsList.adapter
                        ?.notifyDataSetChanged()
                    refreshHero(view)
                    render()
                    if (!changed ||
                        !SwitchDispatch.switchNow(ctx, label)
                    ) {
                        Toast.makeText(
                            ctx,
                            ctx.getString(
                                R.string.vpnbook_selected, label,
                            ),
                            Toast.LENGTH_LONG,
                        ).show()
                    }
                }
                statusRow.setOnLongClickListener {
                    showWgDeleteDialog(ctx, config) { render() }
                    true
                }
                // Long-press is invisible to TalkBack/keyboard:
                // expose the same delete as a custom action and
                // say so in the row description.
                statusRow.contentDescription =
                    (statusRow.contentDescription ?: label).toString() + ". " +
                        ctx.getString(
                            R.string.vpnbook_wg_delete_hint,
                        )
                statusRow.setAccessibilityDelegate(
                    object : View.AccessibilityDelegate() {
                        override fun onInitializeAccessibilityNodeInfo(
                            host: View,
                            info: android.view.accessibility
                                .AccessibilityNodeInfo,
                        ) {
                            super.onInitializeAccessibilityNodeInfo(
                                host, info,
                            )
                            info.addAction(
                                android.view.accessibility
                                    .AccessibilityNodeInfo
                                    .AccessibilityAction(
                                        R.id.vpnbook_list,
                                        ctx.getString(
                                            R.string.vpnbook_wg_delete,
                                            name,
                                        ),
                                    ),
                            )
                        }

                        override fun performAccessibilityAction(
                            host: View, action: Int,
                            args: Bundle?,
                        ): Boolean {
                            if (action == R.id.vpnbook_list) {
                                showWgDeleteDialog(ctx, config) {
                                    render()
                                }
                                return true
                            }
                            return super.performAccessibilityAction(
                                host, action, args,
                            )
                        }
                    },
                )
                container.addView(statusRow)
            }
            container.addView(
                countryRow(
                    ctx, null,
                    ctx.getString(R.string.vpnbook_wg_import),
                    null, false,
                    iconRes = R.drawable.ic_proto_import,
                ) {
                    showVpnBookWgImport(onDone = {
                        locationsList.adapter
                            ?.notifyDataSetChanged()
                        refreshHero(view)
                        render()
                    })
                },
            )
            container.addView(
                countryRow(
                    ctx, null,
                    ctx.getString(
                        R.string.vpnbook_wg_open_site,
                    ),
                    null, false,
                    iconRes = R.drawable.ic_proto_external,
                ) {
                    try {
                        ctx.startActivity(
                            Intent(
                                Intent.ACTION_VIEW,
                                Uri.parse(wg.PAGE_URL),
                            ),
                        )
                    } catch (_: Throwable) {
                        Toast.makeText(
                            ctx, R.string.open_failed,
                            Toast.LENGTH_LONG,
                        ).show()
                    }
                },
            )
            restoreRowFocus(container, hadFocus)
        }
        render()
    }

    private fun showWgDeleteDialog(
        ctx: android.content.Context,
        config: app.wallweb.vpn.vpnbook.VpnBookWgConfig,
        onDone: () -> Unit,
    ) {
        if (activeDialog?.isShowing == true) return
        val name = app.wallweb.vpn.CountryNames.shortName(
            config.countryCode,
            ctx.resources.configuration.locales[0],
        )
        trackDialog(
            "wg_delete:" + config.hostName,
            AlertDialog.Builder(ctx)
                .setMessage(
                    ctx.getString(R.string.vpnbook_wg_delete, name),
                )
                .setPositiveButton(android.R.string.ok) { _, _ ->
                    app.wallweb.vpn.vpnbook.VpnBookWireGuard
                        .remove(ctx, config.hostName)
                    onDone()
                }
                .setNegativeButton(android.R.string.cancel, null)
                .show(),
        )
    }

    /** Paste-a-config dialog for VPNBook WireGuard. */
    private fun showVpnBookWgImport(
        onDone: () -> Unit, draft: String? = null,
    ) {
        if (activeDialog?.isShowing == true) return
        val ctx = context ?: return
        val input = android.widget.EditText(ctx).apply {
            hint = ctx.getString(R.string.vpnbook_wg_import_hint)
            // Shorter floor + cap, scroll inside: a pasted
            // .conf (or a large font on a short landscape
            // phone) used to grow the dialog until the
            // buttons left the screen.
            minLines = 4
            maxLines = 8
            textSize = 14f
            setLineSpacing(0f, 1.15f)
            setBackgroundResource(R.drawable.bg_settings_inset)
            setTextColor(
                ContextCompat.getColor(ctx, R.color.ww_text),
            )
            setHintTextColor(
                ContextCompat.getColor(ctx, R.color.ww_text_dim),
            )
            isVerticalScrollBarEnabled = true
            inputType = android.text.InputType.TYPE_CLASS_TEXT or
                android.text.InputType
                    .TYPE_TEXT_FLAG_MULTI_LINE or
                android.text.InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
            importantForAutofill =
                View.IMPORTANT_FOR_AUTOFILL_NO
            setPadding(
                dp(ctx, 14), dp(ctx, 12),
                dp(ctx, 14), dp(ctx, 12),
            )
            gravity = android.view.Gravity.TOP
            wgImportInput = this
            if (!draft.isNullOrEmpty()) {
                // Rotation restore: the user's paste wins over
                // whatever the clipboard holds now.
                setText(draft)
                setSelection(draft.length)
            }
            // Prefill from clipboard when it already holds
            // a WireGuard config (the common flow).
            try {
                val clipboard = ctx.getSystemService(
                    android.content.ClipboardManager::class.java,
                )
                val clip = clipboard?.primaryClip
                    ?.getItemAt(0)?.coerceToText(ctx)
                    ?.toString()
                if (draft.isNullOrEmpty() && clip != null &&
                    clip.contains("[Interface]") &&
                    clip.contains("vpnbook.com")
                ) {
                    setText(clip)
                }
            } catch (_: Throwable) {
            }
        }
        // Inset field inside dialog padding, so the paste
        // area has a visible boundary in both themes.
        val inputWrap = LinearLayout(ctx).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(ctx, 24), dp(ctx, 4), dp(ctx, 24), dp(ctx, 4))
            addView(
                input,
                LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.MATCH_PARENT,
                    LinearLayout.LayoutParams.WRAP_CONTENT,
                ),
            )
        }
        val dialog = AlertDialog.Builder(ctx)
            .setTitle(R.string.vpnbook_wg_import)
            .setView(inputWrap)
            // Null listener + onShow override below: the default
            // positive button dismissed even on an invalid paste,
            // throwing the pasted text away.
            .setPositiveButton(android.R.string.ok, null)
            .setNegativeButton(android.R.string.cancel, null)
            .create()
        dialog.setOnShowListener {
            dialog.getButton(AlertDialog.BUTTON_POSITIVE)
                .setOnClickListener {
                val wg = app.wallweb.vpn.vpnbook.VpnBookWireGuard
                val config = wg.import(
                    ctx, input.text.toString(),
                )
                if (config == null) {
                    Toast.makeText(
                        ctx,
                        R.string.vpnbook_wg_import_bad,
                        Toast.LENGTH_LONG,
                    ).show()
                } else {
                    Prefs.vpnBookCountry = config.countryCode
                    Prefs.targetCountry = config.countryCode
                    Prefs.selectLocation("vpnbook")
                    val name = app.wallweb.vpn.CountryNames
                        .shortName(
                            config.countryCode,
                            ctx.resources.configuration
                                .locales[0],
                        )
                    if (!SwitchDispatch.switchNow(ctx, name)) {
                        Toast.makeText(
                            ctx,
                            ctx.getString(
                                R.string.vpnbook_wg_import_ok, name,
                            ),
                            Toast.LENGTH_LONG,
                        ).show()
                    }
                    dialog.dismiss()
                    onDone()
                }
                }
        }
        trackDialog("wg_import", dialog)
        dialog.show()
    }

    /** Status pill text + tone: success green, failures red,
     *  untested neutral, so 13 cards scan at a glance. */
    private enum class StatusTone { SUCCESS, FAILURE, NEUTRAL }
    private data class MethodStatus(
        val text: String,
        val tone: StatusTone,
    )

    /**
     * Honest per-method status on this network from existing Prefs
     * records (v0.6.3): last ping + age + success count of the most
     * recently successful method, else failure count, else
     * "not tested on this network yet" — never a dead dash.
     */
    private fun methodStatusText(
        candidateIds: List<String>,
    ): MethodStatus {
        val ctx = context ?: return MethodStatus(
            "", StatusTone.NEUTRAL,
        )
        val key = networkKey(ctx)
        val statuses = Prefs.methodStatus(key, candidateIds)
        val best = candidateIds
            .mapNotNull { id -> statuses[id]?.let { id to it } }
            .filter { it.second.successes > 0 }
            .maxByOrNull { it.second.lastAtMs ?: 0L }
        if (best != null) {
            val (id, status) = best
            val name = Candidates.byId(id)?.plainNameRes?.let {
                ctx.getString(it)
            } ?: ctx.getString(R.string.method_byedpi)
            return MethodStatus(
                name + ": " + if (status.lastPingMs != null) {
                    ctx.getString(
                        R.string.method_status_success,
                        status.lastPingMs.toInt(),
                        ageText(ctx, status.lastAtMs ?: 0L),
                        status.successes,
                    )
                } else {
                    // Success with unmeasured/legacy ping:
                    // never invent 0 ms.
                    ctx.getString(
                        R.string.method_status_success_no_ping,
                        ageText(ctx, status.lastAtMs ?: 0L),
                        status.successes,
                    )
                },
                StatusTone.SUCCESS,
            )
        }
        val failures = statuses.values.sumOf { it.failures }
        return if (failures > 0) {
            MethodStatus(
                ctx.getString(
                    R.string.method_status_failures, failures,
                ),
                StatusTone.FAILURE,
            )
        } else {
            MethodStatus(
                ctx.getString(R.string.method_status_not_tested),
                StatusTone.NEUTRAL,
            )
        }
    }

    private fun ageText(
        ctx: android.content.Context,
        atMs: Long,
    ): String {
        val ageMs = (System.currentTimeMillis() - atMs).coerceAtLeast(0)
        val minutes = ageMs / 60_000
        return when {
            minutes < 1 -> ctx.getString(R.string.method_status_age_now)
            minutes < 60 -> ctx.getString(
                R.string.method_status_age_minutes, minutes.toInt(),
            )
            minutes < 60 * 24 -> ctx.getString(
                R.string.method_status_age_hours, (minutes / 60).toInt(),
            )
            else -> ctx.getString(
                R.string.method_status_age_days,
                (minutes / (60 * 24)).toInt(),
            )
        }
    }

    /**
     * Psiphon cannot be embedded without Psiphon Inc. sponsor
     * permission (requested by email 2026-12-12, waiting for their
     * reply). Say so plainly and link the official app; no
     * placeholder config, no fake route.
     */
    private fun showPsiphonDialog() {
        val ctx = context ?: return
        if (activeDialog?.isShowing == true) return
        trackDialog("psiphon", AlertDialog.Builder(ctx)
            .setTitle(R.string.psiphon_title)
            .setMessage(R.string.psiphon_body)
            .setPositiveButton(R.string.psiphon_get_official) { _, _ ->
                val urls = listOf(
                    "https://play.google.com/store/apps/details?id=com.psiphon3.subscription",
                    "https://psiphon.ca/en/download",
                )
                var opened = false
                for (url in urls) {
                    try {
                        ctx.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(url)))
                        opened = true
                        break
                    } catch (_: Throwable) {
                    }
                }
                if (!opened) {
                    Toast.makeText(
                        ctx, R.string.open_failed, Toast.LENGTH_LONG,
                    ).show()
                }
            }
            .setNegativeButton(R.string.probe_cancel, null)
            .show())
    }

    /** Tor exit country: Auto + curated list; picking one selects Tor. */
    private fun setupTorExit(view: View, locationsList: RecyclerView) {
        torSectionBuilt = true
        // Re-entered from row clicks: no-op detached.
        val ctx = context ?: return
        val container = view.findViewById<LinearLayout>(R.id.tor_exit_list)

        fun row(flag: String?, label: String, code: String?) {
            val selected = Prefs.torExitCountry == code &&
                Prefs.selectedLocationId == "tor"
            container.addView(
                countryRow(ctx, flag, label, null, selected) {
                    val changed = Prefs.torExitCountry != code ||
                        Prefs.selectedLocationId != "tor"
                    Prefs.torExitCountry = code
                    Prefs.targetCountry = code
                    Prefs.selectLocation("tor")
                    locationsList.adapter?.notifyDataSetChanged()
                    refreshHero(view)
                    setupTorExit(view, locationsList)
                    if (!changed ||
                        !SwitchDispatch.switchNow(ctx, label)
                    ) {
                        Toast.makeText(
                            ctx,
                            ctx.getString(
                                R.string.tor_exit_selected, label,
                            ),
                            Toast.LENGTH_LONG,
                        ).show()
                    }
                },
            )
        }

        val hadFocus = container.findFocus() != null
        container.removeAllViews()
        row(null, ctx.getString(R.string.tor_exit_auto), null)
        TorEngine.EXIT_COUNTRIES.forEach { code ->
            val name = app.wallweb.vpn.CountryNames
                .shortName(code, ctx.resources.configuration.locales[0])
            row(VpnGateCountry.flagEmoji(code), name, code)
        }
        restoreRowFocus(container, hadFocus)
    }

    /**
     * VPN Gate volunteer servers by country (Farham-approved exception).
     * Picking a country selects the VPN Gate location; Connect uses that
     * country's best server with failover to the next ones.
     */
    private fun setupVpnGate(view: View, locationsList: RecyclerView) {
        val container = view.findViewById<LinearLayout>(R.id.vpngate_list)
        val status = view.findViewById<TextView>(R.id.vpngate_status)
        val refresh = view.findViewById<android.widget.ImageButton>(
            R.id.vpngate_refresh,
        )

        fun render(countries: List<VpnGateCountry>) {
            // Async load / row clicks can land after
            // detach: no-op, never crash on context.
            val ctx = context ?: return
            val hadFocus = container.findFocus() != null
            container.removeAllViews()
            // Best server overall (no country pinned).
            val anySelected = Prefs.vpnGateCountry == null &&
                Prefs.selectedLocationId == "vpngate"
            container.addView(
                countryRow(
                    ctx, null,
                    ctx.getString(R.string.vpngate_best_any),
                    null, anySelected,
                ) {
                    val changed = Prefs.vpnGateCountry != null ||
                        Prefs.selectedLocationId != "vpngate"
                    Prefs.vpnGateCountry = null
                    Prefs.targetCountry = null
                    Prefs.selectLocation("vpngate")
                    locationsList.adapter?.notifyDataSetChanged()
                    refreshHero(view)
                    render(countries)
                    val label =
                        ctx.getString(R.string.vpngate_best_any)
                    if (!changed ||
                        !SwitchDispatch.switchNow(ctx, label)
                    ) {
                        Toast.makeText(
                            ctx,
                            ctx.getString(
                                R.string.vpngate_selected, label,
                            ),
                            Toast.LENGTH_LONG,
                        ).show()
                    }
                },
            )
            // The pinned country always gets a row: past
            // the 30-row cap it used to lose its check,
            // and vanished from the feed it left no
            // selected row at all (silent dead pin).
            val shown = countries.take(30).toMutableList()
            val pinned = Prefs.vpnGateCountry
            if (pinned != null &&
                shown.none { it.countryShort == pinned }
            ) {
                countries.firstOrNull {
                    it.countryShort == pinned
                }?.let { shown.add(it) }
            }
            shown.forEach { country ->
                val selected = Prefs.vpnGateCountry == country.countryShort &&
                    Prefs.selectedLocationId == "vpngate"
                // Feed ping, labeled as list ping — it is not a
                // measured ping from this phone (audit).
                val ping = if (country.bestPingMs == Long.MAX_VALUE) "—"
                else ctx.getString(
                    R.string.vpngate_list_ping, country.bestPingMs.toInt(),
                )
                val name = app.wallweb.vpn.CountryNames.shortName(
                    country.countryShort,
                    ctx.resources.configuration.locales[0],
                )
                container.addView(
                    countryRow(
                        ctx, country.flag, name,
                        ctx.getString(
                            R.string.vpngate_servers_count,
                            country.servers.size,
                        ) + " • $ping",
                        selected,
                    ) {
                        val changed =
                            Prefs.vpnGateCountry !=
                                country.countryShort ||
                                Prefs.selectedLocationId != "vpngate"
                        Prefs.vpnGateCountry = country.countryShort
                        Prefs.targetCountry = country.countryShort
                        Prefs.selectLocation("vpngate")
                        locationsList.adapter?.notifyDataSetChanged()
                        refreshHero(view)
                        render(countries)
                        if (!changed || !SwitchDispatch.switchNow(
                                ctx, "${country.flag} $name",
                            )
                        ) {
                            Toast.makeText(
                                ctx,
                                ctx.getString(
                                    R.string.vpngate_selected,
                                    "${country.flag} $name",
                                ),
                                Toast.LENGTH_LONG,
                            ).show()
                        }
                    },
                )
            }
            if (pinned != null &&
                countries.none { it.countryShort == pinned }
            ) {
                val name = app.wallweb.vpn.CountryNames
                    .shortName(
                        pinned,
                        ctx.resources.configuration.locales[0],
                    )
                val flag = VpnGateCountry.flagEmoji(pinned)
                container.addView(
                    countryRow(
                        ctx, flag, name,
                        ctx.getString(
                            R.string.vpngate_servers_count, 0,
                        ) + " • —",
                        Prefs.selectedLocationId == "vpngate",
                    ) {
                        val changed =
                            Prefs.selectedLocationId != "vpngate"
                        Prefs.selectLocation("vpngate")
                        locationsList.adapter
                            ?.notifyDataSetChanged()
                        refreshHero(view)
                        render(countries)
                        if (!changed || !SwitchDispatch.switchNow(
                                ctx, "$flag $name",
                            )
                        ) {
                            Toast.makeText(
                                ctx,
                                ctx.getString(
                                    R.string.vpngate_selected,
                                    "$flag $name",
                                ),
                                Toast.LENGTH_LONG,
                            ).show()
                        }
                    },
                )
            }
            restoreRowFocus(container, hadFocus)
        }

        fun load(fetchFresh: Boolean) {
            val ctx = context ?: return
            val appContext = ctx.applicationContext
            // View may already be destroyed (back stack):
            // viewLifecycleOwner throws then.
            val owner = try {
                viewLifecycleOwner
            } catch (_: IllegalStateException) {
                return
            }
            refresh.isEnabled = false
            // Icon-only button: dim while loading so the
            // disabled state is visible, not just unclickable.
            refresh.alpha = 0.45f
            refresh.contentDescription =
                ctx.getString(R.string.vpngate_loading)
            owner.lifecycleScope.launch {
              try {
                // Cached list first: never stare at "Loading…" if we have one.
                val cachedServers = withContext(Dispatchers.IO) {
                    runCatching { VpnGateFeed.cached(appContext) }.getOrDefault(emptyList())
                }
                if (!isAdded) return@launch
                if (cachedServers.isNotEmpty()) {
                    render(VpnGateFeed.countries(cachedServers))
                    status.visibility = View.VISIBLE
                    status.setText(
                        if (fetchFresh) R.string.vpngate_saved_list else R.string.vpngate_loading
                    )
                } else {
                    status.visibility = View.VISIBLE
                    status.setText(R.string.vpngate_loading)
                }
                // Fresh fetch with a hard UI cap; on timeout/failure keep the
                // cached list (or a clear error + retry when there is none).
                val freshResult = withTimeoutOrNull(VpnGateFeed.FETCH_TIMEOUT_MS) {
                    withContext(Dispatchers.IO) {
                        runCatching {
                            VpnGateFeed.fetchResult(
                                appContext, force = fetchFresh,
                            )
                        }.getOrNull()
                    }
                }
                val fresh = freshResult?.servers
                if (!isAdded) return@launch
                when {
                    !fresh.isNullOrEmpty() -> {
                        render(VpnGateFeed.countries(fresh))
                        // Salvaged partial is labelled
                        // (v0.7.5), not shown as a fresh
                        // complete list; a saved/seed
                        // list is labelled too (v0.7.6) —
                        // fromCache used to hide the
                        // status and read as a live fetch.
                        when {
                            freshResult?.salvagedPartial == true -> {
                                status.visibility = View.VISIBLE
                                status.text = ctx.getString(
                                    R.string.vpngate_partial_list,
                                    fresh.size,
                                )
                            }
                            freshResult?.fromCache == true -> {
                                status.visibility = View.VISIBLE
                                status.text = ctx.getString(
                                    R.string.vpngate_cached_list,
                                    fresh.size,
                                )
                            }
                            else -> {
                                status.visibility = View.GONE
                            }
                        }
                    }
                    cachedServers.isNotEmpty() -> {
                        status.visibility = View.VISIBLE
                        val ageH = VpnGateFeed.cacheAgeMs(appContext) / 3_600_000
                        status.text = if (ageH >= 1) {
                            ctx.getString(R.string.vpngate_saved_list_age, ageH)
                        } else {
                            ctx.getString(R.string.vpngate_saved_list_failed)
                        }
                    }
                    else -> {
                        container.removeAllViews()
                        status.visibility = View.VISIBLE
                        status.setText(R.string.vpngate_failed_no_cache)
                    }
                }
              } catch (e: kotlinx.coroutines.CancellationException) {
                throw e
              } catch (t: Throwable) {
                CrashLog.record("vpngate load", t)
                if (isAdded) {
                    status.visibility = View.VISIBLE
                    status.setText(
                        R.string.vpngate_failed_no_cache,
                    )
                }
              } finally {
                refresh.isEnabled = true
                refresh.alpha = 1f
                refresh.contentDescription =
                    ctx.getString(R.string.vpngate_refresh)
                if (isAdded) updateSections(view)
              }
            }
        }

        refresh.setOnClickListener { load(fetchFresh = true) }
        // Lazy first load (see vpnGateLoadOnce): only when
        // VPN Gate is the selected method, now or on tap.
        // After that the Refresh button owns re-fetching.
        var gateLoaded = false
        vpnGateLoadOnce = {
            if (!gateLoaded) {
                gateLoaded = true
                load(fetchFresh = false)
            }
        }
        if (Prefs.selectedLocationId == "vpngate") {
            vpnGateLoadOnce?.invoke()
        }
    }

    private sealed class Row {
        data class Header(val titleRes: Int) : Row()
        data class Location(val location: VpnLocation) : Row()
        object ByeDpi : Row()
        object DnsOnly : Row()
    }

    private class LocationAdapter(
        private val statusFor: (List<String>) -> MethodStatus,
        private val coreAvailableFor:
            (android.content.Context, LocationKind) -> Boolean,
        private val onSelect: (VpnLocation) -> Unit,
        private val onOpenCountryPicker: (VpnLocation) -> Unit = {},
        private val onUnavailable: (VpnLocation) -> Unit = {},
        private val onToggleByeDpi: () -> Unit = {},
        private val onOpenDns: () -> Unit = {},
    ) : RecyclerView.Adapter<RecyclerView.ViewHolder>() {

        // Grouped methods list (Farham v0.6.3): Recommended /
        // Foreign exit / Light (IP unchanged). Psiphon sits
        // in Foreign exit (v0.7.9), disabled: it changes the
        // IP when available, so Light was the wrong group.
        // Adding a method = one Row.Location line for its
        // id in its group below (plus its Locations entry);
        // the group count pill and card chrome follow. Slots
        // for the methods in flight: WARP scan / in-WARP under
        // Recommended after WARP; VPNBook WireGuard and
        // Outline under Foreign exit near VPNBook; ByeDPI
        // strategies extend the ByeDpi light card.
        private val rows: List<Row> = buildList {
            fun loc(id: String) =
                Locations.all.first { it.id == id }
            add(Row.Header(R.string.loc_group_recommended))
            add(Row.Location(loc("auto")))
            add(Row.Location(loc("warp")))
            // Slot: WARP scan / in-WARP cards go here.
            // v0.7.16 (Farham: chain card "not in the
            // options"): chain/config sat below the fold
            // in Foreign exit, pushed further down when
            // AmneziaWG joined Recommended — on the phone
            // he could not find/select them here at all.
            // They are primary methods: top of the list,
            // right under WARP, always visible.
            add(Row.Location(loc("chain")))
            add(Row.Location(loc("config")))
            add(Row.Location(loc("amneziawg")))
            // WARP x2 sits with the WARP family, not under
            // Foreign exit: its exit may stay Iran (the
            // card says so), so the group header must not
            // promise a foreign exit for it.
            add(Row.Location(loc("warp2")))
            add(Row.Header(R.string.loc_group_foreign))
            add(Row.Location(loc("foreign")))
            add(Row.Location(loc("vpngate")))
            add(Row.Location(loc("vpnbook")))
            add(Row.Location(loc("tor")))
            add(Row.Location(loc("psiphon")))
            add(Row.Header(R.string.loc_group_light))
            // Slot: ByeDPI strategy picker hangs off this card.
            add(Row.ByeDpi)
            add(Row.DnsOnly)
        }

        class HeaderHolder(view: View) : RecyclerView.ViewHolder(view) {
            val title: TextView = view.findViewById(R.id.loc_header)
            val count: TextView =
                view.findViewById(R.id.loc_header_count)
        }

        class Holder(view: View) : RecyclerView.ViewHolder(view) {
            val icon: android.widget.ImageView = view.findViewById(R.id.loc_icon)
            val name: TextView = view.findViewById(R.id.loc_name)
            val desc: TextView = view.findViewById(R.id.loc_desc)
            val status: TextView = view.findViewById(R.id.loc_status)
            val check: android.widget.ImageView = view.findViewById(R.id.loc_check)
            val chevron: android.widget.ImageView =
                view.findViewById(R.id.loc_chevron)
            val badge: TextView = view.findViewById(R.id.loc_badge)
        }

        override fun getItemViewType(position: Int): Int =
            if (rows[position] is Row.Header) 0 else 1

        override fun onCreateViewHolder(
            parent: ViewGroup,
            viewType: Int,
        ): RecyclerView.ViewHolder {
            val inflater = LayoutInflater.from(parent.context)
            return if (viewType == 0) {
                HeaderHolder(
                    inflater.inflate(
                        R.layout.item_location_header, parent, false,
                    ),
                )
            } else {
                Holder(
                    inflater.inflate(R.layout.item_location, parent, false),
                )
            }
        }

        override fun getItemCount(): Int = rows.size

        override fun onBindViewHolder(
            holder: RecyclerView.ViewHolder,
            position: Int,
        ) {
            when (val row = rows[position]) {
                is Row.Header -> {
                    val header = holder as HeaderHolder
                    header.title.setText(row.titleRes)
                    // Methods in this group (until next header).
                    // Localized digits: raw Int showed Latin
                    // digits inside the Persian UI.
                    val locale = try {
                        holder.itemView.context.resources
                            .configuration.locales[0]
                    } catch (_: Throwable) {
                        Locale.getDefault()
                    }
                    header.count.text = java.text.NumberFormat
                        .getIntegerInstance(locale)
                        .format(
                            rows.drop(position + 1)
                                .takeWhile { it !is Row.Header }
                                .size,
                        )
                }
                is Row.Location -> bindLocation(holder as Holder, row.location)
                Row.ByeDpi -> bindByeDpi(holder as Holder)
                Row.DnsOnly -> bindDnsOnly(holder as Holder)
            }
        }

        /** One TalkBack stop per card: name + desc + status +
         *  badge/selected (children are hidden in the layout). */
        private fun describeCard(holder: Holder, selected: Boolean) {
            val ctx = holder.itemView.context
            holder.itemView.contentDescription = listOfNotNull(
                holder.name.text?.toString(),
                holder.desc.text?.toString()
                    ?.takeIf { it.isNotBlank() },
                holder.status.text?.toString()?.takeIf {
                    holder.status.visibility == View.VISIBLE &&
                        it.isNotBlank()
                },
                holder.badge.text?.toString()?.takeIf {
                    holder.badge.visibility == View.VISIBLE &&
                        it.isNotBlank()
                },
                if (selected) {
                    ctx.getString(R.string.probe_winner)
                } else {
                    null
                },
            ).joinToString(". ")
        }

        private fun paintStatus(
            holder: Holder,
            status: MethodStatus,
            onSelectedFill: Boolean,
        ) {
            holder.status.text = status.text
            holder.status.visibility = View.VISIBLE
            // Selected card fill is surface_variant — the
            // same fill as bg_badge, so the pill vanished
            // into the card. Surface pill there.
            holder.status.setBackgroundResource(
                if (onSelectedFill) {
                    R.drawable.bg_status_pill
                } else {
                    R.drawable.bg_badge
                },
            )
            holder.status.setTextColor(
                ContextCompat.getColor(
                    holder.itemView.context,
                    when (status.tone) {
                        StatusTone.SUCCESS -> R.color.ww_green
                        StatusTone.FAILURE -> R.color.ww_red
                        StatusTone.NEUTRAL -> R.color.ww_text_dim
                    },
                ),
            )
        }

        private fun bindLocation(holder: Holder, location: VpnLocation) {
            holder.icon.setImageResource(location.iconRes)
            // Non-arm64 honesty (core audit P1): Chain/
            // Config/Tor/WARP cards dim with the
            // core-missing subtitle when their binary did
            // not ship for this ABI.
            val coreAvailable = coreAvailableFor(
                holder.itemView.context, location.kind,
            )
            val available = location.available && coreAvailable
            // Effective selection only: a stored but
            // unavailable method (Psiphon / missing core)
            // must not wear the selected fill + bold while
            // Connect falls back to Auto.
            val selected = available &&
                location.id == Prefs.selectedLocationId
            holder.itemView.setBackgroundResource(
                if (selected) R.drawable.bg_card_selected
                else R.drawable.bg_card_clickable
            )
            holder.name.setText(location.nameRes)
            // Selection is check + stroke + bold, never
            // color alone (the card comment promised bold).
            // Keep the Vazirmatn family (null dropped it).
            holder.name.setTypeface(
                holder.name.typeface,
                if (selected) Typeface.BOLD else Typeface.NORMAL,
            )
            if (!coreAvailable) {
                holder.desc.setText(R.string.error_core_missing)
            } else if (location.kind == LocationKind.CHAIN ||
                location.kind == LocationKind.CONFIG
            ) {
                val picked = if (location.kind == LocationKind.CHAIN) {
                    Prefs.chainCountry
                } else {
                    Prefs.configCountry
                }
                val ctx = holder.itemView.context
                // Country named here; changing it is the
                // location badge's job, not the card tap's,
                // so no tap-to-change hint on the card.
                holder.desc.text = ctx.getString(location.descRes) +
                    " • " + if (picked == null) {
                        ctx.getString(R.string.home_country_auto_hint)
                    } else {
                        "${VpnGateCountry.flagEmoji(picked)} " +
                            app.wallweb.vpn.CountryNames
                                .shortName(
                                    picked,
                                    ctx.resources.configuration.locales[0],
                                )
                    }
            } else {
                holder.desc.setText(location.descRes)
            }
            if (available) {
                val ids = Candidates.forSelection(
                    location.kind, Prefs.warpModeEnum,
                ).map { it.id }
                paintStatus(holder, statusFor(ids), selected)
            } else if (location.kind == LocationKind.PSIPHON) {
                // Awaiting-permission pill in the status slot
                // every other card uses: as an end badge it
                // squeezed the desc column and wrapped into
                // a two-line blob at phone width.
                holder.status.setText(R.string.protocols_soon)
                holder.status.visibility = View.VISIBLE
                holder.status.setBackgroundResource(
                    R.drawable.bg_configs_count_pill,
                )
                holder.status.setTextColor(
                    ContextCompat.getColor(
                        holder.itemView.context, R.color.ww_orange,
                    ),
                )
            } else {
                holder.status.visibility = View.GONE
            }
            // End state: check when selected; chevron when
            // selecting expands countries below. Chain/config
            // instead carry an explicit location badge: the
            // ONLY card-level entry to their country picker
            // (card tap selects only, dismissing the picker
            // must not change the protocol). Psiphon's pill
            // lives in the status slot, never the badge.
            val expandsCountries = location.kind in listOf(
                LocationKind.VPNGATE, LocationKind.TOR,
                LocationKind.VPNBOOK,
            )
            holder.check.visibility =
                if (selected && available) View.VISIBLE else View.GONE
            holder.chevron.visibility = if (
                available && expandsCountries && !selected
            ) {
                View.VISIBLE
            } else {
                View.GONE
            }
            val isCountryPicker = available &&
                (location.kind == LocationKind.CHAIN ||
                    location.kind == LocationKind.CONFIG)
            if (isCountryPicker) {
                val ctx = holder.itemView.context
                val picked = if (
                    location.kind == LocationKind.CHAIN
                ) {
                    Prefs.chainCountry
                } else {
                    Prefs.configCountry
                }
                val density =
                    ctx.resources.displayMetrics.density
                holder.badge.text = picked
                    ?: ctx.getString(R.string.loc_auto)
                holder.badge.setCompoundDrawablesRelativeWithIntrinsicBounds(
                    R.drawable.ic_location, 0, 0, 0,
                )
                holder.badge.compoundDrawablePadding =
                    (4 * density).toInt()
                holder.badge.setBackgroundResource(
                    R.drawable.bg_configs_count_pill,
                )
                holder.badge.setTextColor(
                    ContextCompat.getColor(ctx, R.color.ww_orange),
                )
                // Real touch target, not the 12sp pill the
                // layout alone would give a button.
                holder.badge.minWidth = (48 * density).toInt()
                holder.badge.minHeight = (48 * density).toInt()
                holder.badge.isClickable = true
                holder.badge.isFocusable = true
                // Separate TalkBack stop from the card: the
                // end column normally hides descendants.
                (holder.badge.parent as? View)
                    ?.importantForAccessibility =
                    View.IMPORTANT_FOR_ACCESSIBILITY_NO
                holder.badge.importantForAccessibility =
                    View.IMPORTANT_FOR_ACCESSIBILITY_YES
                holder.badge.contentDescription = ctx.getString(
                    if (location.kind == LocationKind.CHAIN) {
                        R.string.country_picker_chain_title
                    } else {
                        R.string.country_picker_config_title
                    },
                ) + ". " + if (picked == null) {
                    ctx.getString(R.string.home_country_auto_hint)
                } else {
                    app.wallweb.vpn.CountryNames.shortName(
                        picked,
                        ctx.resources.configuration.locales[0],
                    )
                }
                holder.badge.setOnClickListener {
                    onOpenCountryPicker(location)
                }
                holder.badge.visibility = View.VISIBLE
            } else {
                resetBadge(holder)
            }
            holder.icon.setBackgroundResource(
                if (available) {
                    R.drawable.bg_settings_icon_tile
                } else {
                    R.drawable.bg_protocols_icon_tile_disabled
                },
            )
            // Dim the glyph too: the muted tile alone left
            // a bright orange icon on an unavailable card.
            // Cleared on available binds (holder recycling).
            if (available) {
                holder.icon.clearColorFilter()
            } else {
                holder.icon.setColorFilter(
                    ContextCompat.getColor(
                        holder.itemView.context,
                        R.color.ww_on_disabled,
                    ),
                )
            }
            // Token dim instead of whole-row alpha
            // (v0.7.23 M13 contrast).
            holder.itemView.alpha = 1f
            holder.name.setTextColor(
                ContextCompat.getColor(
                    holder.itemView.context,
                    if (available) {
                        R.color.ww_text
                    } else {
                        R.color.ww_on_disabled
                    },
                ),
            )
            holder.desc.setTextColor(
                ContextCompat.getColor(
                    holder.itemView.context,
                    if (available) {
                        R.color.ww_text_dim
                    } else {
                        R.color.ww_on_disabled
                    },
                ),
            )
            holder.itemView.isSelected = selected && available
            describeCard(holder, selected && available)
            holder.itemView.setOnClickListener {
                if (available) {
                    onSelect(location)
                } else {
                    onUnavailable(location)
                }
            }
        }

        /** Undo the location-badge button state on a
         *  recycled holder (other rows reuse the badge as
         *  a plain on/off pill or hide it). */
        private fun resetBadge(holder: Holder) {
            holder.badge.visibility = View.GONE
            holder.badge.setOnClickListener(null)
            holder.badge.isClickable = false
            holder.badge.isFocusable = false
            holder.badge.contentDescription = null
            holder.badge.setCompoundDrawablesRelativeWithIntrinsicBounds(
                0, 0, 0, 0,
            )
            holder.badge.minWidth = 0
            holder.badge.minHeight = 0
            holder.badge.importantForAccessibility =
                View.IMPORTANT_FOR_ACCESSIBILITY_NO
            (holder.badge.parent as? View)
                ?.importantForAccessibility =
                View.IMPORTANT_FOR_ACCESSIBILITY_NO_HIDE_DESCENDANTS
        }

        private fun bindByeDpi(holder: Holder) {
            resetBadge(holder)
            holder.icon.setImageResource(R.drawable.ic_proto_byedpi)
            holder.icon.setBackgroundResource(
                R.drawable.bg_settings_icon_tile,
            )
            holder.icon.clearColorFilter()
            val enabled = Prefs.byeDpiEnabled
            holder.itemView.setBackgroundResource(
                if (enabled) R.drawable.bg_card_selected
                else R.drawable.bg_card_clickable
            )
            holder.name.setText(R.string.settings_byedpi)
            holder.name.setTypeface(
                holder.name.typeface,
                if (enabled) Typeface.BOLD else Typeface.NORMAL,
            )
            holder.desc.setText(R.string.settings_byedpi_desc)
            paintStatus(holder, statusFor(listOf("byedpi")), enabled)
            holder.check.visibility = View.GONE
            holder.chevron.visibility = View.GONE
            holder.badge.setText(
                if (enabled) {
                    R.string.protocols_on
                } else {
                    R.string.protocols_off
                },
            )
            // Off wore the same orange pill as On and read
            // as enabled; off is the quiet badge.
            holder.badge.setBackgroundResource(
                if (enabled) {
                    R.drawable.bg_configs_count_pill
                } else {
                    R.drawable.bg_badge
                },
            )
            holder.badge.setTextColor(
                ContextCompat.getColor(
                    holder.itemView.context,
                    if (enabled) {
                        R.color.ww_orange
                    } else {
                        R.color.ww_text_dim
                    },
                ),
            )
            holder.badge.visibility = View.VISIBLE
            holder.name.setTextColor(
                ContextCompat.getColor(
                    holder.itemView.context, R.color.ww_text,
                ),
            )
            holder.desc.setTextColor(
                ContextCompat.getColor(
                    holder.itemView.context, R.color.ww_text_dim,
                ),
            )
            holder.itemView.alpha = 1f
            // Recycled holders kept the previous row's
            // selected state for TalkBack.
            holder.itemView.isSelected = enabled
            describeCard(holder, false)
            holder.itemView.setOnClickListener { onToggleByeDpi() }
        }

        private fun bindDnsOnly(holder: Holder) {
            resetBadge(holder)
            holder.icon.setImageResource(R.drawable.ic_proto_dns)
            holder.icon.setBackgroundResource(
                R.drawable.bg_settings_icon_tile,
            )
            holder.icon.clearColorFilter()
            // DNS-only actually running (enabled in
            // Settings) must read as on here too, like
            // ByeDPI: selected fill + bold + On badge.
            val dnsActive = VpnState.dnsOnlyActive()
            holder.itemView.setBackgroundResource(
                if (dnsActive) R.drawable.bg_card_selected
                else R.drawable.bg_card_clickable
            )
            holder.name.setText(R.string.method_dns)
            holder.name.setTypeface(
                holder.name.typeface,
                if (dnsActive) Typeface.BOLD else Typeface.NORMAL,
            )
            holder.desc.setText(R.string.dns_only_desc)
            // Real status like every other card (the chosen
            // DNS service); a missing pill made this card
            // visibly shorter than its group neighbours.
            val dnsCtx = holder.itemView.context
            // Name the measured auto-pick too (Settings
            // parity): "Auto" alone hid which resolver
            // is actually in effect.
            holder.status.text =
                DnsServices.byId(Prefs.dnsServiceId)?.name
                    ?: DnsServices.byId(Prefs.dnsAutoPickedId)
                        ?.let { picked ->
                            dnsCtx.getString(R.string.dns_auto) +
                                " • " + picked.name
                        }
                    ?: dnsCtx.getString(R.string.dns_auto)
            holder.status.setBackgroundResource(
                if (dnsActive) {
                    R.drawable.bg_status_pill
                } else {
                    R.drawable.bg_badge
                },
            )
            holder.status.setTextColor(
                ContextCompat.getColor(
                    holder.itemView.context, R.color.ww_text_dim,
                ),
            )
            holder.status.visibility = View.VISIBLE
            holder.check.visibility = View.GONE
            if (dnsActive) {
                holder.badge.setText(R.string.protocols_on)
                holder.badge.setBackgroundResource(
                    R.drawable.bg_configs_count_pill,
                )
                holder.badge.setTextColor(
                    ContextCompat.getColor(
                        holder.itemView.context, R.color.ww_orange,
                    ),
                )
                holder.badge.visibility = View.VISIBLE
                holder.chevron.visibility = View.GONE
            } else {
                holder.badge.visibility = View.GONE
                // Tap opens Settings (DNS choice lives there).
                holder.chevron.visibility = View.VISIBLE
            }
            holder.name.setTextColor(
                ContextCompat.getColor(
                    holder.itemView.context, R.color.ww_text,
                ),
            )
            holder.desc.setTextColor(
                ContextCompat.getColor(
                    holder.itemView.context, R.color.ww_text_dim,
                ),
            )
            holder.itemView.alpha = 1f
            holder.itemView.isSelected = dnsActive
            describeCard(holder, false)
            holder.itemView.setOnClickListener { onOpenDns() }
        }
    }
}
