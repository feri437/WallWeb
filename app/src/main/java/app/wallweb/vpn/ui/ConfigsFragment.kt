package app.wallweb.vpn.ui

import android.app.Activity
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.graphics.Canvas
import android.graphics.Paint
import android.graphics.RectF
import android.graphics.Typeface
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.text.TextPaint
import android.text.TextUtils
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.widget.Button
import android.widget.CompoundButton
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.ProgressBar
import android.widget.TextView
import android.widget.Toast
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AlertDialog
import androidx.core.content.ContextCompat
import androidx.core.content.res.ResourcesCompat
import androidx.core.view.AccessibilityDelegateCompat
import androidx.core.view.ViewCompat
import androidx.core.view.accessibility.AccessibilityNodeInfoCompat
import androidx.fragment.app.Fragment
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.repeatOnLifecycle
import androidx.recyclerview.widget.LinearLayoutManager
import androidx.recyclerview.widget.RecyclerView
import app.wallweb.vpn.ConnectionState
import app.wallweb.vpn.CrashLog
import app.wallweb.vpn.DiagLog
import app.wallweb.vpn.ExitPolicy
import app.wallweb.vpn.R
import app.wallweb.vpn.VpnState
import app.wallweb.vpn.configs.CheckedConfig
import app.wallweb.vpn.configs.ConfigChecker
import app.wallweb.vpn.Prefs
import app.wallweb.vpn.configs.ConfigCatalog
import app.wallweb.vpn.configs.ConfigRanking
import app.wallweb.vpn.configs.IpInfo
import app.wallweb.vpn.configs.IpInfoLookup
import app.wallweb.vpn.vpn.WallWebVpnService
import app.wallweb.vpn.vpngate.VpnGateCountry
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * «کانفیگ‌ها» — public V2Ray configs section (Farham's explicit order
 * 2026-12-12, the one exception to free-methods-only). Fetches from
 * public sources, validates every link (parse + TCP ping), groups by
 * continent (collapsible), orange best-config hero on top,
 * country rows with ipin.io-style IP health badge, tap to connect via
 * Xray core. Public servers, unknown operators — warned in UI.
 *
 * The fragment is recreated on every tab switch, so list state, the
 * load/ping jobs and the pending-permission config live in retained
 * (companion) state: switching tabs mid-load must not start a second
 * concurrent load/batch, and filters survive the switch.
 */
class ConfigsFragment : Fragment() {

    /** Shared catalog (also feeds Methods picker + connect). */
    /** Direct + chain-held rows (v1.0.21): chain-held
     *  configs stay visible/marked, never vanished. */
    private val checked: List<CheckedConfig>
        get() = ConfigCatalog.displayItems()

    /** Age suffix for a ping measure ("" when just measured
     *  or timestamp unknown — unknown-age values are dropped
     *  at restore, so a shown value always has an age). */
    private fun pingAgeSuffix(ctx: Context, atMs: Long): String {
        if (atMs <= 0) return ""
        val minutes =
            (System.currentTimeMillis() - atMs).coerceAtLeast(0) / 60_000
        if (minutes < 10) return ""
        val age = when {
            minutes < 60 -> ctx.getString(
                R.string.method_status_age_minutes, minutes.toInt(),
            )
            minutes < 60 * 24 -> ctx.getString(
                R.string.method_status_age_hours,
                (minutes / 60).toInt(),
            )
            else -> ctx.getString(
                R.string.method_status_age_days,
                (minutes / (60 * 24)).toInt(),
            )
        }
        return " • $age"
    }

    /** Search folding: case, Arabic ي/ك/ة typed on
     *  Persian keyboards, ZWNJ, and Persian/Arabic
     *  digits all match their canonical forms, so
     *  «آلمان» / «المان» variants and «de» / «DE» hit
     *  the same rows. */
    private fun normalizeSearch(text: String): String {
        val folded = text.lowercase(java.util.Locale.ROOT)
            .replace('ي', 'ی')
            .replace('ك', 'ک')
            .replace('ة', 'ه')
            .replace('آ', 'ا')
            .replace('أ', 'ا')
            .replace('إ', 'ا')
            .replace("\u200C", "")
            .replace("\u200D", "")
        return buildString(folded.length) {
            for (ch in folded) {
                append(
                    when (ch) {
                        in '۰'..'۹' -> '0' + (ch - '۰')
                        in '٠'..'٩' -> '0' + (ch - '٠')
                        else -> ch
                    },
                )
            }
        }
    }

    // null = all, "" = unknown-country chip (v0.7.9),
    // otherwise an ISO country code.
    private var selectedCountry: String?
        get() = retainedSelectedCountry
        set(value) { retainedSelectedCountry = value }
    private var searchQuery: String
        get() = retainedSearchQuery
        set(value) { retainedSearchQuery = value }
    private var pendingConfig: CheckedConfig?
        get() = retainedPendingConfig
        set(value) { retainedPendingConfig = value }

    /** Application context captured while attached; safe after detach. */
    private var appContext: Context? = null

    private var adapter: ConfigAdapter? = null

    // Detail dialog tracked: a double-tap stacked two,
    // rotation leaked/lost it while its async lookups
    // still wrote to the dead copy.
    private var detailDialog: AlertDialog? = null
    private var lastConnectTapMs: Long = 0
    private var lastConnectKey: String? = null

    // Async render (v0.7.49, configs-tab hang): grouping,
    // ranking (Prefs JSON reads), search folding and the
    // DiffUtil pass all ran on the main thread on every
    // tab entry / publish / keystroke. They now compute
    // on Dispatchers.Default; a generation counter drops
    // stale results, and only painting touches Main.
    private var renderGen = 0
    private var renderJob: Job? = null

    // Row window (v0.7.49): the adapter only ever holds
    // the first [rowWindow] rows; scrolling near the end
    // grows it. Diff/layout cost stays bounded no matter
    // how large the catalog gets.
    private var rowWindow = ROW_WINDOW
    private var fullRows: List<ConfigRow> = emptyList()

    /** Retained list scroll applied once per view. */
    private var scrollRestored = false

    /** Chips rebuild guard: recreating ~56 chip buttons on
     *  every render (each search keystroke included) was a
     *  main-thread flood; rebuild only when counts or the
     *  selection actually change. */
    private var lastChipSignature: String? = null

    // Identity tokens so onDestroyView only clears callbacks it set.
    private var myRefresh: (() -> Unit)? = null
    private var myProgress: ((Int, Int, Boolean) -> Unit)? = null

    // Last progress report, kept so render() can show the
    // right phase line instead of overwriting progress
    // with the locating line (and vice versa) every
    // coalesced render — the two texts used to flicker.
    private var lastProgressText: String = ""
    private var lastProgressDone: Int = -1
    private var lastProgressTotal: Int = 0
    private var lastProgressPing: Boolean = false
    private var lastProgressPaintMs: Long = 0

    private val vpnPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult(),
    ) { result ->
        // Consent answered: the persisted pending config
        // has served its purpose either way (v0.7.8).
        val persistedChain = Prefs.pendingConfig()?.chain
        Prefs.clearPendingConfig()
        if (result.resultCode == Activity.RESULT_OK) {
            pendingConfig?.let {
                startConfigService(
                    it, persistedChain ?: chainEnabled(),
                )
            }
        } else {
            context?.let {
                Toast.makeText(
                    it, R.string.vpn_permission_denied, Toast.LENGTH_LONG,
                ).show()
            }
        }
        pendingConfig = null
    }

    override fun onCreateView(
        inflater: LayoutInflater, container: ViewGroup?,
        savedInstanceState: Bundle?,
    ): View = inflater.inflate(R.layout.fragment_configs, container, false)

    override fun onViewCreated(view: View, savedInstanceState: Bundle?) {
        appContext = view.context.applicationContext
        // Wide/landscape: cap the column at 640dp centered
        // instead of stretching rows edge to edge (the ping
        // pill drifted a screen away from the name).
        val widthDp = resources.configuration.screenWidthDp
        if (widthDp > 640) {
            val density = resources.displayMetrics.density
            val pad = ((widthDp - 640) / 2 + 12) * density
            view.setPadding(
                pad.toInt(), view.paddingTop,
                pad.toInt(), view.paddingBottom,
            )
        }
        // Short height (small landscape, split-screen
        // portrait): tighten the fixed header so the list
        // keeps real height. Very short portrait also drops
        // the title row — the bottom-nav label still names
        // the tab, and the warning stays.
        val heightDp = resources.configuration.screenHeightDp
        if (heightDp in 1 until 600) {
            val density = resources.displayMetrics.density
            fun dp(v: Int) = (v * density).toInt()
            fun topMargin(id: Int, v: Int) {
                val child: View? = view.findViewById(id)
                (child?.layoutParams as?
                    ViewGroup.MarginLayoutParams)?.topMargin = dp(v)
            }
            view.setPadding(
                view.paddingLeft, dp(6),
                view.paddingRight, dp(6),
            )
            val hero: View? = view.findViewById(R.id.configs_hero)
            hero?.setPadding(dp(12), dp(8), dp(12), dp(8))
            topMargin(R.id.configs_warning_toggle, 6)
            topMargin(R.id.configs_chain_row, 6)
            val portrait = resources.configuration.orientation ==
                android.content.res.Configuration.ORIENTATION_PORTRAIT
            if (portrait) {
                topMargin(R.id.configs_actions_row, 6)
                topMargin(R.id.configs_search, 6)
                if (heightDp < 560) {
                    val titleRow: View? =
                        view.findViewById(R.id.configs_title_row)
                    titleRow?.visibility = View.GONE
                    topMargin(R.id.configs_warning_toggle, 0)
                }
            } else {
                topMargin(R.id.configs_search_row, 6)
            }
        }
        // Restore a pending permission config across recreation
        // (process death keeps only the key; the item is re-found in
        // the retained list when it still exists).
        if (pendingConfig == null) {
            savedInstanceState?.getString(KEY_PENDING)?.let { key ->
                pendingConfig = checked.firstOrNull {
                    it.config.dedupeKey == key
                }
            }
        }
        // Persisted pending config (v0.7.8): process death
        // during VPN consent left only the key, and the
        // catalog is empty after death, so the restore
        // above found nothing. Re-run the restore after
        // the catalog load completes.
        restorePendingConfig()
        val list = view.findViewById<RecyclerView>(R.id.configs_list)
        list.layoutManager = LinearLayoutManager(view.context)
        // Rows are fixed-height cards; no item animations
        // on diff updates (scroll/search smoothness).
        list.setHasFixedSize(true)
        list.itemAnimator = null
        list.setItemViewCacheSize(6)
        // Retained rows paint instantly on tab return
        // when the catalog + filter are unchanged; the
        // async render below then confirms/replaces them.
        val retained = retainedRows?.takeIf {
            retainedRowsKey == rowsKey()
        }.orEmpty()
        fullRows = retained
        rowWindow = maxOf(
            ROW_WINDOW,
            minOf(retained.size, retainedListIndex + ROW_WINDOW),
        )
        val configAdapter = ConfigAdapter(
            retained.subList(0, minOf(rowWindow, retained.size)),
            ::showDetail,
            ::connect,
        ) { key ->
            // Continent collapse: retained across tab
            // switches; rows recompute async (render).
            if (!retainedCollapsedContinents.remove(key)) {
                retainedCollapsedContinents += key
            }
            render(view)
        }
        adapter = configAdapter
        list.adapter = configAdapter
        // Scroll position survives rotation / tab switch
        // like the search + country filter already do;
        // restored once per view in render(), tracked
        // here on every scroll (filter taps scroll to
        // 0, which re-zeroes the retained position).
        scrollRestored = false
        list.addOnScrollListener(
            object : RecyclerView.OnScrollListener() {
                override fun onScrolled(
                    rv: RecyclerView, dx: Int, dy: Int,
                ) {
                    val lm = rv.layoutManager
                        as? LinearLayoutManager ?: return
                    val first = lm.findFirstVisibleItemPosition()
                    if (first == RecyclerView.NO_POSITION) return
                    retainedListIndex = first
                    retainedListOffset =
                        lm.findViewByPosition(first)?.top ?: 0
                    // Grow the row window before the user
                    // reaches its end (v0.7.49).
                    val last = lm.findLastVisibleItemPosition()
                    if (dy > 0 && last >= rowWindow - 20 &&
                        rowWindow < fullRows.size
                    ) {
                        rowWindow = minOf(
                            fullRows.size, rowWindow + ROW_WINDOW,
                        )
                        adapter?.submit(
                            fullRows.subList(0, rowWindow),
                        )
                    }
                }
            },
        )
        // Sticky continent bar: the current group's header stays
        // pinned to the list top while its rows scroll under it.
        list.addItemDecoration(
            StickyContinentHeaderDecoration(view.context, configAdapter),
        )
        // Collapsed warning / sources: short bar by default, tap
        // expands the full text; state survives tab switches.
        bindExpandable(
            view, R.id.configs_warning_toggle,
            R.id.configs_warning_full, R.id.configs_warning_chevron,
            retainedWarningExpanded,
        ) { retainedWarningExpanded = it }
        // Sources footer lives inside the list as its last
        // row (ConfigRow.Footer), never a fixed bar under it.
        view.findViewById<Button>(R.id.configs_refresh)
            .setOnClickListener { load(forceFetch = true, fromUser = true) }
        view.findViewById<Button>(R.id.configs_real_ping)
            .setOnClickListener { realPingAll(view) }
        val searchBox = view.findViewById<android.widget.EditText>(
            R.id.configs_search,
        )
        searchBox.setText(searchQuery)
        searchBox.setSelection(searchQuery.length)
        // Clear (x) end drawable, only while text exists;
        // the tap zone is the last 48dp at the end side
        // (left in RTL, right in LTR).
        val searchIcon = ContextCompat.getDrawable(
            view.context, R.drawable.ic_configs_search,
        )
        val clearIcon = ContextCompat.getDrawable(
            view.context, R.drawable.ic_configs_clear,
        )?.mutate()
        fun paintSearchClear() {
            // The clear slot is reserved even while empty
            // (alpha 0) so typed text does not jump sideways
            // when the x appears.
            clearIcon?.alpha =
                if (searchBox.text.isNullOrEmpty()) 0 else 255
            searchBox.setCompoundDrawablesRelativeWithIntrinsicBounds(
                searchIcon, null, clearIcon, null,
            )
        }
        paintSearchClear()
        searchBox.setOnTouchListener { v, event ->
            val density = resources.displayMetrics.density
            val rtl = v.layoutDirection ==
                View.LAYOUT_DIRECTION_RTL
            val inClearZone = if (rtl) {
                event.x <= 48 * density
            } else {
                event.x >= v.width - 48 * density
            }
            if (event.action ==
                android.view.MotionEvent.ACTION_UP &&
                inClearZone &&
                !searchBox.text.isNullOrEmpty()
            ) {
                searchBox.setText("")
                v.performClick()
                true
            } else {
                false
            }
        }
        // The clear (x) is a compound drawable, invisible
        // to TalkBack: expose it as an accessibility
        // action on the field itself.
        ViewCompat.addAccessibilityAction(
            searchBox, getString(R.string.error_log_clear),
        ) { _, _ ->
            if (searchBox.text.isNullOrEmpty()) {
                false
            } else {
                searchBox.setText("")
                true
            }
        }
        // Filtering is live; the IME search key just
        // dismisses the keyboard instead of doing nothing.
        searchBox.setOnEditorActionListener { v, _, _ ->
            val imm = v.context.getSystemService(
                android.view.inputmethod.InputMethodManager::class.java,
            )
            imm?.hideSoftInputFromWindow(v.windowToken, 0)
            true
        }
        // Debounced filter render: a full grouping +
        // DiffUtil pass per keystroke over ~1000 rows
        // made typing stutter. Clearing stays instant.
        var searchRender: Runnable? = null
        searchBox.addTextChangedListener(
            object : android.text.TextWatcher {
                override fun beforeTextChanged(
                    s: CharSequence?, a: Int, b: Int, c: Int,
                ) {}
                override fun onTextChanged(
                    s: CharSequence?, a: Int, b: Int, c: Int,
                ) {
                    searchQuery = s?.toString().orEmpty()
                    paintSearchClear()
                    searchRender?.let {
                        searchBox.removeCallbacks(it)
                    }
                    val run = Runnable {
                        if (!isAdded || this@ConfigsFragment.view !== view) {
                            return@Runnable
                        }
                        rowWindow = ROW_WINDOW
                        // A search must never hide its hits
                        // inside a collapsed continent.
                        retainedCollapsedContinents.clear()
                        render(view)
                        // New filter = new list: start at
                        // its top, not deep in the
                        // previous scroll.
                        list.scrollToPosition(0)
                    }
                    searchRender = run
                    if (searchQuery.isEmpty()) {
                        run.run()
                    } else {
                        searchBox.postDelayed(run, 150)
                    }
                }
                override fun afterTextChanged(
                    s: android.text.Editable?,
                ) {}
            },
        )
        // No show-dead toggle: dead configs are dropped
        // from the catalog entirely (per-country cap).
        val chainBox = view.findViewById<CompoundButton>(R.id.configs_chain)
        // Two-way sync with the Methods chain/config entries
        // (v0.6.5): the toggle reflects the selected method,
        // and flipping it selects that method — previously it
        // only flipped a flag Home/Connect ignored.
        chainBox.isChecked = chainEnabled()
        paintToggleCell(
            view.findViewById(R.id.configs_chain_cell), chainBox.isChecked,
        )
        // Re-sync from the single source while visible:
        // selection can move under this tab (pending-
        // config restore connects chain/config, failover
        // records), and a toggle rendered once then
        // disagreed with Home/Protocols. Guarded so the
        // programmatic set does not re-fire the toast /
        // selectLocation below.
        var syncingChainToggle = false
        viewLifecycleOwner.lifecycleScope.launch {
            viewLifecycleOwner.repeatOnLifecycle(
                Lifecycle.State.STARTED,
            ) {
                VpnState.state.collect {
                    val want = chainEnabled()
                    if (chainBox.isChecked != want) {
                        syncingChainToggle = true
                        chainBox.isChecked = want
                        syncingChainToggle = false
                        paintToggleCell(
                            view.findViewById(
                                R.id.configs_chain_cell,
                            ),
                            want,
                        )
                    }
                }
            }
        }
        chainBox.setOnCheckedChangeListener { _, isChecked ->
            if (syncingChainToggle) {
                return@setOnCheckedChangeListener
            }
            paintToggleCell(
                view.findViewById(R.id.configs_chain_cell), isChecked,
            )
            val prevLocation = Prefs.selectedLocationId
            if (isChecked) {
                Prefs.selectLocation("chain")
            } else if (Prefs.selectedLocationId == "chain") {
                Prefs.selectLocation("config")
            }
            val ctx = requireContext()
            val label = ctx.getString(
                if (isChecked) {
                    R.string.configs_chain_on
                } else {
                    R.string.configs_chain_off
                },
            )
            // Instant switch when the live session IS a
            // config/chain session: flipping the toggle
            // re-routes it now. From another method the
            // toggle only re-points the next config
            // connect (no surprise method switch).
            val switched = prevLocation in
                listOf("chain", "config") &&
                SwitchDispatch.switchNow(ctx, label)
            if (!switched) {
                Toast.makeText(
                    ctx,
                    if (SwitchDispatch.busy() &&
                        prevLocation !in
                            listOf("chain", "config")
                    ) {
                        label + "\n" + ctx.getString(
                            R.string.applies_next_connect,
                        )
                    } else {
                        label
                    },
                    Toast.LENGTH_SHORT,
                ).show()
            }
        }
        // The whole cell is the tap target, not just the switch.
        // One TalkBack/keyboard stop (the switch, labelled);
        // the cell + its text are a duplicate unlabeled stop,
        // same pattern as the Settings switch rows.
        view.findViewById<ViewGroup>(R.id.configs_chain_cell).apply {
            setOnClickListener { chainBox.toggle() }
            importantForAccessibility =
                View.IMPORTANT_FOR_ACCESSIBILITY_NO
            isFocusable = false
            for (i in 0 until childCount) {
                val child = getChildAt(i)
                if (child !== chainBox) {
                    child.importantForAccessibility =
                        View.IMPORTANT_FOR_ACCESSIBILITY_NO_HIDE_DESCENDANTS
                }
            }
        }
        // Catalog callbacks point at the currently visible view;
        // progressive partials re-render grouping/chips live.
        // Coalesce renders (v0.7.16): progressive country
        // publishes arrive in bursts; a full chips+rows
        // rebuild per publish flooded the main thread
        // and grouping never visibly landed. At most one
        // render per 400 ms, trailing render guaranteed.
        var renderScheduled = false
        val refresh = {
            view.post {
                if (isAdded && this.view === view &&
                    !renderScheduled
                ) {
                    renderScheduled = true
                    view.postDelayed({
                        renderScheduled = false
                        if (isAdded && this.view === view) {
                            render(view)
                        }
                    }, 400)
                }
            }
            Unit
        }
        myRefresh = refresh
        ConfigCatalog.addListener(refresh)
        val statusView =
            view.findViewById<TextView>(R.id.configs_status)
        val progress = { done: Int, total: Int, isPing: Boolean ->
            // checkAll reports per config (thousands of
            // calls): posting + findViewById + setText for
            // each flooded the main thread during load.
            // Paint at most every 250 ms, plus phase
            // changes and the final count.
            val now = System.currentTimeMillis()
            val phaseChanged = isPing != lastProgressPing ||
                total != lastProgressTotal
            if (!phaseChanged && done < total &&
                now - lastProgressPaintMs < 250
            ) {
                lastProgressDone = done
                Unit
            } else {
                lastProgressPaintMs = now
                lastProgressDone = done
                lastProgressTotal = total
                lastProgressPing = isPing
                view.post {
                    if (!isAdded || this.view !== view) {
                        return@post
                    }
                    lastProgressText = getString(
                        if (isPing) {
                            R.string.configs_real_ping_running
                        } else {
                            R.string.configs_checking
                        },
                        done, total,
                    )
                    statusView.text = lastProgressText
                }
                Unit
            }
        }
        myProgress = progress
        ConfigCatalog.setProgressListener(progress)
        // Farham: auto-load ONLY the first time; afterwards the list
        // refreshes only via the Refresh button (no auto-refresh on
        // every tab entry). A retained job already running (tab
        // switch mid-load) just re-renders with its progress.
        // First render deferred a frame (v0.7.49): the
        // tab transition paints before header/chips work;
        // retained rows already show via the adapter.
        view.post {
            if (!isAdded || this.view !== view) return@post
            entryRender(view)
        }
    }

    private fun entryRender(view: View) {
        when {
            ConfigCatalog.loading || ConfigCatalog.pinging -> {
                (context?.applicationContext ?: appContext)
                    ?.let {
                        ConfigCatalog.requestFirstRealPing(it)
                    }
                render(view)
            }
            ConfigCatalog.loaded -> {
                DiagLog.log(
                    "configs tab entry reuse",
                    "total=${ConfigCatalog.checked.size} " +
                        "alive=${ConfigCatalog.counters.alive} " +
                        "no fetch",
                )
                // First grouped appearance: automatic
                // real delay once (Farham 2026-12-13).
                (context?.applicationContext ?: appContext)
                    ?.let {
                        ConfigCatalog.requestFirstRealPing(it)
                    }
                render(view)
            }
            retainedAutoLoadAttempted -> render(view)
            else -> {
                retainedAutoLoadAttempted = true
                (context?.applicationContext ?: appContext)
                    ?.let {
                        ConfigCatalog.requestFirstRealPing(it)
                    }
                load(forceFetch = false, fromUser = false)
            }
        }
    }

    override fun onDestroyView() {
        detailDialog?.dismiss()
        detailDialog = null
        renderGen++
        renderJob?.cancel()
        myRefresh?.let { ConfigCatalog.removeListener(it) }
        // Identity-guarded: a newer fragment may already
        // own the progress listener by the time this
        // view is destroyed.
        myProgress?.let { ConfigCatalog.clearProgressListener(it) }
        myRefresh = null
        myProgress = null
        adapter = null
        super.onDestroyView()
    }

    override fun onSaveInstanceState(outState: Bundle) {
        super.onSaveInstanceState(outState)
        pendingConfig?.let {
            outState.putString(KEY_PENDING, it.config.dedupeKey)
        }
    }

    /**
     * Restore a config tapped before VPN consent when the
     * process died during the consent dialog (v0.7.8).
     * Waits for the catalog load to complete, then either
     * connects (consent was granted) or re-asks consent.
     * Cleared after restore, not-found, or timeout.
     * Skipped while a live pending config exists (normal
     * consent flow — its result handler owns it).
     */
    private fun restorePendingConfig() {
        if (pendingConfig != null) return
        val persisted = Prefs.pendingConfig() ?: return
        val ageMs = System.currentTimeMillis() - persisted.atMs
        if (ageMs !in 0..PENDING_TIMEOUT_MS) {
            Prefs.clearPendingConfig()
            return
        }
        if (retainedRestoreKey == persisted.configKey) return
        retainedRestoreKey = persisted.configKey
        // Intent epoch at capture (v0.7.9): the catalog wait
        // below can take minutes; if the user connects or
        // stops anything meanwhile, their newer intent wins
        // and this restore must not auto-connect over it —
        // even if state is DISCONNECTED again by then
        // (connect-then-stop), which the state check alone
        // cannot see.
        val intentEpochAtCapture = VpnState.intentEpoch
        lifecycleScope.launch {
            try {
                val app = appContext ?: return@launch
                val item = withContext(Dispatchers.IO) {
                    ConfigCatalog.ensureLoadedBlocking(
                        app,
                        System.currentTimeMillis() + 180_000,
                    ).firstOrNull {
                        it.config.dedupeKey == persisted.configKey
                    }
                }
                if (!isAdded) return@launch
                // Re-checks after the catalog wait (v0.7.9):
                // intent moved, the 10 min consent window
                // expired DURING the wait, or a different
                // pending config replaced ours — abort.
                // Only clear when it is still our pending
                // entry; never clear a newer tap's.
                val stillOurs =
                    Prefs.pendingConfig()?.configKey ==
                        persisted.configKey
                val ageAfterWaitMs =
                    System.currentTimeMillis() - persisted.atMs
                if (VpnState.intentEpoch != intentEpochAtCapture ||
                    ageAfterWaitMs !in 0..PENDING_TIMEOUT_MS ||
                    !stillOurs
                ) {
                    if (stillOurs) Prefs.clearPendingConfig()
                    return@launch
                }
                if (item == null) {
                    // Config rotated out of the catalog:
                    // honest dead end, clear and stop.
                    Prefs.clearPendingConfig()
                    return@launch
                }
                if (VpnState.state.value !=
                    ConnectionState.DISCONNECTED
                ) {
                    Prefs.clearPendingConfig()
                    return@launch
                }
                val ctx = context ?: return@launch
                val prepareIntent = try {
                    VpnService.prepare(ctx)
                } catch (_: Throwable) {
                    null
                }
                if (prepareIntent == null) {
                    Prefs.clearPendingConfig()
                    startConfigService(item, persisted.chain)
                } else {
                    // Consent never completed: ask again,
                    // keeping the persisted pending config
                    // for another death during the dialog.
                    pendingConfig = item
                    Prefs.savePendingConfig(
                        item.config.dedupeKey, persisted.chain,
                    )
                    vpnPermissionLauncher.launch(prepareIntent)
                }
            } catch (e: CancellationException) {
                throw e
            } catch (t: Throwable) {
                CrashLog.record("restorePendingConfig", t)
            } finally {
                if (retainedRestoreKey == persisted.configKey) {
                    retainedRestoreKey = null
                }
            }
        }
    }

    /** TalkBack role for clickable rows that are not Buttons. */
    private fun markAsButton(target: View) {
        ViewCompat.setAccessibilityDelegate(
            target,
            object : AccessibilityDelegateCompat() {
                override fun onInitializeAccessibilityNodeInfo(
                    host: View, info: AccessibilityNodeInfoCompat,
                ) {
                    super.onInitializeAccessibilityNodeInfo(host, info)
                    info.className = Button::class.java.name
                }
            },
        )
    }

    /** One TalkBack stop per clickable row: the row carries
     *  the summary, descendants leave the a11y tree. */
    private fun summarizeRow(row: ViewGroup, summary: String) {
        row.contentDescription = summary
        for (i in 0 until row.childCount) {
            row.getChildAt(i).importantForAccessibility =
                View.IMPORTANT_FOR_ACCESSIBILITY_NO_HIDE_DESCENDANTS
        }
    }

    private fun collectTexts(root: View): List<String> {
        val out = mutableListOf<String>()
        fun walk(v: View) {
            if (v is TextView) {
                v.text?.toString()?.takeIf { it.isNotBlank() }
                    ?.let { out += it }
            }
            if (v is ViewGroup) {
                for (i in 0 until v.childCount) walk(v.getChildAt(i))
            }
        }
        walk(root)
        return out
    }

    /** Collapsed section: tap the bar to show/hide the full text,
     *  chevron flips; the choice is retained across tab switches. */
    private fun bindExpandable(
        view: View, toggleId: Int, bodyId: Int, chevronId: Int,
        initiallyExpanded: Boolean, onChange: (Boolean) -> Unit,
    ) {
        val body = view.findViewById<View>(bodyId)
        val chevron = view.findViewById<ImageView>(chevronId)
        val toggle = view.findViewById<ViewGroup>(toggleId)
        var expanded = initiallyExpanded
        fun apply() {
            body.visibility = if (expanded) View.VISIBLE else View.GONE
            chevron.rotation = if (expanded) 180f else 0f
            ViewCompat.setStateDescription(
                toggle,
                getString(
                    if (expanded) {
                        R.string.a11y_expanded
                    } else {
                        R.string.a11y_collapsed
                    },
                ),
            )
        }
        summarizeRow(toggle, collectTexts(toggle).joinToString(". "))
        markAsButton(toggle)
        apply()
        toggle.setOnClickListener {
            expanded = !expanded
            apply()
            onChange(expanded)
        }
    }

    /** Toggle cell background follows its switch (tonal + orange
     *  stroke when on, same selected language as the chips). */
    private fun paintToggleCell(cell: View, on: Boolean) {
        cell.setBackgroundResource(
            if (on) {
                R.drawable.bg_configs_toggle_cell_on
            } else {
                R.drawable.bg_configs_toggle_cell
            },
        )
    }

    private fun load(forceFetch: Boolean, fromUser: Boolean) {
        val app = context?.applicationContext ?: appContext ?: return
        val started = ConfigCatalog.load(app, forceFetch)
        if (!started && fromUser) {
            Toast.makeText(app, R.string.configs_busy, Toast.LENGTH_SHORT)
                .show()
        }
        view?.let { render(it) }
    }

    /**
     * v2rayNG-style real ping for every alive config (Farham
     * order) via the shared catalog, so the Methods picker
     * sees the same best-real-ping order.
     */
    private fun realPingAll(view: View) {
        val app = context?.applicationContext ?: appContext ?: return
        // IR-only catalog: nothing pingable (IR exits
        // are excluded from the batch), button disabled.
        // Stale-enabled race (catalog changed under the
        // tap) still answers instead of a dead tap.
        if (checked.none {
                it.alive && !it.excludedExit &&
                    !it.groupCountryCode.equals(
                        "IR", ignoreCase = true,
                    )
            }
        ) {
            Toast.makeText(
                app, R.string.configs_empty, Toast.LENGTH_SHORT,
            ).show()
            return
        }
        val started = ConfigCatalog.realPingAll(app)
        if (!started) {
            Toast.makeText(app, R.string.configs_busy, Toast.LENGTH_SHORT)
                .show()
        }
        render(view)
    }

    /** Status pill + buttons + chips: cheap paints only.
     *  The heavy rows computation is async (render). */
    private fun paintHeader(view: View) {
        if (!isAdded) return
        val status = view.findViewById<TextView>(R.id.configs_status)
        val loading = ConfigCatalog.loading
        val pinging = ConfigCatalog.pinging
        view.findViewById<Button>(R.id.configs_refresh).isEnabled =
            !loading && !pinging
        view.findViewById<Button>(R.id.configs_real_ping).isEnabled =
            !loading && !pinging &&
                checked.any {
                    it.alive && !it.excludedExit &&
                        !it.groupCountryCode.equals(
                            "IR", ignoreCase = true,
                        )
                }
        // IR rows/chips/counts stay visible (v0.7.2) so
        // the visible count is honest; only Connect is
        // excluded for them (detail dialog + connect()).
        val alive = checked.count { it.alive && !it.excludedExit }
        val countries = checked
            .filter { !it.excludedExit }
            .mapNotNull { it.groupCountryCode }
            .distinct().size
        // Vanished selection (v0.7.9): the selected country
        // rotated out of the (finished) catalog — reset to
        // All instead of an empty list under a chip that no
        // longer exists. Not during load: partials may not
        // have published that country yet.
        if (!loading && selectedCountry != null &&
            checked.none {
                (if (selectedCountry == UNKNOWN_COUNTRY) {
                        it.groupCountryCode == null
                    } else {
                        it.groupCountryCode == selectedCountry
                    })
            }
        ) {
            selectedCountry = null
        }
        if (!loading && !pinging) {
            lastProgressText = ""
            lastProgressDone = -1
            lastProgressTotal = 0
        }
        // Phase line, one owner at a time: while the
        // link check / ping batch reports progress, that
        // count is the line; once checking is done the
        // country/IP phases (no progress callback) get
        // the locating/finishing line. The old order let
        // render() and the progress callback overwrite
        // each other, flickering between the two texts.
        val checkInProgress = lastProgressTotal > 0 &&
            lastProgressDone in 0 until lastProgressTotal
        status.text = when {
            pinging && lastProgressPing &&
                lastProgressText.isNotBlank() -> lastProgressText
            pinging -> getString(
                R.string.configs_real_ping_running, 0, alive,
            )
            loading && checkInProgress &&
                lastProgressText.isNotBlank() -> lastProgressText
            loading && checked.isEmpty() ->
                getString(R.string.configs_loading)
            // Locating countries (v0.7.14): grouping in
            // progress with live counts instead of a
            // frozen "Checking N/N" over the list.
            loading && checked.isNotEmpty() &&
                checked.any {
                    it.alive && it.groupCountryCode == null
                } ->
                getString(
                    R.string.configs_locating,
                    checked.count {
                        it.alive && it.groupCountryCode != null
                    },
                    checked.count {
                        it.alive && it.groupCountryCode == null
                    },
                )
            loading -> getString(R.string.configs_finishing)
            // Counts stay in the pill; the empty-state row
            // below carries "No configs. Tap Refresh." —
            // the same sentence in both places was noise.
            checked.isEmpty() -> getString(
                R.string.configs_counter_line_capped, 0, 0,
            )
            else -> run {
                // Alive-only, like the country count beside
                // it (v0.7.9): dead/unchecked unknowns made
                // the counter line inconsistent with chips.
                val unknown = checked.count {
                    it.groupCountryCode == null
                }
                // Capped catalog holds alive rows only:
                // print the clean line. counters.dead is
                // the raw pipeline's dead count (kept for
                // diagnostics) — pairing it with the
                // capped total printed "320 configs •
                // 320 alive • 1800 dead" right after a
                // refresh, then flipped clean after the
                // next record publish.
                if (unknown == 0) {
                    getString(
                        R.string.configs_counter_line_capped,
                        checked.size, countries,
                    )
                } else {
                    getString(
                        R.string
                            .configs_counter_line_capped_unknown,
                        checked.size, countries, unknown,
                    )
                }
            } + run {
                // Age label (v0.7.23): a restored saved
                // list says how old it is instead of
                // reading as fresh.
                val savedAt = ConfigCatalog.counters.savedAtMs
                val ageH = if (savedAt > 0) {
                    (System.currentTimeMillis() - savedAt) /
                        3_600_000
                } else {
                    0
                }
                // Inline short form: the old newline + full
                // "saved … — refresh" line was a 3rd line in
                // a 2-line pill and ellipsized away (FA age
                // alone wrapped). Refresh button is right
                // above the pill; no need to repeat it.
                when {
                    ageH >= 48 -> " • " + getString(
                        R.string.configs_age_short_days,
                        (ageH / 24).toInt(),
                    )
                    ageH >= 1 -> " • " + getString(
                        R.string.configs_age_short,
                        ageH.toInt(),
                    )
                    else -> ""
                }
            }
        }
        renderChips(view)
    }

    /** Cache key for the computed rows: catalog identity
     *  + filter + footer state. A new publish replaces
     *  the catalog list, so identity changes with it. */
    private fun rowsKey(): String =
        System.identityHashCode(ConfigCatalog.checked).toString() +
            "|" + ConfigCatalog.checked.size +
            "|" + ConfigCatalog.chainHeldKeys().size +
            "|" + selectedCountry + "|" + searchQuery +
            "|" + retainedSourcesExpanded +
            "|" + retainedCollapsedContinents.sorted().joinToString(",") +
            "|" + ConfigCatalog.loading +
            // Ping labels depend on these flags:
            // without them rows stayed on TCP during
            // the auto pass / stuck on measuring.
            "|" + ConfigCatalog.pinging +
            "|" + ConfigCatalog.firstRealPingActive +
            // Learning stores rank these rows: clear-
            // memory / endpoint rotation / burnt strikes
            // recorded while this tab was away must
            // re-rank, not paint retained rows.
            "|" + Prefs.configLearningFingerprint() +
            // Pin/unpin must re-render, not paint retained
            // rows without the star/section change.
            "|" + Prefs.pinnedConfigIds().hashCode() +
            "|" + resources.configuration.locales[0].toLanguageTag()

    private fun render(view: View) {
        if (!isAdded) return
        paintHeader(view)
        val key = rowsKey()
        val cached = retainedRows?.takeIf {
            retainedRowsKey == key
        }
        if (cached != null) {
            // Tab return / unchanged publish: paint the
            // retained rows, no recomputation at all.
            fullRows = cached
            submitWindow(view)
            return
        }
        val snapshot = checked
        val selected = selectedCountry
        val queryText = searchQuery
        val sourcesExpanded = retainedSourcesExpanded
        val collapsed = retainedCollapsedContinents.toSet()
        val pinnedIds = Prefs.pinnedConfigIds().toSet()
        val loadingIn = ConfigCatalog.loading
        val ctx = appContext ?: view.context.applicationContext
        val localeIn = try {
            resources.configuration.locales[0]
        } catch (_: Throwable) {
            java.util.Locale.getDefault()
        }
        val gen = ++renderGen
        renderJob?.cancel()
        renderJob = viewLifecycleOwner.lifecycleScope.launch {
            val rows = withContext(Dispatchers.Default) {
                computeRows(
                    ctx, snapshot, selected, queryText,
                    sourcesExpanded, loadingIn, localeIn, collapsed,
                    pinnedIds,
                )
            }
            if (gen != renderGen || !isAdded ||
                this@ConfigsFragment.view !== view
            ) {
                return@launch
            }
            fullRows = rows
            retainedRows = rows
            retainedRowsKey = key
            submitWindow(view)
        }
    }

    /** Paint the current row window + scroll restore. */
    private fun submitWindow(view: View) {
        val rows = fullRows
        if (!scrollRestored && retainedListIndex >= rowWindow) {
            rowWindow = minOf(
                rows.size, retainedListIndex + ROW_WINDOW,
            ).coerceAtLeast(minOf(ROW_WINDOW, rows.size))
        }
        // Single adapter, rows swapped in place, scroll preserved.
        val list = view.findViewById<RecyclerView>(R.id.configs_list)
        val current = adapter ?: return
        val scrollState = list.layoutManager?.onSaveInstanceState()
        current.submit(rows.subList(0, minOf(rowWindow, rows.size)))
        list.invalidateItemDecorations()
        if (!scrollRestored && rows.isNotEmpty()) {
            // First render of a fresh view (rotation /
            // tab return): back to where the user was,
            // clamped if the catalog shrank meanwhile.
            scrollRestored = true
            if (retainedListIndex > 0) {
                (list.layoutManager as? LinearLayoutManager)
                    ?.scrollToPositionWithOffset(
                        retainedListIndex
                            .coerceAtMost(rows.lastIndex),
                        retainedListOffset,
                    )
            }
        } else if (scrollState != null && rows.isNotEmpty()) {
            list.layoutManager?.onRestoreInstanceState(scrollState)
        }
    }

    /** Heavy part of render (filter / group / rank /
     *  search folding; ranking reads Prefs JSON). Runs
     *  on Dispatchers.Default only (v0.7.49). */
    private fun computeRows(
        ctx: Context,
        snapshot: List<CheckedConfig>,
        selected: String?,
        queryText: String,
        sourcesExpanded: Boolean,
        loadingIn: Boolean,
        localeIn: java.util.Locale,
        collapsed: Set<String>,
        pinnedIds: Set<String>,
    ): List<ConfigRow> {
        val query = normalizeSearch(queryText.trim())
        // Country-name matches resolved ONCE per render
        // over the distinct codes: the old filter called
        // shortName (Locale display-country lookup) for
        // every row on every keystroke.
        val queryCountries: Set<String?> = if (query.isEmpty()) {
            emptySet()
        } else {
            snapshot.map { it.groupCountryCode }.distinct()
                .filter { cc ->
                    if (cc == null) {
                        normalizeSearch(
                            ctx.getString(R.string.configs_unknown_country),
                        ).contains(query) ||
                            "unknown".contains(query)
                    } else {
                        cc.lowercase().contains(query) ||
                            normalizeSearch(
                                app.wallweb.vpn.CountryNames
                                    .shortName(
                                        cc,
                                        java.util.Locale("fa"),
                                    ),
                            ).contains(query) ||
                            normalizeSearch(
                                app.wallweb.vpn.CountryNames
                                    .shortName(
                                        cc,
                                        java.util.Locale.ENGLISH,
                                    ),
                            ).contains(query)
                    }
                }.toSet()
        }
        val pinnedSnapshotKeys: Set<String> =
            if (pinnedIds.isEmpty()) {
                emptySet()
            } else {
                snapshot.filter { pinId(it) in pinnedIds }
                    .map { it.config.dedupeKey }.toSet()
            }
        val chainKeys = ConfigCatalog.chainHeldKeys()
        val visible = snapshot.filter { item ->
            // RU/CN exits never render (ExitPolicy); the
            // catalog already drops them, this is the
            // belt to that braces. Pinned rows render
            // even when temporarily dead/failed so the
            // user can retry them (audit).
            (item.alive ||
                item.config.dedupeKey in chainKeys ||
                item.config.dedupeKey in pinnedSnapshotKeys) &&
                !item.excludedExit &&
                (selected == null ||
                    (selected == UNKNOWN_COUNTRY &&
                        item.groupCountryCode == null) ||
                    item.groupCountryCode == selected) &&
                (query.isEmpty() ||
                    item.groupCountryCode in queryCountries ||
                    normalizeSearch(item.config.name)
                        .contains(query) ||
                    normalizeSearch(item.config.protocol)
                        .contains(query) ||
                    normalizeSearch(item.config.security)
                        .contains(query) ||
                    normalizeSearch(item.config.source)
                        .contains(query) ||
                    normalizeSearch(item.config.server)
                        .contains(query) ||
                    (item.ipInfo?.city?.let {
                        normalizeSearch(it).contains(query)
                    } == true))
        }
        // Group by continent (design image), countries
        // inside ordered by their best ranked config,
        // configs inside a country throughput-first.
        // Continents order by their best config too;
        // unknown/other last.
        val grouped = visible.groupBy { it.groupCountryCode }
        val rankCmp = ConfigCatalog.rankingComparator(visible)
        val rows = mutableListOf<ConfigRow>()
        // Speed % is honest relative throughput: this
        // row's fresh measured kbps as a percent of the
        // fastest fresh sample in view. Unmeasured rows
        // show "speed \u2014", never an invented percent.
        val maxThroughput = visible
            .filter {
                !it.groupCountryCode.equals("IR", ignoreCase = true)
            }
            .mapNotNull { it.freshThroughputKbps() }
            .maxOrNull()
        fun speedPct(item: CheckedConfig): Int? {
            val kbps = item.freshThroughputKbps() ?: return null
            val max = maxThroughput ?: return null
            if (max <= 0) return 0
            return (kbps * 100 / max).toInt().coerceIn(0, 100)
        }
        // Stable = proven tunnel: fresh real delay and
        // not throttled (fresh throughput, when measured,
        // at/above the usable floor). TCP-only rows are
        // never "stable".
        fun stable(item: CheckedConfig): Boolean =
            item.freshRealDelayMs() != null &&
                (item.freshThroughputKbps()?.let {
                    it >= ConfigRanking.USABLE_KBPS
                } ?: true)
        fun countryName(code: String?): String = code?.let {
            app.wallweb.vpn.CountryNames.shortName(it, localeIn)
        } ?: ctx.getString(R.string.configs_unknown_country)
        // Orange best-config hero: best ranked connectable
        // row in view (IR/RU/CN never). It also stays in
        // its continent below, like the design image.
        visible
            .filter {
                it.alive &&
                    it.config.dedupeKey !in chainKeys &&
                    !it.groupCountryCode.equals("IR", ignoreCase = true)
            }
            .minWithOrNull(rankCmp)
            ?.let { best ->
                rows += ConfigRow.Best(
                    best, countryName(best.groupCountryCode),
                    speedPct(best), stable(best),
                )
            }
        // Pinned section: the user's own picks, right
        // under the hero, same visible set (country chip
        // + search still apply) and same ranking inside.
        // They also stay in their country group below,
        // like the hero. Pins whose config is gone from
        // the catalog simply do not render — the pin
        // itself survives in Prefs for its return.
        val pinnedKeys: Set<String> = if (pinnedIds.isEmpty()) {
            emptySet()
        } else {
            visible.filter { pinId(it) in pinnedIds }
                .map { it.config.dedupeKey }.toSet()
        }
        if (pinnedKeys.isNotEmpty()) {
            val pinnedItems = visible
                .filter { it.config.dedupeKey in pinnedKeys }
                .sortedWith(rankCmp)
            val pinnedCollapsed = PINNED_KEY in collapsed
            rows += ConfigRow.Header(
                PINNED_KEY,
                ctx.getString(R.string.configs_pinned),
                pinnedItems.size, pinnedCollapsed,
            )
            if (!pinnedCollapsed) {
                rows += pinnedItems.map {
                    ConfigRow.Item(
                        it, countryName(it.groupCountryCode),
                        speedPct(it), stable(it),
                        pinned = true, inPinnedSection = true,
                        chainHeld =
                            it.config.dedupeKey in chainKeys,
                    )
                }
            }
        }
        val orderedCountries = grouped.keys.sortedWith(
            compareBy<String?> { if (it == null) 1 else 0 }
                .then { a: String?, b: String? ->
                        val bestA = grouped[a]?.minWithOrNull(rankCmp)
                        val bestB = grouped[b]?.minWithOrNull(rankCmp)
                        when {
                            bestA == null && bestB == null -> 0
                            bestA == null -> 1
                            bestB == null -> -1
                            else -> rankCmp.compare(bestA, bestB)
                        }
                    }
                .thenBy { it ?: "ZZ" },
        )
        // Country order above is global-best-first; keep
        // it inside each continent by stable partitioning.
        val byContinent = LinkedHashMap<String, MutableList<String?>>()
        for (code in orderedCountries) {
            byContinent.getOrPut(continentKey(code)) { mutableListOf() } += code
        }
        val orderedContinents = byContinent.keys.sortedWith(
            compareBy<String> { if (it == CONTINENT_OTHER) 1 else 0 }
                .then { a: String, b: String ->
                    val bestA = byContinent[a].orEmpty()
                        .flatMap { grouped[it].orEmpty() }
                        .minWithOrNull(rankCmp)
                    val bestB = byContinent[b].orEmpty()
                        .flatMap { grouped[it].orEmpty() }
                        .minWithOrNull(rankCmp)
                    when {
                        bestA == null && bestB == null -> 0
                        bestA == null -> 1
                        bestB == null -> -1
                        else -> rankCmp.compare(bestA, bestB)
                    }
                }
                .thenBy { it },
        )
        for (continent in orderedContinents) {
            val codes = byContinent[continent].orEmpty()
            val count = codes.sumOf { grouped[it].orEmpty().size }
            val isCollapsed = continent in collapsed
            rows += ConfigRow.Header(
                continent,
                ctx.getString(continentTitleRes(continent)),
                count, isCollapsed,
            )
            if (isCollapsed) continue
            for (code in codes) {
                val items = grouped[code].orEmpty().sortedWith(rankCmp)
                val name = countryName(code)
                rows += items.map {
                    ConfigRow.Item(
                        it, name, speedPct(it), stable(it),
                        pinned = it.config.dedupeKey in pinnedKeys,
                        chainHeld =
                            it.config.dedupeKey in chainKeys,
                    )
                }
            }
        }
        if (visible.isEmpty()) {
            // Empty state row in EVERY phase: a blank
            // list under the chips read as a broken/hung
            // tab — during the first load, during a ping
            // with a search that matches nothing, and
            // after a failed refresh alike.
            rows += ConfigRow.Empty(
                when {
                    loadingIn && snapshot.isEmpty() ->
                        R.string.configs_loading
                    snapshot.isEmpty() -> R.string.configs_empty
                    else -> R.string.configs_no_results
                },
            )
        }
        if (visible.isNotEmpty()) {
            rows += ConfigRow.Footer(sourcesExpanded)
        }
        return rows
    }

    /** Continent key for an ISO code (design image
     *  grouping). TR/CY sit in Europe, as in the image;
     *  unmapped/unknown codes land in Other, last. */
    private fun continentKey(code: String?): String {
        val cc = code?.uppercase() ?: return CONTINENT_OTHER
        return when (cc) {
            in EUROPE_CODES -> "europe"
            in ASIA_CODES -> "asia"
            in AMERICA_CODES -> "america"
            in AFRICA_CODES -> "africa"
            in OCEANIA_CODES -> "oceania"
            else -> CONTINENT_OTHER
        }
    }

    private fun continentTitleRes(key: String): Int = when (key) {
        "europe" -> R.string.configs_continent_europe
        "asia" -> R.string.configs_continent_asia
        "america" -> R.string.configs_continent_america
        "africa" -> R.string.configs_continent_africa
        "oceania" -> R.string.configs_continent_oceania
        else -> R.string.configs_continent_other
    }

    /** Chip highlight: selected gets the tonal pill +
     *  orange bold label, never color alone. */
    private fun paintChip(button: Button, code: String?) {
        val selected = selectedCountry == code
        button.setBackgroundResource(
            if (selected) {
                R.drawable.bg_chip_selected
            } else {
                R.drawable.bg_chip
            },
        )
        button.setTypeface(
            button.typeface,
            if (selected) {
                android.graphics.Typeface.BOLD
            } else {
                android.graphics.Typeface.NORMAL
            },
        )
        button.setTextColor(
            ContextCompat.getColor(
                button.context,
                if (selected) R.color.ww_orange else R.color.ww_text,
            ),
        )
        button.isSelected = selected
    }

    private fun renderChips(view: View) {
        val container = view.findViewById<LinearLayout>(
            R.id.configs_country_chips,
        )
        val ctx = container.context
        val countries = checked
            .filter { !it.excludedExit }
            .groupingBy { it.groupCountryCode }.eachCount()
            .entries.sortedWith(
                compareByDescending<Map.Entry<String?, Int>> {
                    it.value
                }.thenBy { it.key ?: "ZZ" },
            )
        // No countries yet (loading/empty): an "All"-only
        // strip is dead height above the list; in landscape
        // the search field takes the row instead.
        (container.parent as? View)?.visibility =
            if (countries.isEmpty()) View.GONE else View.VISIBLE
        // Signature covers counts only, not the
        // selection: tapping a chip used to rebuild all
        // ~56 chip buttons just to move the highlight.
        // Same counts = repaint the existing chips.
        val signature =
            countries.joinToString(",") { "${it.key}:${it.value}" }
        if (signature == lastChipSignature &&
            container.childCount > 0
        ) {
            for (i in 0 until container.childCount) {
                val button = container.getChildAt(i) as? Button
                    ?: continue
                val code = (button.tag as? String)
                    ?.takeIf { it != CHIP_ALL }
                paintChip(button, code)
            }
            return
        }
        lastChipSignature = signature
        // Preserve chip-row scroll across the rebuild so
        // tapping a far chip does not jump the row home;
        // a fresh view falls back to the retained scroll
        // (rotation / tab return).
        val chipScroll = container.parent as? View
        val freshChips = container.childCount == 0
        val chipScrollX = if (freshChips) {
            retainedChipScrollX
        } else {
            chipScroll?.scrollX ?: 0
        }
        // Rebuild destroys the focused chip (counts
        // change during load): remember its code so
        // keyboard/TalkBack focus lands back on it.
        val focusedTag = container.findFocus()?.tag as? String
        var selectedChip: Button? = null
        var focusedChip: Button? = null
        container.removeAllViews()
        // Lazy chips (v0.7.49): creating ~56 Buttons with
        // spans in one frame was part of the entry hang.
        // Specs are collected first; buttons are created
        // 14 per frame, first batch synchronously.
        val chipSpecs = mutableListOf<Pair<String, String?>>()
        fun chip(label: String, code: String?) {
            chipSpecs += label to code
        }
        fun createChip(label: String, code: String?) {
            val button = Button(
                ctx, null, 0, R.style.Widget_WallWeb_Button_Chip,
            ).apply {
                // Count dimmer + a step smaller than the name.
                text = android.text.SpannableString(label).apply {
                    val at = label.lastIndexOf(" · ")
                    if (at >= 0) {
                        setSpan(
                            android.text.style.ForegroundColorSpan(
                                ContextCompat.getColor(
                                    ctx, R.color.ww_text_dim,
                                ),
                            ),
                            at, label.length,
                            android.text.Spanned
                                .SPAN_EXCLUSIVE_EXCLUSIVE,
                        )
                        setSpan(
                            android.text.style.RelativeSizeSpan(0.92f),
                            at, label.length,
                            android.text.Spanned
                                .SPAN_EXCLUSIVE_EXCLUSIVE,
                        )
                    }
                }
                tag = code ?: CHIP_ALL
                isAllCaps = false
                // One line always: a long country name
                // wrapping made its chip twice as tall as
                // the row and jumped the whole strip.
                isSingleLine = true
                ellipsize = android.text.TextUtils.TruncateAt.END
                // Programmatic Button inherits the filled
                // primary style (v0.7.11 audit): orange text
                // on orange was invisible. Clear tint, use
                // container surface; selected gets primary
                // container + bold.
                // v0.7.20 audit: use designed chip drawables
                // (pressed/focused states + pill shape)
                // instead of a flat tint that killed states.
                backgroundTintList = null
                val density = resources.displayMetrics.density
                setPadding(
                    (12 * density).toInt(), 0, (12 * density).toInt(), 0,
                )
                textSize = 13f
                layoutParams = LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.WRAP_CONTENT,
                    LinearLayout.LayoutParams.WRAP_CONTENT,
                ).apply {
                    marginEnd = (8 * density).toInt()
                }
                minHeight = (48 * resources.displayMetrics.density).toInt()
                paintChip(this, code)
                setOnClickListener {
                    // Tapping the active country chip again
                    // clears the filter back to All.
                    selectedCountry =
                        if (selectedCountry == code && code != null) {
                            null
                        } else {
                            code
                        }
                    rowWindow = ROW_WINDOW
                    retainedCollapsedContinents.clear()
                    render(view)
                    // New filter = new list, from its top.
                    view.findViewById<RecyclerView>(
                        R.id.configs_list,
                    ).scrollToPosition(0)
                }
            }
            if (selectedCountry == code) selectedChip = button
            if (button.tag == focusedTag) focusedChip = button
            container.addView(button)
        }
        fun createChipBatch(from: Int) {
            // A newer rebuild superseded this one.
            if (lastChipSignature != signature ||
                !isAdded || this@ConfigsFragment.view !== view
            ) {
                return
            }
            val until = minOf(chipSpecs.size, from + 14)
            for (i in from until until) {
                createChip(chipSpecs[i].first, chipSpecs[i].second)
            }
            if (until < chipSpecs.size) {
                container.post { createChipBatch(until) }
            } else {
                focusedChip?.post { focusedChip?.requestFocus() }
                if (freshChips && selectedCountry != null &&
                    chipScrollX == 0
                ) {
                    selectedChip?.let { chip ->
                        chip.post {
                            chip.requestRectangleOnScreen(
                                android.graphics.Rect(
                                    0, 0, chip.width, chip.height,
                                ),
                                false,
                            )
                        }
                    }
                }
            }
        }
        val aliveTotal = countries.sumOf { it.value }
        chip(
            getString(R.string.configs_all_countries) +
                if (aliveTotal > 0) " · $aliveTotal" else "",
            null,
        )
        for ((code, count) in countries) {
            if (code == null) {
                // Unknown-country chip (v0.7.9): alive
                // unknowns were counted and grouped but
                // had no chip to filter by.
                chip(
                    "🌐 " + getString(
                        R.string.configs_unknown_country,
                    ) + " · $count",
                    UNKNOWN_COUNTRY,
                )
            } else {
                // Country name, not just its code: DE/NL/PL
                // mean nothing to a first-time user.
                val locale = try {
                    resources.configuration.locales[0]
                } catch (_: Throwable) {
                    java.util.Locale.getDefault()
                }
                val name = app.wallweb.vpn.CountryNames
                    .shortName(code, locale)
                chip(
                    "${VpnGateCountry.flagEmoji(code)} $name · $count",
                    code,
                )
            }
        }
        createChipBatch(0)
        // Track chip-row scroll for rotation/tab return.
        chipScroll?.setOnScrollChangeListener { _, x, _, _, _ ->
            retainedChipScrollX = x
        }
        focusedChip?.post { focusedChip.requestFocus() }
        // RTL scrollX is negative: > 0 never restored the
        // strip position in FA, it jumped home on rebuild.
        if (chipScrollX != 0) {
            chipScroll?.post { chipScroll.scrollTo(chipScrollX, 0) }
        } else if (freshChips && selectedCountry != null) {
            // Bring the retained selection on screen
            // (requestRectangleOnScreen is RTL-aware).
            selectedChip?.let { chip ->
                chip.post {
                    chip.requestRectangleOnScreen(
                        android.graphics.Rect(
                            0, 0, chip.width, chip.height,
                        ),
                        false,
                    )
                }
            }
        }
    }

    /** ipin.io-style detail card + real-delay test + connect. */
    private fun showDetail(item: CheckedConfig) {
        if (detailDialog?.isShowing == true) return
        val ctx = context ?: return
        val density = resources.displayMetrics.density
        val container = LinearLayout(ctx).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(
                (20 * density).toInt(), (12 * density).toInt(),
                (20 * density).toInt(), (8 * density).toInt(),
            )
        }
        val body = TextView(ctx).apply {
            textSize = 14f
            setLineSpacing(0f, 1.3f)
            // IP / host / ASN are copyable on long-press.
            setTextIsSelectable(true)
            setTextColor(ContextCompat.getColor(ctx, R.color.ww_text))
        }
        container.addView(body)
        val riskBar = ProgressBar(
            ctx, null, android.R.attr.progressBarStyleHorizontal,
        ).apply {
            max = 100
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                (6 * density).toInt(),
            ).apply { topMargin = (12 * density).toInt() }
        }
        // Cleanliness is already in the body text; the
        // bar alone would announce a bare percent.
        riskBar.importantForAccessibility =
            View.IMPORTANT_FOR_ACCESSIBILITY_NO
        riskBar.progressBackgroundTintList =
            android.content.res.ColorStateList.valueOf(
                ContextCompat.getColor(
                    ctx, R.color.ww_surface_variant,
                ),
            )
        container.addView(riskBar)
        val note = TextView(ctx).apply {
            text = getString(R.string.ip_risk_note)
            textSize = 12f
            setLineSpacing(0f, 1.15f)
            setTextColor(ContextCompat.getColor(ctx, R.color.ww_text_dim))
            setPadding(0, (8 * density).toInt(), 0, 0)
        }
        container.addView(note)
        // Exact health/risk lives on ipin.io (v1.0.9):
        // copy the IP and open the official site; the
        // app never substitutes another site's number.
        container.addView(Button(ctx).apply {
            text = getString(R.string.ip_check_ipin)
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT,
            ).apply { topMargin = (8 * density).toInt() }
            setOnClickListener {
                val ip = item.ipInfo?.ip
                    ?.takeIf { it.isNotBlank() }
                    ?: item.serverIp
                if (ip == null) {
                    Toast.makeText(
                        ctx, R.string.action_failed,
                        Toast.LENGTH_LONG,
                    ).show()
                    return@setOnClickListener
                }
                val clipboard = ctx.getSystemService(
                    Context.CLIPBOARD_SERVICE,
                ) as? ClipboardManager
                if (clipboard == null) {
                    Toast.makeText(
                        ctx, R.string.action_failed,
                        Toast.LENGTH_LONG,
                    ).show()
                    return@setOnClickListener
                }
                // Plain clip: sensitive clips are hidden
                // from keyboard history on MIUI, so the
                // IP could not be pasted into ipin.io.
                clipboard.setPrimaryClip(
                    android.content.ClipData.newPlainText(
                        "IP", ip,
                    ),
                )
                Toast.makeText(
                    ctx, R.string.ip_copied_for_ipin,
                    Toast.LENGTH_LONG,
                ).show()
                try {
                    ctx.startActivity(
                        Intent(
                            Intent.ACTION_VIEW,
                            Uri.parse("https://ipin.io/"),
                        ),
                    )
                } catch (t: Throwable) {
                    CrashLog.record("ipin open", t)
                    Toast.makeText(
                        ctx, R.string.action_failed,
                        Toast.LENGTH_LONG,
                    ).show()
                }
            }
        })

        // Pin toggle: keeps this config in the Pinned
        // section across refresh/restart (Prefs hash id).
        val pinButton = Button(ctx).apply {
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT,
            ).apply { topMargin = (8 * density).toInt() }
        }
        fun paintPinButton() {
            pinButton.text = getString(
                if (Prefs.isConfigPinned(pinId(item))) {
                    R.string.config_unpin
                } else {
                    R.string.config_pin
                },
            )
        }
        paintPinButton()
        pinButton.setOnClickListener {
            when (Prefs.togglePinnedConfig(pinId(item))) {
                null -> Toast.makeText(
                    ctx, R.string.config_pin_limit,
                    Toast.LENGTH_LONG,
                ).show()
                else -> {
                    paintPinButton()
                    // Star/section update behind the dialog.
                    view?.let { render(it) }
                }
            }
        }
        container.addView(pinButton)

        // Merged dialog state: the real-delay result and the full IP
        // lookup arrive independently and must not erase each other.
        var currentInfo: IpInfo? = item.ipInfo
        var currentDelay: Long? = item.realDelayMs
        var currentDelayAtMs: Long = item.realDelayAtMs

        // IR exit can never leave Iran (v0.7.2): the
        // service proof rejects an IR exit, so Connect
        // is excluded here like the picker/candidates
        // already exclude IR — with an honest label.
        // currentInfo is authoritative once the lookup
        // lands (a valid new code wins over the batch).
        fun isIrExit(): Boolean =
            (currentInfo?.countryCode ?: item.groupCountryCode)
                .equals("IR", ignoreCase = true)

        // RU/CN exit excluded (ExitPolicy): catalog
        // already filters these rows; a detail lookup
        // revealing RU/CN on an unknown row drops
        // Connect here too, with an honest label.
        fun isExcludedExit(): Boolean =
            ExitPolicy.isExcluded(
                currentInfo?.countryCode
                    ?: item.groupCountryCode,
            )

        fun renderInfo() {
            val info = currentInfo
            val flag = (info?.countryCode
                ?: item.hintCountryCode)?.let {
                VpnGateCountry.flagEmoji(it)
            } ?: "🌐"
            // No verified country yet: name the hint
            // group the row sits in, marked provisional,
            // instead of a bare "?" under a country header.
            val location = listOfNotNull(
                info?.countryName, info?.region, info?.city,
            ).joinToString(", ").ifEmpty {
                item.hintCountryCode?.let { cc ->
                    val locale = try {
                        resources.configuration.locales[0]
                    } catch (_: Throwable) {
                        java.util.Locale.getDefault()
                    }
                    app.wallweb.vpn.CountryNames
                        .shortName(cc, locale) + "?"
                } ?: "?"
            }
            body.text = buildString {
                appendLine("${item.config.name}")
                appendLine(
                    "${item.config.protocol.uppercase()} • " +
                        "${item.config.server}:${item.config.port} • " +
                        item.config.source,
                )
                appendLine("IP: ${item.serverIp ?: "?"}")
                appendLine("${ctx.getString(R.string.ip_location)}: $flag $location")
                appendLine(
                    "${ctx.getString(R.string.ip_network_range)}: " +
                        "${info?.networkRange ?: "?"}",
                )
                // One IP-type line (badge + native), not an
                // orphan "Data Center" line above it.
                appendLine(
                    "${ctx.getString(R.string.ip_type_label)}: " +
                        typeLabel(ctx, info?.typeBadge) + " • " +
                        nativeLabel(ctx, info?.nativeLabel),
                )
                appendLine(
                    "ASN: " + listOfNotNull(
                        info?.asn, info?.org,
                    ).joinToString(" ").ifEmpty { "?" },
                )
                // Cleanliness % headline (ipin-style),
                // risk label + score beside it; unknown
                // stays "?", never a fabricated percent.
                val cleanliness = info?.cleanlinessPercent
                appendLine(
                    if (cleanliness != null && info != null) {
                        ctx.getString(
                            R.string.ip_cleanliness_detail,
                            cleanliness, riskLabel(ctx, info),
                            info.riskScore,
                        )
                    } else {
                        ctx.getString(
                            R.string.ip_cleanliness_unknown,
                        ) + " • " + riskLabel(ctx, info)
                    },
                )
                currentDelay?.let { delay ->
                    appendLine(
                        ctx.getString(
                            R.string.config_real_delay_result, delay,
                        ) + pingAgeSuffix(ctx, currentDelayAtMs),
                    )
                } ?: appendLine(
                    ctx.getString(
                        R.string.config_real_delay_result_unknown,
                    ),
                )
                if (isIrExit()) {
                    appendLine(
                        ctx.getString(R.string.config_ir_no_connect),
                    )
                }
                if (isExcludedExit()) {
                    appendLine(
                        ctx.getString(
                            R.string.config_excluded_no_connect,
                        ),
                    )
                }
            }
            // Name line bold + a step larger than the
            // detail lines under it.
            val raw = body.text.toString()
            val nameEnd = raw.indexOf('\n').coerceAtLeast(0)
            body.text = android.text.SpannableString(raw).apply {
                setSpan(
                    android.text.style.StyleSpan(
                        android.graphics.Typeface.BOLD,
                    ),
                    0, nameEnd,
                    android.text.Spanned.SPAN_EXCLUSIVE_EXCLUSIVE,
                )
                setSpan(
                    android.text.style.RelativeSizeSpan(1.15f),
                    0, nameEnd,
                    android.text.Spanned.SPAN_EXCLUSIVE_EXCLUSIVE,
                )
            }
            // Bar shows cleanliness (full = clean);
            // unknown: empty neutral bar, never green.
            riskBar.progress = info?.cleanlinessPercent ?: 0
            riskBar.progressTintList = android.content.res.ColorStateList
                .valueOf(
                    ContextCompat.getColor(
                        ctx,
                        when {
                            info == null || info.riskScore < 0 ->
                                R.color.ww_text_dim
                            info.riskScore < 34 -> R.color.ww_green
                            info.riskScore <= 66 -> R.color.ww_orange
                            else -> R.color.ww_red
                        },
                    ),
                )
        }
        renderInfo()

        val dialog = AlertDialog.Builder(ctx)
            .setTitle(R.string.config_detail)
            // Scrollable: on a short/landscape screen the
            // fixed column clipped the note + bar.
            .setView(
                android.widget.ScrollView(ctx).apply {
                    addView(container)
                },
            )
            .setPositiveButton(R.string.config_connect) { _, _ ->
                if (isIrExit() || isExcludedExit()) {
                    Toast.makeText(
                        ctx,
                        if (isExcludedExit()) {
                            R.string.config_excluded_no_connect
                        } else {
                            R.string.config_ir_no_connect
                        },
                        Toast.LENGTH_LONG,
                    ).show()
                } else {
                    // Carry the lookup-merged country so
                    // connect()'s IR guard sees the same
                    // country this dialog judged by.
                    connect(item.copy(ipInfo = currentInfo ?: item.ipInfo))
                }
            }
            .setNeutralButton(R.string.config_real_delay, null)
            .setNegativeButton(R.string.probe_cancel, null)
            .create()
        detailDialog = dialog
        dialog.setOnDismissListener {
            if (detailDialog === dialog) detailDialog = null
        }
        dialog.show()
        // Dead/unsupported configs get no Connect button
        // (v0.6.6): it could only fail. IR exits likewise
        // (v0.7.2), labelled in the body above.
        fun refreshConnectButton() {
            // Both ways (v0.7.3): a lookup that clears a
            // batch IR (valid other code wins the merge)
            // must bring Connect back, not only hide it
            // when IR is revealed.
            dialog.getButton(AlertDialog.BUTTON_POSITIVE)
                .visibility = if (
                    (!item.alive &&
                        !(chainFor(item) &&
                            item.config.isUsable)) ||
                    isIrExit() || isExcludedExit()
                ) {
                    View.GONE
                } else {
                    View.VISIBLE
                }
        }
        refreshConnectButton()
        dialog.getButton(AlertDialog.BUTTON_NEUTRAL).setOnClickListener {
            val button = dialog.getButton(AlertDialog.BUTTON_NEUTRAL)
            button.isEnabled = false
            button.text = getString(R.string.config_real_delay_running)
            lifecycleScope.launch {
              try {
                val app = ctx.applicationContext
                val result = withContext(Dispatchers.IO) {
                    ConfigChecker.realDelay(app, item.config, serverIp = item.serverIp)
                }
                if (!isAdded) return@launch
                button.isEnabled = true
                button.text = getString(R.string.config_real_delay)
                when (result) {
                    is ConfigChecker.RealDelayResult.Tested -> {
                        // Record failure too (v0.7.3):
                        // recordRealDelay marks
                        // realDelayFailed on null, so the
                        // row badge/sort stop showing a
                        // stale ping as if the detail test
                        // had never run. A stale success
                        // in the body is cleared the same
                        // way.
                        currentDelay = result.delayMs
                        currentDelayAtMs = result.measuredAtMs
                        ConfigCatalog.recordRealDelay(
                            item, result.delayMs,
                            result.measuredAtMs,
                            throughputKbps =
                                result.throughputKbps,
                            throughputAtMs =
                                result.throughputAtMs,
                        )
                        renderInfo()
                        if (result.delayMs == null) {
                            Toast.makeText(
                                ctx,
                                R.string.config_real_delay_failed,
                                Toast.LENGTH_LONG,
                            ).show()
                        }
                    }
                    is ConfigChecker.RealDelayResult.Untested -> {
                        // No test ran (v0.7.6): omit —
                        // keep the previous delay/badge,
                        // never mark the config failed
                        // for a missing core/deadline cut.
                        Toast.makeText(
                            ctx,
                            R.string.config_real_delay_untested,
                            Toast.LENGTH_LONG,
                        ).show()
                    }
                }
              } catch (e: kotlinx.coroutines.CancellationException) {
                throw e
              } catch (t: Throwable) {
                CrashLog.record("config real delay", t)
                if (isAdded) {
                    Toast.makeText(
                        ctx, R.string.action_failed,
                        Toast.LENGTH_LONG,
                    ).show()
                }
              } finally {
                // Button always restored (v0.7.23 M17).
                if (isAdded) {
                    button.isEnabled = true
                    button.text =
                        getString(R.string.config_real_delay)
                }
              }
            }
        }
        // Full ipin-style lookup (network range etc.) on demand.
        val ip = item.serverIp
        if (ip != null && item.ipInfo?.networkRange == null) {
            lifecycleScope.launch {
                val app = ctx.applicationContext
                val full = withContext(Dispatchers.IO) {
                    IpInfoLookup.lookup(app, ip)
                }
                if (!isAdded || full == null) return@launch
                // Null-code lookup keeps the batch country
                // on screen too (v0.7.1), same merge the
                // catalog applies in recordIpInfo.
                currentInfo = IpInfoLookup
                    .mergeCountryFallback(currentInfo, full)
                ConfigCatalog.recordIpInfo(item, full)
                renderInfo()
                // Lookup may reveal an IR exit the batch
                // had not (v0.7.2): drop Connect then too.
                refreshConnectButton()
            }
        }
    }

    private fun typeLabel(ctx: Context, badge: String?): String = ctx.getString(
        when (badge) {
            "Tor" -> R.string.ip_type_tor
            "VPN" -> R.string.ip_type_vpn
            "Proxy" -> R.string.ip_type_proxy
            "Data Center" -> R.string.ip_type_datacenter
            "Likely Residential" ->
                R.string.ip_type_likely_residential
            "Residential" -> R.string.ip_type_residential
            "Mobile" -> R.string.ip_type_mobile
            else -> R.string.ip_type_unknown
        },
    )

    private fun nativeLabel(ctx: Context, label: String?): String = ctx.getString(
        when (label) {
            "Likely Native" -> R.string.ip_native
            "Likely Non-native" -> R.string.ip_non_native
            // Unknown must not assert non-native.
            else -> R.string.ip_native_unknown
        },
    )

    private fun riskLabel(ctx: Context, info: IpInfo?): String {
        val base = ctx.getString(
            when {
                info == null || info.riskScore < 0 ->
                    R.string.ip_risk_unknown
                info.riskScore < 34 -> R.string.ip_risk_low
                info.riskScore <= 66 -> R.string.ip_risk_medium
                else -> R.string.ip_risk_high
            },
        )
        // Exact site score: name the site beside the
        // number so it can be checked there (v1.0.7).
        val source = info?.riskSource
        return if (info != null && info.riskScore >= 0 &&
            source != null
        ) {
            "$base ($source)"
        } else {
            base
        }
    }

    /** Chain on/off as the toggle shows it: the
     *  selected location decides, the flag only
     *  breaks the tie for other locations. */
    private fun chainEnabled(): Boolean =
        Prefs.selectedLocationId == "chain"

    private fun chainFor(item: CheckedConfig): Boolean =
        chainEnabled() || item.realDelayFailed ||
            item.config.dedupeKey in ConfigCatalog.chainHeldKeys()

    private fun connect(item: CheckedConfig) {
        val ctx = context ?: return
        // IR exit excluded from connect (v0.7.2), same
        // as picker/candidates; rows stay visible.
        // RU/CN exits are filtered from the catalog
        // entirely (ExitPolicy) — guard anyway.
        if (item.excludedExit) {
            Toast.makeText(
                ctx, R.string.config_excluded_no_connect,
                Toast.LENGTH_LONG,
            ).show()
            return
        }
        if (item.groupCountryCode.equals("IR", ignoreCase = true)) {
            Toast.makeText(
                ctx, R.string.config_ir_no_connect, Toast.LENGTH_LONG,
            ).show()
            return
        }
        // Instant switch: tapping a config while
        // connected/connecting switches to it NOW (the
        // service gate cancels the old session; tapping
        // the SAME config again is deduped there).
        // Double-tap guard is keyed by config+chain: a
        // rapid tap on a DIFFERENT config is a switch,
        // not a duplicate.
        val nowMs = android.os.SystemClock.elapsedRealtime()
        val tapKey = item.config.dedupeKey + "|" + chainFor(item)
        if (tapKey == lastConnectKey &&
            nowMs - lastConnectTapMs < 700
        ) {
            return
        }
        lastConnectKey = tapKey
        lastConnectTapMs = nowMs
        try {
            val prepareIntent = VpnService.prepare(ctx)
            if (prepareIntent != null) {
                pendingConfig = item
                // Persist by key (v0.7.8) so process death
                // during the consent dialog does not lose
                // the tapped config.
                Prefs.savePendingConfig(
                    item.config.dedupeKey, chainFor(item),
                )
                vpnPermissionLauncher.launch(prepareIntent)
            } else {
                Prefs.clearPendingConfig()
                startConfigService(item, chainFor(item))
            }
        } catch (t: Throwable) {
            CrashLog.record("config VpnService.prepare", t)
            Toast.makeText(
                ctx, R.string.error_connect_failed, Toast.LENGTH_LONG,
            ).show()
        }
    }

    private fun startConfigService(
        item: CheckedConfig,
        chain: Boolean = chainEnabled(),
    ) {
        val ctx = context ?: appContext ?: return
        // Busy is fine: the service gate-switches to this
        // config instantly (identical re-tap deduped).
        // Sync the shared selection with what is about
        // to connect (inter-section audit): tapping a
        // config used to leave Home/Protocols showing
        // the previous method (e.g. Auto) and the chain
        // toggle pointing elsewhere, so the next one-tap
        // Connect silently used a different method than
        // the one just connected. The tapped config's
        // country follows into chain/config country only:
        // it must NOT rewrite the user's targetCountry
        // location pin (that pin is protocol-independent
        // and only the location picker changes it).
        Prefs.selectLocation(if (chain) "chain" else "config")
        item.groupCountryCode
            ?.uppercase()
            ?.takeIf {
                it.length == 2 && it != "IR" &&
                    !ExitPolicy.isExcluded(it)
            }
            ?.let { cc ->
                if (chain) {
                    Prefs.chainCountry = cc
                } else {
                    Prefs.configCountry = cc
                }
            }
        try {
            val intent = Intent(ctx, WallWebVpnService::class.java)
                .setAction(WallWebVpnService.ACTION_START_CONFIG)
                .putExtra(
                    WallWebVpnService.EXTRA_CONFIG_LINK, item.config.link,
                )
                .putExtra(
                    WallWebVpnService.EXTRA_CONFIG_SOURCE, item.config.source,
                )
                .putExtra(
                    WallWebVpnService.EXTRA_CONFIG_CHAIN,
                    // Caller derivation (toggle, v0.7.5) or
                    // the persisted pending chain (v0.7.8).
                    chain,
                )
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                ctx.startForegroundService(intent)
            } else {
                ctx.startService(intent)
            }
            // Home shows the connecting state, cancel and
            // disconnect; staying here left only a toast.
            (activity as? app.wallweb.vpn.MainActivity)
                ?.openHome()
        } catch (t: Throwable) {
            CrashLog.record("startForegroundService START_CONFIG", t)
            Toast.makeText(
                ctx, R.string.error_connect_failed, Toast.LENGTH_LONG,
            ).show()
        }
    }

    companion object {
        /** selectedCountry sentinel for the unknown chip. */
        private const val UNKNOWN_COUNTRY = ""

        /** Chip tag for the All chip (code = null). */
        private const val CHIP_ALL = "\u0000all"
        private const val KEY_PENDING = "pending_config_key"
        private const val PENDING_TIMEOUT_MS = 10L * 60 * 1000
        private var retainedRestoreKey: String? = null

        // Filter/pending state retained across tab switches;
        // the config list itself lives in ConfigCatalog.
        private var retainedSelectedCountry: String? = null
        // First auto-load attempted (v0.7.11 audit): an
        // empty first result must not re-auto-load on
        // every tab entry — manual refresh only after.
        private var retainedAutoLoadAttempted = false
        private var retainedWarningExpanded = false
        private var retainedSourcesExpanded = false
        private var retainedSearchQuery = ""
        private var retainedPendingConfig: CheckedConfig? = null
        private const val ROW_WINDOW = 90

        // Last computed rows + their key, retained across
        // the fragment recreation on every tab switch so
        // re-entry paints without recomputing (v0.7.49).
        private var retainedRows: List<ConfigRow>? = null
        private var retainedRowsKey: String? = null
        // Collapsed continents (design image chevron),
        // retained across tab switches like the filters.
        private val retainedCollapsedContinents =
            mutableSetOf<String>()
        private const val CONTINENT_OTHER = "other"
        private val EUROPE_CODES = (
            "AD AL AT AX BA BE BG BY CH CY CZ DE DK EE ES FI FO FR " +
                "GB GG GI GR HR HU IE IM IS IT JE LI LT LU LV MC MD " +
                "ME MK MT NL NO PL PT RO RS SE SI SK SM TR UA VA XK"
            ).split(" ").toSet()
        private val ASIA_CODES = (
            "AE AF AM AZ BD BH BN BT CN GE HK ID IL IN IQ IR JO JP " +
                "KG KH KP KR KW KZ LA LB LK MM MN MO MV MY NP OM PH " +
                "PK PS QA RU SA SG SY TH TJ TL TM TW UZ VN YE"
            ).split(" ").toSet()
        private val AMERICA_CODES = (
            "AG AI AR AW BB BL BM BO BQ BR BS BZ CA CL CO CR CU CW " +
                "DM DO EC FK GD GF GL GP GT GY HN HT JM KN KY LC MF " +
                "MQ MS MX NI PA PE PM PR PY SR SV SX TC TT US UY VC " +
                "VE VG VI"
            ).split(" ").toSet()
        private val AFRICA_CODES = (
            "AO BJ BW CD CF CG CI CM CV DJ DZ EG EH ER ET GA GH GM " +
                "GN GQ GW KE KM LR LS LY MA MG ML MR MU MW MZ NA NE " +
                "NG RE RW SC SD SH SL SN SO SS ST SZ TD TG TN TZ UG " +
                "YT ZA ZM ZW"
            ).split(" ").toSet()
        private val OCEANIA_CODES = (
            "AS AU CK FJ FM GU KI MH MP NC NF NR NU NZ PF PG PW SB " +
                "TK TO TV VU WF WS"
            ).split(" ").toSet()
        private var retainedListIndex = 0
        private var retainedListOffset = 0
        private var retainedChipScrollX = 0

        /** Header key of the pinned section; rides the
         *  continent-collapse set like any header. */
        private const val PINNED_KEY = "pinned"

        /** Pin identity: SHA-256 of the dedupeKey (which
         *  embeds credentials — Prefs stores only this
         *  hash). Same link after a refresh = same id. */
        private fun pinId(item: CheckedConfig): String =
            Prefs.pinIdFor(item.config.dedupeKey)
    }

    private sealed class ConfigRow {
        /** Orange best-config hero (first row). */
        data class Best(
            val checked: CheckedConfig,
            val countryName: String,
            val speedPct: Int?,
            val stable: Boolean,
        ) : ConfigRow()
        /** Continent header: chevron collapse + count pill. */
        data class Header(
            val key: String,
            val title: String,
            val count: Int,
            val collapsed: Boolean,
        ) : ConfigRow()
        data class Item(
            val checked: CheckedConfig,
            val countryName: String,
            val speedPct: Int?,
            val stable: Boolean,
            val pinned: Boolean = false,
            /** Copy in the pinned section (the same config
             *  also renders in its country group); part of
             *  DiffUtil identity so the two copies never
             *  match each other. */
            val inPinnedSection: Boolean = false,
            /** Chain-held reserve row: kept for the proxy
             *  chain, marked, tap connects via chain. */
            val chainHeld: Boolean = false,
        ) : ConfigRow()
        data class Footer(val expanded: Boolean) : ConfigRow()
        data class Empty(val textRes: Int) : ConfigRow()
    }

    private inner class ConfigAdapter(
        initialRows: List<ConfigRow>,
        private val onTap: (CheckedConfig) -> Unit,
        private val onConnect: (CheckedConfig) -> Unit,
        private val onToggleContinent: (String) -> Unit,
    ) : RecyclerView.Adapter<RecyclerView.ViewHolder>() {

        private var rows: List<ConfigRow> = initialRows

        private var submitGen = 0

        // Cached row views (v0.7.49): bindItem ran ~10
        // findViewById + getColor/getString lookups per
        // bind; scrolling rebinds constantly.
        inner class ItemHolder(view: View) :
            RecyclerView.ViewHolder(view) {
            val flag: TextView =
                view.findViewById(R.id.config_flag)
            val name: TextView =
                view.findViewById(R.id.config_name)
            val meta: TextView =
                view.findViewById(R.id.config_meta)
            val source: TextView =
                view.findViewById(R.id.config_source)
            val risk: TextView =
                view.findViewById(R.id.config_risk)
            val stable: TextView =
                view.findViewById(R.id.config_stable)
            val pinned: TextView =
                view.findViewById(R.id.config_pinned)
        }

        inner class BestHolder(view: View) :
            RecyclerView.ViewHolder(view) {
            val meta: TextView =
                view.findViewById(R.id.configs_best_meta)
            val connect: TextView =
                view.findViewById(R.id.configs_best_connect)
        }

        inner class HeaderHolder(view: View) :
            RecyclerView.ViewHolder(view) {
            val title: TextView =
                view.findViewById(R.id.continent_header)
            val count: TextView =
                view.findViewById(R.id.continent_header_count)
            val chevron: ImageView =
                view.findViewById(R.id.continent_chevron)
        }

        private var colorText = 0
        private var colorDim = 0
        private var colorGreen = 0
        private var colorOrange = 0
        private var colorRed = 0
        private var strUnknown = ""
        private var strDead = ""
        private var strUdp = ""
        private var strFailed = ""
        private var strMeasuring = ""
        private var strIr = ""
        private var strPinned = ""
        private var strChain = ""
        private val flagCache = mutableMapOf<String, String>()

        private fun initCaches(ctx: Context) {
            if (colorText != 0) return
            colorText = ContextCompat.getColor(ctx, R.color.ww_text)
            colorDim =
                ContextCompat.getColor(ctx, R.color.ww_text_dim)
            colorGreen =
                ContextCompat.getColor(ctx, R.color.ww_green)
            colorOrange =
                ContextCompat.getColor(ctx, R.color.ww_orange)
            colorRed = ContextCompat.getColor(ctx, R.color.ww_red)
            strUnknown =
                ctx.getString(R.string.ip_cleanliness_unknown)
            strDead = ctx.getString(R.string.config_dead)
            strUdp = ctx.getString(R.string.config_udp_real_ping)
            strFailed = ctx.getString(R.string.config_ping_failed)
            strMeasuring =
                ctx.getString(R.string.config_ping_measuring)
            strIr = ctx.getString(R.string.config_ir_no_connect)
            strPinned = ctx.getString(R.string.configs_pinned)
            strChain = ctx.getString(R.string.configs_chain_held)
        }

        private fun sameItemContents(
            a: CheckedConfig, b: CheckedConfig,
        ): Boolean = a === b ||
            (a.alive == b.alive &&
                a.tcpPingMs == b.tcpPingMs &&
                a.realDelayMs == b.realDelayMs &&
                a.realDelayAtMs == b.realDelayAtMs &&
                a.tcpPingAtMs == b.tcpPingAtMs &&
                a.realDelayFailed == b.realDelayFailed &&
                a.throughputKbps == b.throughputKbps &&
                a.ipInfo === b.ipInfo &&
                a.groupCountryCode == b.groupCountryCode &&
                a.countryCode == b.countryCode)

        fun submit(newRows: List<ConfigRow>) {
            // Async diff (v0.7.49): DiffUtil over the full
            // list ran synchronously on Main in every
            // publish/search render. First paint and small
            // lists skip it entirely; larger diffs compute
            // on Default and dispatch back on Main, with a
            // generation guard against stale results.
            val oldRows = rows
            val gen = ++submitGen
            if (oldRows.isEmpty() || newRows.size < 30) {
                rows = newRows
                notifyDataSetChanged()
                return
            }
            viewLifecycleOwner.lifecycleScope.launch {
                val diff = withContext(Dispatchers.Default) {
                    androidx.recyclerview.widget.DiffUtil
                        .calculateDiff(
                            object : androidx.recyclerview.widget
                                .DiffUtil.Callback() {
                                override fun getOldListSize() =
                                    oldRows.size
                                override fun getNewListSize() =
                                    newRows.size
                                override fun areItemsTheSame(
                                    oldPos: Int, newPos: Int,
                                ): Boolean {
                                    val old = oldRows[oldPos]
                                    val new = newRows[newPos]
                                    return when {
                                        old is ConfigRow.Header &&
                                            new is ConfigRow.Header ->
                                            old.key == new.key
                                        old is ConfigRow.Best &&
                                            new is ConfigRow.Best ->
                                            old.checked.config
                                                .dedupeKey ==
                                                new.checked.config
                                                    .dedupeKey
                                        old is ConfigRow.Item &&
                                            new is ConfigRow.Item ->
                                            old.inPinnedSection ==
                                                new.inPinnedSection &&
                                                old.checked.config
                                                    .dedupeKey ==
                                                new.checked.config
                                                    .dedupeKey
                                        old is ConfigRow.Footer &&
                                            new is ConfigRow.Footer ->
                                            true
                                        old is ConfigRow.Empty &&
                                            new is ConfigRow.Empty ->
                                            true
                                        else -> false
                                    }
                                }

                                override fun areContentsTheSame(
                                    oldPos: Int, newPos: Int,
                                ): Boolean {
                                    val old = oldRows[oldPos]
                                    val new = newRows[newPos]
                                    // Cheap field compare: data
                                    // equals walked the whole
                                    // CheckedConfig + IpInfo
                                    // graph per row pair.
                                    return when {
                                        old === new -> true
                                        old is ConfigRow.Item &&
                                            new is ConfigRow.Item ->
                                            sameItemContents(
                                                old.checked, new.checked,
                                            ) &&
                                                old.countryName ==
                                                new.countryName &&
                                                old.speedPct ==
                                                new.speedPct &&
                                                old.stable == new.stable &&
                                                old.pinned == new.pinned
                                        old is ConfigRow.Best &&
                                            new is ConfigRow.Best ->
                                            sameItemContents(
                                                old.checked, new.checked,
                                            ) &&
                                                old.countryName ==
                                                new.countryName &&
                                                old.speedPct ==
                                                new.speedPct &&
                                                old.stable == new.stable
                                        else -> old == new
                                    }
                                }
                            },
                        )
                }
                if (gen != submitGen) return@launch
                rows = newRows
                diff.dispatchUpdatesTo(this@ConfigAdapter)
            }
        }

        /** Group header governing [position] (itself or the
         *  nearest header above it), for the sticky bar. */
        fun headerAtOrBefore(position: Int): ConfigRow.Header? {
            var i = position.coerceAtMost(rows.lastIndex)
            while (i >= 0) {
                (rows[i] as? ConfigRow.Header)?.let { return it }
                i--
            }
            return null
        }

        fun isHeader(position: Int): Boolean =
            rows.getOrNull(position) is ConfigRow.Header

        override fun getItemViewType(position: Int): Int =
            when (rows[position]) {
                is ConfigRow.Header -> 0
                is ConfigRow.Item -> 1
                is ConfigRow.Footer -> 2
                is ConfigRow.Empty -> 3
                is ConfigRow.Best -> 4
            }

        override fun onCreateViewHolder(
            parent: ViewGroup, viewType: Int,
        ): RecyclerView.ViewHolder {
            val inflater = LayoutInflater.from(parent.context)
            val layoutRes = when (viewType) {
                0 -> R.layout.item_continent_header
                2 -> R.layout.item_configs_footer
                3 -> R.layout.item_configs_empty
                4 -> R.layout.item_configs_best
                else -> R.layout.item_config
            }
            val view = inflater.inflate(layoutRes, parent, false)
            initCaches(parent.context)
            return when (viewType) {
                1 -> ItemHolder(view)
                4 -> BestHolder(view)
                0 -> HeaderHolder(view)
                else -> object : RecyclerView.ViewHolder(view) {}
            }
        }

        override fun getItemCount(): Int = rows.size

        override fun onBindViewHolder(
            holder: RecyclerView.ViewHolder, position: Int,
        ) {
            when (val row = rows[position]) {
                is ConfigRow.Best ->
                    bindBest(holder as BestHolder, row)
                is ConfigRow.Header ->
                    bindHeader(holder as HeaderHolder, row)
                is ConfigRow.Item -> bindItem(holder as ItemHolder, row)
                is ConfigRow.Footer -> bindFooter(holder, row)
                is ConfigRow.Empty -> holder.itemView
                    .findViewById<TextView>(
                        R.id.configs_empty_text,
                    ).setText(row.textRes)
            }
        }

        /** Ping part of the meta line: real delay is
         *  "ping", TCP stays labelled TCP (never green,
         *  never called ping), failed/UDP/dead honest. */
        private fun pingPart(
            ctx: Context, item: CheckedConfig,
            chainHeld: Boolean = false,
        ): String = when {
            chainHeld -> strChain
            item.realDelayMs != null -> ctx.getString(
                R.string.configs_meta_ping, item.realDelayMs.toInt(),
            )
            item.realDelayFailed -> strFailed
            // While the automatic real-delay pass runs,
            // unmeasured rows say measuring, not TCP:
            // TCP is not the ping Farham asked to see.
            (ConfigCatalog.pinging ||
                ConfigCatalog.firstRealPingActive) &&
                item.alive -> strMeasuring
            item.tcpPingMs != null -> ctx.getString(
                R.string.configs_meta_tcp, item.tcpPingMs.toInt(),
            )
            item.config.isUdpTransport && item.pingable -> strUdp
            else -> strDead
        }

        private fun speedPart(ctx: Context, speedPct: Int?): String =
            speedPct?.let {
                ctx.getString(R.string.configs_speed_percent, it)
            } ?: ctx.getString(R.string.configs_speed_unknown)

        /** Explicit IP-risk badge text (score + label). */
        private fun riskPart(
            ctx: Context, item: CheckedConfig,
        ): String {
            val info = item.ipInfo
            val cleanliness = info?.cleanlinessPercent
            return if (info != null && cleanliness != null) {
                ctx.getString(
                    R.string.ip_cleanliness_row,
                    cleanliness, riskLabel(ctx, info),
                    info.riskScore,
                )
            } else {
                strUnknown
            }
        }

        /** Continent header: chevron + name + count pill,
         *  tap collapses/expands (design image). */
        private fun bindHeader(
            holder: HeaderHolder, row: ConfigRow.Header,
        ) {
            val view = holder.itemView
            val ctx = view.context
            holder.title.text = row.title
            val countText = ctx.getString(
                R.string.protocols_configs_count, row.count,
            )
            holder.count.text = countText
            holder.chevron.rotation = if (row.collapsed) -90f else 0f
            holder.chevron.alpha = if (row.collapsed) 0.55f else 1f
            view.contentDescription = "${row.title}. $countText"
            markAsButton(view)
            ViewCompat.setStateDescription(
                view,
                ctx.getString(
                    if (row.collapsed) {
                        R.string.a11y_collapsed
                    } else {
                        R.string.a11y_expanded
                    },
                ),
            )
            // Header children leave the a11y tree; the
            // header itself is the one stop.
            (view as? ViewGroup)?.let { group ->
                for (i in 0 until group.childCount) {
                    group.getChildAt(i).importantForAccessibility =
                        View.IMPORTANT_FOR_ACCESSIBILITY_NO_HIDE_DESCENDANTS
                }
            }
            view.setOnClickListener { onToggleContinent(row.key) }
        }

        /** Orange best-config hero: row tap = detail,
         *  Connect pill = connect directly. */
        private fun bindBest(holder: BestHolder, row: ConfigRow.Best) {
            val view = holder.itemView
            val ctx = view.context
            val item = row.checked
            val meta = buildString {
                append(row.countryName)
                append(" \u2022 ")
                append(item.config.protocol.uppercase())
                append(" \u2022 ")
                append(pingPart(ctx, item))
                if (row.stable) {
                    append(" \u2022 ")
                    append(ctx.getString(R.string.configs_most_stable))
                }
                append(" \u2022 ")
                append(speedPart(ctx, row.speedPct))
                append(" \u2022 ")
                append(riskPart(ctx, item))
                append(pingAgeSuffix(ctx, item.realDelayAtMs))
            }
            holder.meta.text = meta
            holder.connect.setOnClickListener { onConnect(item) }
            markAsButton(holder.connect)
            view.contentDescription =
                ctx.getString(R.string.configs_best) + ". " + meta
            // One stop for the card + the Connect pill as
            // its own stop (summarizeRow would hide it).
            (view as? ViewGroup)?.let { group ->
                for (i in 0 until group.childCount) {
                    val child = group.getChildAt(i)
                    child.importantForAccessibility =
                        if (child === holder.connect) {
                            View.IMPORTANT_FOR_ACCESSIBILITY_YES
                        } else {
                            View.IMPORTANT_FOR_ACCESSIBILITY_NO_HIDE_DESCENDANTS
                        }
                }
            }
            view.setOnClickListener { onTap(item) }
        }

        private fun bindFooter(
            holder: RecyclerView.ViewHolder, row: ConfigRow.Footer,
        ) {
            val view = holder.itemView
            view.findViewById<View>(R.id.configs_sources_full)
                .visibility =
                if (row.expanded) View.VISIBLE else View.GONE
            view.findViewById<ImageView>(R.id.configs_sources_chevron)
                .rotation = if (row.expanded) 180f else 0f
            val toggle = view.findViewById<ViewGroup>(
                R.id.configs_sources_toggle,
            )
            summarizeRow(
                toggle, collectTexts(toggle).joinToString(". "),
            )
            markAsButton(toggle)
            ViewCompat.setStateDescription(
                toggle,
                getString(
                    if (row.expanded) {
                        R.string.a11y_expanded
                    } else {
                        R.string.a11y_collapsed
                    },
                ),
            )
            toggle.setOnClickListener {
                    retainedSourcesExpanded = !retainedSourcesExpanded
                    val pos = holder.bindingAdapterPosition
                    if (pos != RecyclerView.NO_POSITION) {
                        rows = rows.toMutableList().also {
                            it[pos] = ConfigRow.Footer(
                                retainedSourcesExpanded,
                            )
                        }
                        notifyItemChanged(pos)
                    }
                }
        }

        private fun bindItem(holder: ItemHolder, row: ConfigRow.Item) {
            val item = row.checked
            val view = holder.itemView
            val ctx = view.context
            // Flag follows the GROUP country (verified,
            // else name hint): a hint-grouped row used to
            // show 🌐 as if it belonged to no country.
            val flag = item.groupCountryCode?.let { code ->
                flagCache.getOrPut(code) {
                    VpnGateCountry.flagEmoji(code)
                }
            } ?: "🌐"
            holder.flag.text = flag
            // Country row (design image): country is the
            // headline; "?" marks hint-only grouping so a
            // provisional group never reads as proof.
            holder.name.text = row.countryName +
                if (item.groupCountryCode != null &&
                    item.countryCode == null
                ) {
                    "?"
                } else {
                    ""
                }
            holder.stable.visibility =
                if (row.stable) View.VISIBLE else View.GONE
            holder.pinned.visibility =
                if (row.pinned) View.VISIBLE else View.GONE
            view.setBackgroundResource(
                if (row.stable) {
                    R.drawable.bg_configs_row_stable
                } else {
                    R.drawable.bg_card_clickable
                },
            )
            // protocol \u2022 ping \u2022 speed% (design image).
            // IR label first so the single-line meta cannot
            // ellipsize the no-connect reason away.
            holder.meta.text = buildString {
                if (item.groupCountryCode
                        .equals("IR", ignoreCase = true)
                ) {
                    append(strIr)
                    append(" \u2022 ")
                }
                append(item.config.protocol.uppercase())
                if (item.config.security != "none") {
                    append(" \u2022 ${item.config.security.uppercase()}")
                } else if (
                    item.config.protocol != "ss" &&
                    item.config.protocol != "shadowsocks"
                ) {
                    // Plain/no-TLS config (1.1): mark it
                    // weak so it is never picked blind.
                    append(" \u2022 ")
                    append(
                        ctx.getString(
                            R.string.config_weak_security,
                        ),
                    )
                }
                append(" \u2022 ")
                append(pingPart(ctx, item, row.chainHeld))
                append(" \u2022 ")
                append(speedPart(ctx, row.speedPct))
                // Measure age rides at the end; a stale
                // value never reads as current.
                append(
                    pingAgeSuffix(
                        ctx,
                        if (item.realDelayMs != null) {
                            item.realDelayAtMs
                        } else {
                            item.tcpPingAtMs
                        },
                    ),
                )
            }
            // server IP/host hidden in rows; the detail
            // dialog is the heavy-on-tap place.
            // Config name + source (+ city) on the quiet
            // third line: country rows repeat per config,
            // so the config's own name stays visible.
            holder.source.text = buildString {
                append(item.config.name)
                append(" \u2022 ")
                append(item.config.source)
                val city = item.ipInfo?.city
                if (!city.isNullOrEmpty()) append(" \u2022 $city")
            }
            val riskView = holder.risk
            val info = item.ipInfo
            // Lean badge: cleanliness % + risk label, read
            // from the cached IpInfo only — rendering a
            // row never touches the network. Type badge
            // lives in the detail sheet.
            riskView.contentDescription = if (info != null) {
                val cleanliness = info.cleanlinessPercent
                if (cleanliness != null) {
                    ctx.getString(
                        R.string.ip_cleanliness_detail,
                        cleanliness, riskLabel(ctx, info),
                        info.riskScore,
                    )
                } else {
                    strUnknown
                }
            } else {
                strUnknown
            }
            if (info != null) {
                riskView.text = riskPart(ctx, item)
                riskView.setTextColor(
                    when {
                        info.riskScore < 0 -> colorDim
                        info.riskScore < 34 -> colorGreen
                        info.riskScore <= 66 -> colorOrange
                        else -> colorRed
                    },
                )
            } else {
                // Honest unknown, not a blank that looks like "clean".
                riskView.text =
                    strUnknown
                riskView.setTextColor(
                    colorDim,
                )
            }
            // No whole-row alpha (v0.7.23 M13): it
            // crushed text contrast; dead rows use the
            // dim text token instead.
            view.alpha = 1f
            holder.name.setTextColor(
                if (item.alive) colorText else colorDim,
            )
            // One TalkBack stop per row (country, meta,
            // cleanliness, name/source), not five
            // disconnected fragments.
            val summary = listOf(
                holder.name.text?.toString().orEmpty(),
                if (row.stable) {
                    holder.stable.text?.toString().orEmpty()
                } else {
                    ""
                },
                if (row.pinned) strPinned else "",
                holder.meta.text?.toString().orEmpty(),
                riskView.contentDescription?.toString().orEmpty(),
                holder.source.text?.toString().orEmpty(),
            ).filter { it.isNotBlank() }.joinToString(". ")
            (view as? ViewGroup)?.let { summarizeRow(it, summary) }
            view.setOnClickListener { onTap(item) }
        }
    }

    /**
     * Sticky continent bar: redraws the current continent
     * header (chevron + name + count pill, same look as
     * item_continent_header) pinned to the list top while
     * its rows scroll under it; the next continent header
     * pushes it up as it arrives. RTL-aware: chevron/title
     * at start, count pill at end. Opaque bg so rows never
     * show through the pinned bar.
     */
    private inner class StickyContinentHeaderDecoration(
        private val context: Context,
        private val configAdapter: ConfigAdapter,
    ) : RecyclerView.ItemDecoration() {

        private val density = context.resources.displayMetrics.density
        private val padStart = 2f * density
        private val padEnd = 2f * density
        private val chevronSize = 24f * density
        private val bgPaint = Paint().apply {
            color = ContextCompat.getColor(context, R.color.ww_bg)
        }
        private val pillPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
            color = ContextCompat.getColor(
                context, R.color.ww_surface_variant,
            )
        }
        private val chevronPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
            color = ContextCompat.getColor(context, R.color.ww_orange)
            style = Paint.Style.STROKE
            strokeWidth = 2.4f * density
            strokeCap = Paint.Cap.ROUND
            strokeJoin = Paint.Join.ROUND
        }
        private val boldTypeface: Typeface = try {
            ResourcesCompat.getFont(context, R.font.vazirmatn)
                ?.let { Typeface.create(it, Typeface.BOLD) }
                ?: Typeface.DEFAULT_BOLD
        } catch (_: Throwable) {
            Typeface.DEFAULT_BOLD
        }
        private val titlePaint = TextPaint(Paint.ANTI_ALIAS_FLAG).apply {
            color = ContextCompat.getColor(context, R.color.ww_text)
            textSize = 19f * context.resources.displayMetrics
                .scaledDensity
            typeface = boldTypeface
        }
        private val countPaint = TextPaint(Paint.ANTI_ALIAS_FLAG).apply {
            color = ContextCompat.getColor(context, R.color.ww_orange)
            textSize = 12f * context.resources.displayMetrics
                .scaledDensity
            typeface = boldTypeface
            textAlign = Paint.Align.CENTER
        }
        // Count pill text cached per count: onDraw runs
        // per scroll frame, resource formatting does not.
        // (Splitting a formatted "0" template would break
        // under FA locale digits.)
        private var cachedCount = -1
        private var cachedCountText = ""
        private fun countText(count: Int): String {
            if (count != cachedCount) {
                cachedCount = count
                cachedCountText = context.getString(
                    R.string.protocols_configs_count, count,
                )
            }
            return cachedCountText
        }
        // Bar height follows the title text metrics (min
        // 48dp, matching item_continent_header) so a large
        // font scale grows the bar instead of clipping.
        private val headerHeight = maxOf(
            48f * density,
            titlePaint.fontMetrics.let { it.descent - it.ascent } +
                12f * density,
        )
        private val pillHeight = minOf(
            headerHeight - 8f * density,
            maxOf(
                24f * density,
                countPaint.fontMetrics.let { it.descent - it.ascent } +
                    6f * density,
            ),
        )

        override fun onDrawOver(
            canvas: Canvas, parent: RecyclerView,
            state: RecyclerView.State,
        ) {
            if (parent.childCount == 0 ||
                configAdapter.itemCount == 0
            ) {
                return
            }
            // Short list (landscape / keyboard up): a pinned
            // bar would cover a third of the visible rows;
            // the in-flow headers still group the list.
            if (parent.height < 200f * density) return
            val firstChild = parent.getChildAt(0) ?: return
            val firstPos = parent.getChildAdapterPosition(firstChild)
            if (firstPos == RecyclerView.NO_POSITION) return
            val header = configAdapter.headerAtOrBefore(firstPos)
                ?: return
            // The in-flow header itself is fully visible at
            // the top: drawing the pinned copy would double it.
            if (configAdapter.isHeader(firstPos) &&
                firstChild.top >= 0
            ) {
                return
            }
            // Push-up: the next header arriving from below
            // shoves the pinned bar off the top.
            var translateY = 0f
            for (i in 0 until parent.childCount) {
                val child = parent.getChildAt(i)
                val pos = parent.getChildAdapterPosition(child)
                if (pos > firstPos &&
                    configAdapter.isHeader(pos)
                ) {
                    // +8dp: the in-flow header sits below
                    // its top margin; without it the pinned
                    // bar overlapped the arriving one.
                    val barTop = child.top + 8f * density
                    if (barTop < headerHeight) {
                        translateY = barTop - headerHeight
                    }
                    break
                }
            }
            val rtl = parent.layoutDirection ==
                View.LAYOUT_DIRECTION_RTL
            val left = parent.paddingLeft.toFloat()
            val right = (parent.width - parent.paddingRight).toFloat()
            val top = translateY
            canvas.drawRect(
                left, top, right, top + headerHeight, bgPaint,
            )
            // Count pill at the end side.
            val countText = countText(header.count)
            val countWidth = maxOf(
                40f * density,
                countPaint.measureText(countText) + 20f * density,
            )
            val pillTop = top + (headerHeight - pillHeight) / 2f
            val pillLeft = if (rtl) {
                left + padEnd
            } else {
                right - padEnd - countWidth
            }
            val pillRect = RectF(
                pillLeft, pillTop, pillLeft + countWidth,
                pillTop + pillHeight,
            )
            canvas.drawRoundRect(
                pillRect, pillHeight / 2f, pillHeight / 2f, pillPaint,
            )
            val countBaseline = pillTop + pillHeight / 2f -
                (countPaint.descent() + countPaint.ascent()) / 2f
            canvas.drawText(
                countText, pillRect.centerX(), countBaseline,
                countPaint,
            )
            // Chevron at the start side, rotated when the
            // continent is collapsed (same as in-flow).
            val chevronCx = if (rtl) {
                right - padStart - chevronSize / 2f
            } else {
                left + padStart + chevronSize / 2f
            }
            val chevronCy = top + headerHeight / 2f
            val arm = 5f * density
            canvas.save()
            if (header.collapsed) {
                canvas.rotate(-90f, chevronCx, chevronCy)
                chevronPaint.alpha = 140
            } else {
                chevronPaint.alpha = 255
            }
            val path = android.graphics.Path().apply {
                moveTo(chevronCx - arm, chevronCy - arm * 0.6f)
                lineTo(chevronCx, chevronCy + arm * 0.6f)
                lineTo(chevronCx + arm, chevronCy - arm * 0.6f)
            }
            canvas.drawPath(path, chevronPaint)
            canvas.restore()
            // Title after the chevron, ellipsized to fit.
            val titleMaxWidth = (right - left) - padStart -
                padEnd - chevronSize - 4f * density -
                countWidth - 8f * density
            val title = TextUtils.ellipsize(
                header.title, titlePaint, titleMaxWidth,
                TextUtils.TruncateAt.END,
            ).toString()
            val titleBaseline = top + headerHeight / 2f -
                (titlePaint.descent() + titlePaint.ascent()) / 2f
            if (rtl) {
                titlePaint.textAlign = Paint.Align.RIGHT
                canvas.drawText(
                    title,
                    right - padStart - chevronSize - 4f * density,
                    titleBaseline, titlePaint,
                )
            } else {
                titlePaint.textAlign = Paint.Align.LEFT
                canvas.drawText(
                    title,
                    left + padStart + chevronSize + 4f * density,
                    titleBaseline, titlePaint,
                )
            }
        }
    }
}
