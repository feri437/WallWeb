package app.wallweb.vpn.ui

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.os.Bundle
import android.view.Gravity
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.widget.Button
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.ProgressBar
import android.widget.TextView
import android.widget.Toast
import androidx.core.content.ContextCompat
import androidx.core.view.AccessibilityDelegateCompat
import androidx.core.view.ViewCompat
import androidx.core.view.accessibility.AccessibilityNodeInfoCompat
import androidx.fragment.app.Fragment
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.repeatOnLifecycle
import android.net.Uri
import app.wallweb.vpn.CountryNames
import app.wallweb.vpn.CrashLog
import app.wallweb.vpn.DiagLog
import app.wallweb.vpn.MainActivity
import app.wallweb.vpn.R
import app.wallweb.vpn.diag.DiagStep
import app.wallweb.vpn.diag.Diagnostics
import app.wallweb.vpn.diag.LeakCheck
import app.wallweb.vpn.diag.SettingsBackup
import app.wallweb.vpn.diag.SpeedTestRunner
import app.wallweb.vpn.diag.TunnelSocks
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch
import kotlinx.coroutines.Job
import kotlinx.coroutines.withContext
import java.util.Locale

/**
 * «عیب‌یابی» — step-by-step live tests with PASS/FAIL in plain words,
 * technical detail behind one tap, connection log, and copy/share of the
 * full report so Farham can send the exact cause.
 */
class DiagnosticsFragment : Fragment() {

    companion object {
        // A run outlives the view: rotation / Back-and-
        // return mid-run used to lose every step, reset
        // the button to Run, and let a second tap hit
        // the already-running guard. Steps, expanded
        // rows and the verdict live here; the visible
        // view registers for re-renders.
        private val diagScope =
            CoroutineScope(SupervisorJob() + Dispatchers.Main)
        private val retainedSteps =
            linkedMapOf<Int, DiagStep>()
        private val retainedExpanded = mutableSetOf<Int>()
        private var retainedRunning = false
        private var retainedFinished = false
        private var summaryPending = false
        private var diagListener: (() -> Unit)? = null

        // Speed/leak runs outlive the view the same way
        // diagnostics steps do (rotation mid-run).
        private var speedRunner: SpeedTestRunner? = null
        private var speedJob: Job? = null
        private var speedRunning = false
        private var speedProgressBytes = 0L
        private var speedProgressMbps = 0.0
        private var speedOutcome:
            SpeedTestRunner.Outcome? = null
        private var speedMethodRes: Int? = null
        private var leakJob: Job? = null
        private var leakRunning = false
        private var leakReport: LeakCheck.Report? = null
        private var extraListener: (() -> Unit)? = null
    }

    private var myDiagListener: (() -> Unit)? = null
    private var myExtraListener: (() -> Unit)? = null

    // One dialog at a time, dismissed with the view
    // (double-tap stacking / rotation window leak).
    private var activeDialog:
        androidx.appcompat.app.AlertDialog? = null

    private fun trackDialog(
        dialog: androidx.appcompat.app.AlertDialog,
    ): androidx.appcompat.app.AlertDialog {
        activeDialog = dialog
        dialog.setOnDismissListener {
            if (activeDialog === dialog) activeDialog = null
        }
        return dialog
    }

    override fun onDestroyView() {
        activeDialog?.dismiss()
        activeDialog = null
        if (diagListener === myDiagListener) diagListener = null
        myDiagListener = null
        if (extraListener === myExtraListener) {
            extraListener = null
        }
        myExtraListener = null
        super.onDestroyView()
    }

    override fun onCreateView(
        inflater: LayoutInflater, container: ViewGroup?, savedInstanceState: Bundle?,
    ): View = inflater.inflate(R.layout.fragment_diagnostics, container, false)

    override fun onViewCreated(view: View, savedInstanceState: Bundle?) {
        super.onViewCreated(view, savedInstanceState)
        val stepsContainer = view.findViewById<LinearLayout>(R.id.diag_steps)
        val runButton = view.findViewById<Button>(R.id.diag_run_button)
        val logText = view.findViewById<TextView>(R.id.diag_log_text)

        var logReadGeneration = 0
        var logReadInFlight = false
        fun refreshLog() {
            if (this@DiagnosticsFragment.view !== view) return
            val ctx = context ?: return
            // Code 125 (Farham: log empty): the 2 s
            // loop used to supersede every read still
            // running (generation++ each tick), so a
            // slow read NEVER painted. One read at a
            // time; its result always applies.
            if (logReadInFlight) return
            logReadInFlight = true
            val appContext = ctx.applicationContext
            val generation = ++logReadGeneration
            // File read off the main thread: entry used
            // to block the first frame on readText().
            viewLifecycleOwner.lifecycleScope.launch {
              try {
                val log = withContext(Dispatchers.IO) {
                    DiagLog.read(appContext)
                }
                if (generation == logReadGeneration &&
                    isAdded && this@DiagnosticsFragment.view === view
                ) {
                    val capped = if (log.length > 32_768) {
                        "…\n" + log.takeLast(32_768)
                    } else log
                    val shown = capped.ifBlank {
                        getString(R.string.diag_log_empty)
                    }
                    if (logText.text != shown) {
                        val scroller = view.findViewById<
                            android.widget.ScrollView>(
                            R.id.diag_log_scroll,
                        )
                        // Do not fight reading/selection:
                        // autoscroll only when already at
                        // the bottom with no selection.
                        val child = scroller?.getChildAt(0)
                        val atBottom = scroller == null ||
                            child == null ||
                            scroller.scrollY + scroller.height >=
                            child.height - 48
                        val selecting =
                            logText.selectionStart >= 0 &&
                                logText.selectionEnd >
                                logText.selectionStart
                        // Selection freeze (code 125): a
                        // selection on the blank/placeholder
                        // view discarded every refresh and
                        // the log stayed empty forever.
                        // Defer only when real log text is
                        // already showing.
                        val blankShown = logText.text.isNullOrBlank() ||
                            logText.text.toString() ==
                            getString(R.string.diag_log_empty)
                        if (!selecting || blankShown) {
                            logText.text = shown
                            if (atBottom) {
                                scroller?.post {
                                    scroller.fullScroll(
                                        View.FOCUS_DOWN,
                                    )
                                }
                            }
                        }
                    }
                }
              } catch (_: Throwable) {
                // Log read must never crash the screen;
                // next tick retries.
              } finally {
                logReadInFlight = false
              }
            }
        }
        refreshLog()
        // Live log (Farham: log section problem): new
        // lines appear while this screen is open, not
        // only on entry / diagnostics finish.
        viewLifecycleOwner.lifecycleScope.launch {
            viewLifecycleOwner.repeatOnLifecycle(
                Lifecycle.State.STARTED,
            ) {
                while (true) {
                    kotlinx.coroutines.delay(2_000)
                    if (!isAdded ||
                        this@DiagnosticsFragment.view !== view
                    ) {
                        break
                    }
                    refreshLog()
                }
            }
        }

        val backButton = view.findViewById<ImageView>(R.id.diag_back)
        // Icon-only target: announce as a button.
        ViewCompat.setAccessibilityDelegate(
            backButton,
            object : AccessibilityDelegateCompat() {
                override fun onInitializeAccessibilityNodeInfo(
                    host: View, info: AccessibilityNodeInfoCompat,
                ) {
                    super.onInitializeAccessibilityNodeInfo(host, info)
                    info.className = Button::class.java.name
                }
            },
        )
        backButton.setOnClickListener {
            backButton.isEnabled = false
            (activity as? MainActivity)
                ?.closeDiagnosticsScreen()
        }

        // Rebuild steps + button from retained state;
        // runs on entry (rotation / return mid-run
        // shows the run as it is) and on every step.
        // Rows are reused across renders: rebuilding every
        // step row on each step update was O(steps^2) view
        // creation (and dropped focus) during a run.
        val rowCache = mutableMapOf<Int, LinearLayout>()
        val renderedSteps = mutableMapOf<Int, DiagStep>()
        fun renderAll() {
            if (!isAdded || this.view !== view) return
            val focusedTitle =
                stepsContainer.findFocus()?.tag as? Int
            val steps = synchronized(retainedSteps) {
                retainedSteps.values.toList()
            }
            val liveTitles = steps.mapTo(mutableSetOf()) {
                it.titleRes
            }
            for (title in rowCache.keys.toList()) {
                if (title !in liveTitles) {
                    rowCache.remove(title)?.let {
                        stepsContainer.removeView(it)
                    }
                    renderedSteps.remove(title)
                }
            }
            steps.forEachIndexed { index, step ->
                val row = rowCache.getOrPut(step.titleRes) {
                    buildStepRow(stepsContainer, step)
                }
                if (row.parent !== stepsContainer) {
                    stepsContainer.addView(row, index)
                } else if (stepsContainer.indexOfChild(row) !=
                    index
                ) {
                    stepsContainer.removeView(row)
                    stepsContainer.addView(row, index)
                }
                if (renderedSteps[step.titleRes] != step) {
                    renderedSteps[step.titleRes] = step
                    renderStep(row, step)
                }
                if (step.titleRes == focusedTitle &&
                    stepsContainer.findFocus() == null
                ) {
                    row.requestFocus()
                }
            }
            if (runButton.isEnabled == retainedRunning) {
                runButton.isEnabled = !retainedRunning
            }
            val runLabel = getString(
                when {
                    retainedRunning -> R.string.diag_running
                    retainedFinished -> R.string.diag_run_again
                    else -> R.string.diag_run
                },
            )
            if (runButton.text != runLabel) {
                runButton.text = runLabel
            }
            if (summaryPending && !retainedRunning) {
                summaryPending = false
                refreshLog()
                // One-line verdict: scanning every step
                // to learn the outcome was the whole
                // job of this screen.
                val pass = steps.count {
                    it.status == DiagStep.Status.PASS
                }
                val fail = steps.count {
                    it.status == DiagStep.Status.FAIL
                }
                if (pass + fail > 0) {
                    Toast.makeText(
                        requireContext(),
                        getString(R.string.diag_summary, pass, fail),
                        Toast.LENGTH_LONG,
                    ).show()
                }
            }
        }
        myDiagListener = ::renderAll
        diagListener = myDiagListener
        renderAll()
        setupSpeedLeakBackup(view)

        runButton.setOnClickListener {
            if (retainedRunning) return@setOnClickListener
            retainedRunning = true
            retainedFinished = false
            summaryPending = false
            synchronized(retainedSteps) { retainedSteps.clear() }
            retainedExpanded.clear()
            renderAll()
            val appContext = view.context.applicationContext
            diagScope.launch {
                try {
                    Diagnostics.run(appContext) { step ->
                        // Steps arrive from IO; retain, then
                        // hop to main for the visible view.
                        synchronized(retainedSteps) {
                            retainedSteps[step.titleRes] = step
                        }
                        diagScope.launch { diagListener?.invoke() }
                    }
                } catch (e: CancellationException) {
                    throw e
                } catch (t: Throwable) {
                    CrashLog.record("diagnostics run", t)
                } finally {
                    retainedRunning = false
                    retainedFinished = true
                    summaryPending = true
                    diagListener?.invoke()
                }
            }
        }

        // One-tap copy/share (v1.0.18): the old
        // warning-dialog + view-scoped IO + sensitive
        // 60 KB clip + unconditional toast read as a
        // dead button on Farham's phone. Report text
        // is redacted before it leaves; the header
        // carries the warning. Copy gives instant
        // feedback, runs on diagScope (leaving the
        // screen no longer cancels it), and success
        // is verified by clipboard read-back.
        val copyButton =
            view.findViewById<Button>(R.id.diag_copy_button)
        val shareButton =
            view.findViewById<Button>(R.id.diag_share_button)
        var copyBusy = false
        copyButton.setOnClickListener {
            if (copyBusy) return@setOnClickListener
            val ctx = context ?: return@setOnClickListener
            copyBusy = true
            copyButton.isEnabled = false
            val oldLabel = copyButton.text
            copyButton.text =
                getString(R.string.diag_copying)
            val appCtx = ctx.applicationContext
            val label =
                getString(R.string.diag_report_subject)
            diagScope.launch {
                try {
                    val report = withContext(
                        Dispatchers.IO,
                    ) {
                        DiagLog.fullReport(appCtx)
                    }
                    val result = DiagLog.copyVerified(
                        ctx, label, report,
                    )
                    Toast.makeText(
                        ctx,
                        when (result) {
                            DiagLog.CopyResult.FULL ->
                                R.string.diag_report_copied
                            DiagLog.CopyResult.SHORTENED ->
                                R.string
                                    .diag_report_copied_short
                            DiagLog.CopyResult.FAILED ->
                                R.string.diag_copy_failed
                        },
                        Toast.LENGTH_LONG,
                    ).show()
                    if (result != DiagLog.CopyResult.FAILED) {
                        refreshLog()
                    }
                } catch (t: Throwable) {
                    CrashLog.record("diag copy", t)
                    // Specific toast (code 125): the
                    // generic «That did not work» told
                    // Farham nothing about what failed.
                    Toast.makeText(
                        ctx, R.string.diag_copy_failed,
                        Toast.LENGTH_LONG,
                    ).show()
                } finally {
                    copyBusy = false
                    if (this@DiagnosticsFragment.view ===
                        view
                    ) {
                        copyButton.isEnabled = true
                        copyButton.text = oldLabel
                    }
                }
            }
        }
        shareButton.setOnClickListener {
            val ctx = context ?: return@setOnClickListener
            val appCtx = ctx.applicationContext
            diagScope.launch {
                try {
                    val report = withContext(
                        Dispatchers.IO,
                    ) {
                        DiagLog.fullReport(appCtx)
                    }
                    val send = Intent(
                        Intent.ACTION_SEND,
                    ).apply {
                        type = "text/plain"
                        putExtra(
                            Intent.EXTRA_SUBJECT,
                            ctx.getString(
                                R.string
                                    .diag_report_subject,
                            ),
                        )
                        putExtra(
                            Intent.EXTRA_TEXT, report,
                        )
                    }
                    ctx.startActivity(
                        Intent.createChooser(
                            send,
                            ctx.getString(
                                R.string.diag_share_report,
                            ),
                        ),
                    )
                } catch (t: Throwable) {
                    CrashLog.record("diag share", t)
                    Toast.makeText(
                        ctx, R.string.action_failed,
                        Toast.LENGTH_LONG,
                    ).show()
                }
            }
        }
        view.findViewById<Button>(R.id.diag_clear_button).setOnClickListener {
            if (activeDialog?.isShowing == true) {
                return@setOnClickListener
            }
            val ctx = context ?: return@setOnClickListener
            trackDialog(
                androidx.appcompat.app.AlertDialog.Builder(ctx)
                .setTitle(R.string.diag_clear_logs)
                .setMessage(R.string.diag_clear_confirm)
                .setPositiveButton(R.string.diag_clear_logs) {
                    _, _ ->
                    DiagLog.clear(ctx)
                    CrashLog.clear(ctx)
                    refreshLog()
                }
                .setNegativeButton(android.R.string.cancel, null)
                .show(),
            )
        }
    }

    private fun buildStepRow(parent: LinearLayout, step: DiagStep): LinearLayout {
        val ctx = parent.context
        val density = resources.displayMetrics.density
        val row = LinearLayout(ctx).apply {
            tag = step.titleRes
            orientation = LinearLayout.VERTICAL
            setBackgroundResource(R.drawable.bg_card)
            elevation = 2f * density
            val pad = (14 * density).toInt()
            setPadding(pad, pad, pad, pad)
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT,
            ).apply { bottomMargin = (10 * density).toInt() }
        }
        val header = LinearLayout(ctx).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        val icon = ImageView(ctx).apply {
            layoutParams = LinearLayout.LayoutParams(
                (24 * density).toInt(), (24 * density).toInt()
            )
            tag = "icon"
        }
        val spinner = ProgressBar(ctx).apply {
            layoutParams = LinearLayout.LayoutParams(
                (24 * density).toInt(), (24 * density).toInt()
            )
            tag = "spinner"
        }
        val title = TextView(ctx).apply {
            text = getString(step.titleRes)
            textSize = 15f
            maxLines = 2
            ellipsize = android.text.TextUtils.TruncateAt.END
            tag = "title"
            setTypeface(typeface, android.graphics.Typeface.BOLD)
            setTextColor(ContextCompat.getColor(ctx, R.color.ww_text))
            layoutParams = LinearLayout.LayoutParams(
                0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f
            ).apply { marginStart = (10 * density).toInt() }
        }
        val detail = TextView(ctx).apply {
            textSize = 13f
            setLineSpacing(0f, 1.15f)
            setTextColor(ContextCompat.getColor(ctx, R.color.ww_text_dim))
            tag = "detail"
        }
        header.addView(icon)
        header.addView(spinner)
        header.addView(title)
        row.addView(header)
        // v0.7.20 audit: detail full-width below title,
        // not squeezed into the header row.
        detail.layoutParams = LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT,
            LinearLayout.LayoutParams.WRAP_CONTENT,
        ).apply {
            marginStart = (34 * density).toInt()
            topMargin = (4 * density).toInt()
        }
        row.addView(detail)

        val tech = TextView(ctx).apply {
            textSize = 12f
            setLineSpacing(0f, 1.2f)
            // IPs / URLs / stage names are LTR; keep them
            // readable inside the FA (RTL) screen.
            textDirection = View.TEXT_DIRECTION_LTR
            textAlignment = View.TEXT_ALIGNMENT_TEXT_START
            setTextIsSelectable(true)
            setTextColor(ContextCompat.getColor(ctx, R.color.ww_text_dim))
            visibility = View.GONE
            tag = "tech"
            val top = (8 * density).toInt()
            setPadding(0, top, 0, 0)
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT,
            ).apply { marginStart = (34 * density).toInt() }
        }
        row.addView(tech)
        row.isFocusable = true
        row.foreground = android.util.TypedValue().let { tv ->
            ctx.theme.resolveAttribute(
                android.R.attr.selectableItemBackground, tv, true,
            )
            ContextCompat.getDrawable(ctx, tv.resourceId)
        }
        // One TalkBack stop per step (summary in
        // renderStep); header/detail/icon/spinner leave
        // the tree, expanded tech text stays readable.
        header.importantForAccessibility =
            View.IMPORTANT_FOR_ACCESSIBILITY_NO_HIDE_DESCENDANTS
        detail.importantForAccessibility =
            View.IMPORTANT_FOR_ACCESSIBILITY_NO_HIDE_DESCENDANTS
        ViewCompat.setAccessibilityDelegate(
            row,
            object : AccessibilityDelegateCompat() {
                override fun onInitializeAccessibilityNodeInfo(
                    host: View, info: AccessibilityNodeInfoCompat,
                ) {
                    super.onInitializeAccessibilityNodeInfo(host, info)
                    info.className = Button::class.java.name
                }
            },
        )
        row.setOnClickListener {
            if (tech.text.isNotBlank()) {
                val expanded = tech.visibility != View.VISIBLE
                tech.visibility =
                    if (expanded) View.VISIBLE else View.GONE
                if (expanded) {
                    retainedExpanded += step.titleRes
                } else {
                    retainedExpanded -= step.titleRes
                }
                ViewCompat.setStateDescription(
                    row,
                    getString(
                        if (expanded) {
                            R.string.a11y_expanded
                        } else {
                            R.string.a11y_collapsed
                        },
                    ),
                )
            }
        }
        return row
    }

    private fun renderStep(row: LinearLayout, step: DiagStep) {
        val ctx = row.context
        val icon = row.findViewWithTag<ImageView>("icon")
        val spinner = row.findViewWithTag<ProgressBar>("spinner")
        val detail = row.findViewWithTag<TextView>("detail")
        val tech = row.findViewWithTag<TextView>("tech")
        detail.setTextColor(
            ContextCompat.getColor(ctx, R.color.ww_text_dim),
        )
        when (step.status) {
            DiagStep.Status.RUNNING -> {
                spinner.visibility = View.VISIBLE
                icon.visibility = View.GONE
                detail.text = getString(R.string.diag_testing)
            }
            DiagStep.Status.PASS -> {
                spinner.visibility = View.GONE
                icon.visibility = View.VISIBLE
                icon.setImageResource(R.drawable.ic_check_circle)
                icon.setColorFilter(ContextCompat.getColor(ctx, R.color.ww_green))
                detail.text = step.detail
            }
            DiagStep.Status.FAIL -> {
                spinner.visibility = View.GONE
                icon.visibility = View.VISIBLE
                icon.setImageResource(R.drawable.ic_error_circle)
                icon.setColorFilter(ContextCompat.getColor(ctx, R.color.ww_red))
                detail.text = step.detail
                detail.setTextColor(ContextCompat.getColor(ctx, R.color.ww_red))
            }
            DiagStep.Status.SKIP -> {
                spinner.visibility = View.GONE
                icon.visibility = View.VISIBLE
                icon.setImageResource(R.drawable.ic_skip_circle)
                icon.setColorFilter(ContextCompat.getColor(ctx, R.color.ww_text_dim))
                detail.text = step.detail
            }
        }
        tech.text = step.techDetail
        // Expanded tech detail survives re-renders.
        val expanded = step.titleRes in retainedExpanded &&
            step.techDetail.isNotBlank()
        tech.visibility = if (expanded) View.VISIBLE else View.GONE
        ViewCompat.setStateDescription(
            row,
            getString(
                if (expanded) {
                    R.string.a11y_expanded
                } else {
                    R.string.a11y_collapsed
                },
            ),
        )
        // One TalkBack target per step, status included.
        val title = row.findViewWithTag<TextView>("title")
        row.contentDescription = listOf(
            title?.text, detail.text,
        ).filter { !it.isNullOrBlank() }
            .joinToString(" — ")
    }

    // -------------------------------------------------
    // Speed test / leak check / settings backup cards.
    // -------------------------------------------------

    private fun setupSpeedLeakBackup(view: View) {
        val speedResult =
            view.findViewById<TextView>(R.id.diag_speed_result)
        val speedDetail =
            view.findViewById<TextView>(R.id.diag_speed_detail)
        val speedButton =
            view.findViewById<Button>(R.id.diag_speed_button)
        val leakRows =
            view.findViewById<LinearLayout>(R.id.diag_leak_rows)
        val leakButton =
            view.findViewById<Button>(R.id.diag_leak_button)
        val ipinButton = view.findViewById<Button>(
            R.id.diag_leak_ipin_button,
        )

        fun fmt1(value: Double): String =
            String.format(Locale.US, "%.1f", value)

        fun renderSpeed() {
            if (!isAdded || this.view !== view) return
            val endpoint = TunnelSocks.liveEndpoint()
            when {
                speedRunning -> {
                    speedResult.text = getString(
                        R.string.ww_speed_result,
                        fmt1(speedProgressMbps),
                    )
                    speedDetail.text = getString(
                        R.string.ww_speed_progress,
                        fmt1(speedProgressBytes / 1_000_000.0),
                    )
                    speedButton.text =
                        getString(R.string.ww_speed_cancel)
                    speedButton.isEnabled = true
                }
                speedOutcome is SpeedTestRunner.Outcome.Done -> {
                    val done = speedOutcome as
                        SpeedTestRunner.Outcome.Done
                    speedResult.text = getString(
                        R.string.ww_speed_result,
                        fmt1(done.mbps),
                    )
                    speedDetail.text = getString(
                        R.string.ww_speed_detail,
                        done.pingMs?.toString() ?: "—",
                        fmt1(done.bytes / 1_000_000.0),
                        fmt1(done.elapsedMs / 1000.0),
                        speedMethodRes?.let { getString(it) }
                            ?: "—",
                    )
                    speedButton.text =
                        getString(R.string.ww_speed_run_again)
                    speedButton.isEnabled =
                        endpoint is TunnelSocks.Endpoint.Socks
                }
                speedOutcome is
                    SpeedTestRunner.Outcome.Failed -> {
                    speedResult.text = "—"
                    speedDetail.text =
                        getString(R.string.ww_speed_failed)
                    speedButton.text =
                        getString(R.string.ww_speed_run_again)
                    speedButton.isEnabled =
                        endpoint is TunnelSocks.Endpoint.Socks
                }
                speedOutcome is
                    SpeedTestRunner.Outcome.Cancelled -> {
                    speedResult.text = "—"
                    speedDetail.text =
                        getString(R.string.ww_speed_cancelled)
                    speedButton.text =
                        getString(R.string.ww_speed_run)
                    speedButton.isEnabled =
                        endpoint is TunnelSocks.Endpoint.Socks
                }
                else -> {
                    speedResult.text = "—"
                    speedDetail.text = when (endpoint) {
                        is TunnelSocks.Endpoint.Socks ->
                            getString(R.string.ww_speed_ready)
                        is TunnelSocks.Endpoint.None ->
                            getString(
                                when (endpoint.reason) {
                                    TunnelSocks.Unavailable
                                        .NOT_CONNECTED ->
                                        R.string
                                            .ww_speed_not_connected
                                    TunnelSocks.Unavailable
                                        .DNS_ONLY ->
                                        R.string.ww_speed_dns_only
                                    TunnelSocks.Unavailable
                                        .OWN_TUN ->
                                        R.string.ww_speed_own_tun
                                    TunnelSocks.Unavailable
                                        .UNKNOWN_METHOD ->
                                        R.string
                                            .ww_speed_unknown_method
                                },
                            )
                    }
                    speedButton.text =
                        getString(R.string.ww_speed_run)
                    speedButton.isEnabled =
                        endpoint is TunnelSocks.Endpoint.Socks
                }
            }
        }

        fun leakRow(
            title: String,
            value: String,
            labelRes: Int,
            note: String? = null,
        ): TextView {
            val ctx = view.context
            return TextView(ctx).apply {
                text = buildString {
                    append(title)
                    append(": ")
                    append(value)
                    append("  [")
                    append(getString(labelRes))
                    append("]")
                    if (!note.isNullOrBlank()) {
                        append("\n")
                        append(note)
                    }
                }
                textSize = 13f
                setLineSpacing(0f, 1.2f)
                setTextColor(
                    ContextCompat.getColor(
                        ctx, R.color.ww_text,
                    ),
                )
                layoutParams = LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.MATCH_PARENT,
                    LinearLayout.LayoutParams.WRAP_CONTENT,
                ).apply {
                    bottomMargin =
                        (8 * resources.displayMetrics.density)
                            .toInt()
                }
            }
        }

        fun renderLeak() {
            if (!isAdded || this.view !== view) return
            leakRows.removeAllViews()
            val report = leakReport
            leakButton.isEnabled = !leakRunning
            leakButton.text = getString(
                if (leakRunning) {
                    R.string.ww_leak_running
                } else if (report != null) {
                    R.string.ww_leak_run_again
                } else {
                    R.string.ww_leak_run
                },
            )
            ipinButton.isEnabled = report?.exitIp != null
            if (report == null) {
                leakRows.addView(
                    leakRow(
                        getString(R.string.ww_leak_title),
                        "—",
                        R.string.ww_leak_unknown,
                        getString(R.string.ww_leak_not_run),
                    ),
                )
                return
            }
            val countryName = report.exitCountry?.let { cc ->
                CountryNames.shortName(
                    cc,
                    resources.configuration.locales[0],
                ) + " (" + cc + ")"
            }
            val exitValue = listOfNotNull(
                report.exitIp, countryName,
            ).joinToString(" · ").ifBlank { "—" }
            val exitNote = when {
                report.exitCountry == "IR" ->
                    getString(R.string.ww_leak_exit_iran)
                report.exitEqualsDirect == true ->
                    getString(R.string.ww_leak_same_ip)
                report.exitEqualsDirect == false ->
                    getString(R.string.ww_leak_diff_ip)
                !report.connected ->
                    getString(R.string.ww_leak_not_connected)
                report.dnsOnly ->
                    getString(R.string.ww_leak_dns_only)
                else -> null
            }
            leakRows.addView(
                leakRow(
                    getString(R.string.ww_leak_exit),
                    exitValue,
                    when (report.exitSource) {
                        LeakCheck.ExitSource.MEASURED_NOW ->
                            R.string.ww_leak_measured
                        LeakCheck.ExitSource.FROM_CONNECT ->
                            R.string.ww_leak_from_connect
                        LeakCheck.ExitSource.NONE ->
                            R.string.ww_leak_unknown
                    },
                    exitNote,
                ),
            )
            leakRows.addView(
                leakRow(
                    getString(R.string.ww_leak_direct),
                    report.directIp ?: "—",
                    if (report.directIp != null) {
                        R.string.ww_leak_measured
                    } else {
                        R.string.ww_leak_unknown
                    },
                    if (report.directIp == null) {
                        getString(
                            R.string.ww_leak_direct_unknown,
                        )
                    } else {
                        null
                    },
                ),
            )
            val dnsValue = listOfNotNull(
                report.dnsServiceName,
                report.dnsStepDetail,
            ).joinToString(" · ").ifBlank { "—" }
            leakRows.addView(
                leakRow(
                    getString(R.string.ww_leak_dns),
                    dnsValue,
                    R.string.ww_leak_unknown,
                    getString(R.string.ww_leak_dns_note),
                ),
            )
            leakRows.addView(
                leakRow(
                    getString(R.string.ww_leak_ipv6),
                    report.ipv6Exit
                        ?: report.ipv6Direct ?: "—",
                    if (report.ipv6Leak != null) {
                        R.string.ww_leak_measured
                    } else {
                        R.string.ww_leak_unknown
                    },
                    when (report.ipv6Leak) {
                        true -> getString(
                            R.string.ww_leak_ipv6_leak,
                        )
                        false -> getString(
                            R.string.ww_leak_ipv6_ok,
                        )
                        null -> getString(
                            R.string.ww_leak_ipv6_note,
                        )
                    },
                ),
            )
        }

        fun renderExtra() {
            renderSpeed()
            renderLeak()
        }
        myExtraListener = ::renderExtra
        extraListener = myExtraListener
        renderExtra()

        // Availability follows the live connection while
        // this screen is open (connect/disconnect/method).
        viewLifecycleOwner.lifecycleScope.launch {
            app.wallweb.vpn.VpnState.state.collect {
                renderExtra()
            }
        }
        viewLifecycleOwner.lifecycleScope.launch {
            app.wallweb.vpn.VpnState.info.collect {
                if (!speedRunning) renderSpeed()
            }
        }

        speedButton.setOnClickListener {
            if (speedRunning) {
                speedRunner?.cancel()
                return@setOnClickListener
            }
            val endpoint = TunnelSocks.liveEndpoint()
            if (endpoint !is TunnelSocks.Endpoint.Socks) {
                renderSpeed()
                return@setOnClickListener
            }
            val runner = SpeedTestRunner()
            speedRunner = runner
            speedRunning = true
            speedOutcome = null
            speedProgressBytes = 0
            speedProgressMbps = 0.0
            speedMethodRes =
                app.wallweb.vpn.VpnState.info.value.methodNameRes
            renderSpeed()
            speedJob = diagScope.launch {
                try {
                    val outcome = withContext(Dispatchers.IO) {
                        runner.run(endpoint.port) { bytes, mbps ->
                            speedProgressBytes = bytes
                            speedProgressMbps = mbps
                            diagScope.launch {
                                extraListener?.invoke()
                            }
                        }
                    }
                    speedOutcome = outcome
                } catch (e: CancellationException) {
                    throw e
                } catch (t: Throwable) {
                    CrashLog.record("speed test", t)
                    speedOutcome =
                        SpeedTestRunner.Outcome.Failed
                } finally {
                    speedRunning = false
                    if (speedRunner === runner) {
                        speedRunner = null
                    }
                    extraListener?.invoke()
                }
            }
        }

        leakButton.setOnClickListener {
            if (leakRunning) return@setOnClickListener
            val ctx = context ?: return@setOnClickListener
            leakRunning = true
            renderLeak()
            val dnsStep = synchronized(retainedSteps) {
                retainedSteps[R.string.diag_dns]
            }
            leakJob = diagScope.launch {
                try {
                    leakReport = withContext(Dispatchers.IO) {
                        LeakCheck.measure(
                            ctx.applicationContext, dnsStep,
                        )
                    }
                } catch (e: CancellationException) {
                    throw e
                } catch (t: Throwable) {
                    CrashLog.record("leak check", t)
                } finally {
                    leakRunning = false
                    extraListener?.invoke()
                }
            }
        }

        ipinButton.setOnClickListener {
            val ctx = context ?: return@setOnClickListener
            val ip = leakReport?.exitIp
            if (ip.isNullOrBlank()) {
                Toast.makeText(
                    ctx, R.string.ww_leak_no_ip,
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
            // from keyboard history on MIUI/Android 13,
            // so the user could not paste the IP into
            // ipin.io (same root cause as report copy).
            clipboard.setPrimaryClip(
                ClipData.newPlainText("IP", ip),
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

        setupBackup(view)
    }

    private fun setupBackup(view: View) {
        view.findViewById<Button>(
            R.id.diag_backup_copy,
        ).setOnClickListener {
            val ctx = context ?: return@setOnClickListener
            try {
                val clipboard = ctx.getSystemService(
                    Context.CLIPBOARD_SERVICE,
                ) as? ClipboardManager
                    ?: throw IllegalStateException(
                        "no clipboard",
                    )
                // Plain clip (settings only, no secrets):
                // sensitive clips vanish from keyboard
                // history on MIUI, breaking paste-import.
                clipboard.setPrimaryClip(
                    ClipData.newPlainText(
                        getString(R.string.ww_backup_title),
                        SettingsBackup.exportJson(ctx),
                    ),
                )
                Toast.makeText(
                    ctx, R.string.ww_backup_copied,
                    Toast.LENGTH_SHORT,
                ).show()
            } catch (t: Throwable) {
                CrashLog.record("backup export copy", t)
                Toast.makeText(
                    ctx, R.string.action_failed,
                    Toast.LENGTH_LONG,
                ).show()
            }
        }
        view.findViewById<Button>(
            R.id.diag_backup_share,
        ).setOnClickListener {
            val ctx = context ?: return@setOnClickListener
            try {
                val send = Intent(Intent.ACTION_SEND).apply {
                    type = "text/plain"
                    putExtra(
                        Intent.EXTRA_SUBJECT,
                        getString(R.string.ww_backup_title),
                    )
                    putExtra(
                        Intent.EXTRA_TEXT,
                        SettingsBackup.exportJson(ctx),
                    )
                }
                ctx.startActivity(
                    Intent.createChooser(
                        send,
                        getString(
                            R.string.ww_backup_export_share,
                        ),
                    ),
                )
            } catch (t: Throwable) {
                CrashLog.record("backup export share", t)
                Toast.makeText(
                    ctx, R.string.action_failed,
                    Toast.LENGTH_LONG,
                ).show()
            }
        }
        view.findViewById<Button>(
            R.id.diag_backup_import,
        ).setOnClickListener {
            if (activeDialog?.isShowing == true) {
                return@setOnClickListener
            }
            val ctx = context ?: return@setOnClickListener
            val clipboard = ctx.getSystemService(
                Context.CLIPBOARD_SERVICE,
            ) as? ClipboardManager
            val text = clipboard?.primaryClip
                ?.takeIf { it.itemCount > 0 }
                ?.getItemAt(0)
                ?.coerceToText(ctx)
                ?.toString()
            when (val result = SettingsBackup.parse(text)) {
                is SettingsBackup.ParseResult.Err -> {
                    Toast.makeText(
                        ctx,
                        getString(
                            when (result.error) {
                                SettingsBackup.ParseError
                                    .EMPTY ->
                                    R.string
                                        .ww_backup_import_empty
                                SettingsBackup.ParseError
                                    .UNSUPPORTED_VERSION ->
                                    R.string
                                        .ww_backup_import_version
                                else ->
                                    R.string
                                        .ww_backup_import_invalid
                            },
                        ),
                        Toast.LENGTH_LONG,
                    ).show()
                }
                is SettingsBackup.ParseResult.Ok -> {
                    val parsed = result.parsed
                    trackDialog(
                        androidx.appcompat.app
                            .AlertDialog.Builder(ctx)
                            .setTitle(
                                R.string.ww_backup_import_title,
                            )
                            .setMessage(
                                getString(
                                    R.string
                                        .ww_backup_import_confirm,
                                    parsed.values.size,
                                    parsed.unknownKeys +
                                        parsed.invalidKeys,
                                ),
                            )
                            .setPositiveButton(
                                R.string.ww_backup_import_apply,
                            ) { _, _ ->
                                try {
                                    val applied =
                                        SettingsBackup.apply(
                                            ctx, parsed,
                                        )
                                    Toast.makeText(
                                        ctx,
                                        getString(
                                            R.string
                                                .ww_backup_import_done,
                                            applied,
                                        ),
                                        Toast.LENGTH_LONG,
                                    ).show()
                                } catch (t: Throwable) {
                                    CrashLog.record(
                                        "backup import", t,
                                    )
                                    Toast.makeText(
                                        ctx,
                                        R.string.action_failed,
                                        Toast.LENGTH_LONG,
                                    ).show()
                                }
                            }
                            .setNegativeButton(
                                android.R.string.cancel, null,
                            )
                            .show(),
                    )
                }
            }
        }
    }
}
