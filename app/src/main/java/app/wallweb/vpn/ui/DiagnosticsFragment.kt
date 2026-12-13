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
import androidx.lifecycle.lifecycleScope
import app.wallweb.vpn.CrashLog
import app.wallweb.vpn.DiagLog
import app.wallweb.vpn.MainActivity
import app.wallweb.vpn.R
import app.wallweb.vpn.diag.DiagStep
import app.wallweb.vpn.diag.Diagnostics
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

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
    }

    private var myDiagListener: (() -> Unit)? = null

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
        fun refreshLog() {
            if (this@DiagnosticsFragment.view !== view) return
            val ctx = context ?: return
            val appContext = ctx.applicationContext
            val generation = ++logReadGeneration
            // File read off the main thread: entry used
            // to block the first frame on readText().
            viewLifecycleOwner.lifecycleScope.launch {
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
                        logText.text = shown
                        val scroller = view.findViewById<
                            android.widget.ScrollView>(
                            R.id.diag_log_scroll,
                        )
                        scroller?.post {
                            scroller.fullScroll(
                                View.FOCUS_DOWN,
                            )
                        }
                    }
                }
            }
        }
        refreshLog()
        // Live log (Farham: log section problem): new
        // lines appear while this screen is open, not
        // only on entry / diagnostics finish.
        viewLifecycleOwner.lifecycleScope.launch {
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

        // Pre-share warning (v0.7.23 H2): report text is
        // redacted, but the user still confirms before
        // it leaves the phone (copy or share).
        fun confirmShare(action: () -> Unit) {
            if (activeDialog?.isShowing == true) return
            val ctx = context ?: return
            trackDialog(
                androidx.appcompat.app.AlertDialog.Builder(ctx)
                .setTitle(R.string.diag_share_warning_title)
                .setMessage(R.string.diag_share_warning)
                .setPositiveButton(R.string.diag_share_confirm) {
                    _, _ -> action()
                }
                .setNegativeButton(android.R.string.cancel, null)
                .show(),
            )
        }
        view.findViewById<Button>(R.id.diag_copy_button).setOnClickListener {
            val ctx = context ?: return@setOnClickListener
            confirmShare {
                // Build off the main thread (file reads +
                // redaction froze the tap) and only claim
                // success when a clipboard actually took
                // the clip (was: unconditional toast even
                // with a null clipboard).
                viewLifecycleOwner.lifecycleScope.launch {
                    try {
                        val report = withContext(
                            Dispatchers.IO,
                        ) {
                            DiagLog.fullReport(
                                ctx.applicationContext,
                            )
                        }
                        val clipboard = ctx.getSystemService(
                            Context.CLIPBOARD_SERVICE,
                        ) as? ClipboardManager
                            ?: throw IllegalStateException(
                                "no clipboard",
                            )
                        clipboard.setPrimaryClip(
                            DiagLog.sensitiveClip(
                                getString(
                                    R.string
                                        .diag_report_subject,
                                ),
                                report,
                            ),
                        )
                        Toast.makeText(
                            ctx, R.string.diag_report_copied,
                            Toast.LENGTH_SHORT,
                        ).show()
                        refreshLog()
                    } catch (t: Throwable) {
                        CrashLog.record("diag copy", t)
                        Toast.makeText(
                            ctx, R.string.action_failed,
                            Toast.LENGTH_LONG,
                        ).show()
                    }
                }
            }
        }
        view.findViewById<Button>(R.id.diag_share_button).setOnClickListener {
            val ctx = context ?: return@setOnClickListener
            confirmShare {
                viewLifecycleOwner.lifecycleScope.launch {
                  try {
                    val report = withContext(Dispatchers.IO) {
                        DiagLog.fullReport(
                            ctx.applicationContext,
                        )
                    }
                    val send = Intent(Intent.ACTION_SEND).apply {
                        type = "text/plain"
                        putExtra(
                            Intent.EXTRA_SUBJECT,
                            getString(R.string.diag_report_subject),
                        )
                        putExtra(
                            Intent.EXTRA_TEXT,
                            report,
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
}
