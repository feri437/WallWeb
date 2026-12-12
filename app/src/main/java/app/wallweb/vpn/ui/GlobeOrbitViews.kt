package app.wallweb.vpn.ui

import android.animation.ValueAnimator
import android.content.Context
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.Paint
import android.graphics.Path
import android.graphics.RadialGradient
import android.graphics.RectF
import android.graphics.Shader
import android.util.AttributeSet
import android.view.View
import android.view.animation.LinearInterpolator
import androidx.core.content.ContextCompat
import app.wallweb.vpn.R
import kotlin.math.cos
import kotlin.math.min
import kotlin.math.sin
import kotlin.random.Random

/**
 * Chosen home design (v0.7.24, Farham 2026-12-12): stylized globe
 * with glowing orbit rings, drawn on canvas — no image assets,
 * static (zero battery cost when idle).
 */
class GlobeView @JvmOverloads constructor(
    context: Context, attrs: AttributeSet? = null,
) : View(context, attrs) {

    private val paint = Paint(Paint.ANTI_ALIAS_FLAG)
    private val night: Boolean get() =
        (resources.configuration.uiMode and
            android.content.res.Configuration.UI_MODE_NIGHT_MASK) ==
            android.content.res.Configuration.UI_MODE_NIGHT_YES

    override fun onDraw(canvas: Canvas) {
        super.onDraw(canvas)
        val w = width.toFloat(); val h = height.toFloat()
        val cx = w / 2f; val cy = h / 2f
        val r = min(w, h) * 0.44f
        val orange = ContextCompat.getColor(context, R.color.ww_orange)

        // Stars (deterministic, dark theme only).
        if (night) {
            val rnd = Random(42)
            paint.style = Paint.Style.FILL
            repeat(70) {
                paint.color = Color.argb(rnd.nextInt(60, 200), 255, 255, 255)
                canvas.drawCircle(
                    rnd.nextFloat() * w, rnd.nextFloat() * h,
                    rnd.nextFloat() * 1.8f + 0.4f, paint,
                )
            }
        }

        // Orbit rings behind the globe.
        drawOrbit(canvas, cx, cy, r * 1.45f, r * 0.52f, -16f, orange, 90)
        drawOrbit(canvas, cx, cy, r * 1.30f, r * 0.46f, 10f, orange, 60)

        // Sphere.
        paint.style = Paint.Style.FILL
        paint.shader = RadialGradient(
            cx - r * 0.4f, cy - r * 0.45f, r * 1.6f,
            if (night) intArrayOf(0xFF2E4A6B.toInt(), 0xFF12233A.toInt(), 0xFF050B16.toInt())
            else intArrayOf(0xFFBFD9F2.toInt(), 0xFF7FB2E0.toInt(), 0xFF4A7FB5.toInt()),
            floatArrayOf(0f, 0.55f, 1f), Shader.TileMode.CLAMP,
        )
        canvas.drawCircle(cx, cy, r, paint)
        paint.shader = null

        // Continents: soft blobs clipped to the sphere.
        canvas.save()
        val clip = Path().apply { addCircle(cx, cy, r, Path.Direction.CW) }
        canvas.clipPath(clip)
        paint.color = if (night) 0xFF3E6B4F.toInt() else 0xFF5E9B6E.toInt()
        paint.alpha = if (night) 200 else 220
        blob(canvas, cx - r * 0.55f, cy - r * 0.35f, r * 0.42f, r * 0.30f)
        blob(canvas, cx - r * 0.35f, cy + r * 0.35f, r * 0.30f, r * 0.42f)
        blob(canvas, cx + r * 0.35f, cy - r * 0.45f, r * 0.55f, r * 0.34f)
        blob(canvas, cx + r * 0.30f, cy + r * 0.25f, r * 0.38f, r * 0.48f)
        blob(canvas, cx + r * 0.72f, cy + r * 0.62f, r * 0.26f, r * 0.18f)
        paint.alpha = 255
        // Lat/long grid.
        paint.style = Paint.Style.STROKE
        paint.strokeWidth = 1f
        paint.color = Color.argb(if (night) 70 else 90, 255, 255, 255)
        for (i in -2..2) {
            val yy = cy + i * r * 0.38f
            val half = kotlin.math.sqrt(
                (r * r - (i * r * 0.38f) * (i * r * 0.38f)).coerceAtLeast(0f)
            )
            canvas.drawLine(cx - half, yy, cx + half, yy, paint)
            canvas.drawOval(
                RectF(cx - r * (0.35f + 0.3f * kotlin.math.abs(i)), cy - r,
                    cx + r * (0.35f + 0.3f * kotlin.math.abs(i)), cy + r),
                paint,
            )
        }
        canvas.restore()

        // Rim light + front orbit arc + glowing nodes.
        paint.style = Paint.Style.STROKE
        paint.strokeWidth = 2f
        paint.color = orange; paint.alpha = 160
        canvas.drawCircle(cx, cy, r, paint)
        paint.alpha = 255
        drawOrbit(canvas, cx, cy, r * 1.45f, r * 0.52f, -16f, orange, 200, frontOnly = true)
        paint.style = Paint.Style.FILL
        paint.color = orange
        listOf(0.15f, 0.55f, 0.85f).forEach { t ->
            val a = t * Math.PI * 2
            canvas.drawCircle(
                cx + (cos(a) * r * 1.42f).toFloat(),
                cy + (sin(a) * r * 0.50f).toFloat() - (cos(a) * r * 0.18f).toFloat(),
                4f, paint,
            )
        }
    }

    private fun blob(canvas: Canvas, x: Float, y: Float, rx: Float, ry: Float) {
        val p = Path()
        p.moveTo(x - rx, y)
        p.cubicTo(x - rx, y - ry, x + rx * 0.4f, y - ry * 1.1f, x + rx, y - ry * 0.3f)
        p.cubicTo(x + rx * 1.1f, y + ry * 0.5f, x + rx * 0.2f, y + ry, x - rx * 0.4f, y + ry * 0.8f)
        p.cubicTo(x - rx * 0.9f, y + ry * 0.6f, x - rx, y + ry * 0.3f, x - rx, y)
        canvas.drawPath(p, paint)
    }

    private fun drawOrbit(
        canvas: Canvas, cx: Float, cy: Float, rx: Float, ry: Float,
        angle: Float, color: Int, alpha: Int, frontOnly: Boolean = false,
    ) {
        paint.style = Paint.Style.STROKE
        paint.strokeWidth = 2.2f
        paint.color = color; paint.alpha = alpha
        canvas.save()
        canvas.rotate(angle, cx, cy)
        val rect = RectF(cx - rx, cy - ry, cx + rx, cy + ry)
        if (frontOnly) canvas.drawArc(rect, 10f, 160f, false, paint)
        else canvas.drawOval(rect, paint)
        canvas.restore()
        paint.alpha = 255
    }
}

/**
 * Orbit rings around the connect button (chosen design): three
 * tilted glowing ellipses with travelling nodes. Animates only
 * while connecting (fast) or connected (slow); fully paused when
 * disconnected, detached, or hidden — no idle battery cost.
 */
class OrbitRingView @JvmOverloads constructor(
    context: Context, attrs: AttributeSet? = null,
) : View(context, attrs) {

    companion object {
        const val MODE_IDLE = 0
        const val MODE_CONNECTING = 1
        const val MODE_CONNECTED = 2
    }

    private val paint = Paint(Paint.ANTI_ALIAS_FLAG)
    private var phase = 0f
    private var animator: ValueAnimator? = null
    var mode: Int = MODE_IDLE
        set(value) {
            if (field == value) return
            field = value
            updateAnimator()
            invalidate()
        }

    private fun updateAnimator() {
        animator?.cancel(); animator = null
        if (mode == MODE_IDLE || !isAttachedToWindow) return
        animator = ValueAnimator.ofFloat(0f, 1f).apply {
            duration = if (mode == MODE_CONNECTING) 2600L else 9000L
            repeatCount = ValueAnimator.INFINITE
            interpolator = LinearInterpolator()
            addUpdateListener {
                phase = it.animatedValue as Float
                if (isShown) invalidate()
            }
            start()
        }
    }

    override fun onAttachedToWindow() {
        super.onAttachedToWindow()
        updateAnimator()
    }

    override fun onDetachedFromWindow() {
        animator?.cancel(); animator = null
        super.onDetachedFromWindow()
    }

    override fun onVisibilityChanged(changedView: View, visibility: Int) {
        super.onVisibilityChanged(changedView, visibility)
        if (visibility != VISIBLE) { animator?.cancel(); animator = null }
        else updateAnimator()
    }

    override fun onDraw(canvas: Canvas) {
        super.onDraw(canvas)
        val cx = width / 2f; val cy = height / 2f
        val base = min(width, height) / 2f
        val orange = ContextCompat.getColor(context, R.color.ww_orange)
        val green = ContextCompat.getColor(context, R.color.ww_green)
        val color = if (mode == MODE_CONNECTED) green else orange
        val rings = listOf(
            Triple(0.98f, 0.62f, -18f),
            Triple(0.92f, 0.70f, 14f),
            Triple(1.0f, 0.55f, 32f),
        )
        rings.forEachIndexed { idx, (fx, fy, angle) ->
            val rx = base * fx; val ry = base * fy
            paint.style = Paint.Style.STROKE
            paint.strokeWidth = 2.4f
            paint.color = color
            paint.alpha = if (mode == MODE_IDLE) 90 else 190
            canvas.save()
            canvas.rotate(angle, cx, cy)
            canvas.drawOval(RectF(cx - rx, cy - ry, cx + rx, cy + ry), paint)
            canvas.restore()
            // Travelling node on each ring.
            val a = (phase + idx * 0.37f) * Math.PI * 2
            val lx = cos(a) * rx; val ly = sin(a) * ry
            val rad = Math.toRadians(angle.toDouble())
            val x = cx + (lx * cos(rad) - ly * sin(rad)).toFloat()
            val y = cy + (lx * sin(rad) + ly * cos(rad)).toFloat()
            paint.style = Paint.Style.FILL
            paint.alpha = 255
            canvas.drawCircle(x, y, 5f, paint)
            paint.alpha = 70
            canvas.drawCircle(x, y, 11f, paint)
            paint.alpha = 255
        }
    }
}
