package app.wallweb.vpn.ui

import android.animation.ValueAnimator
import android.content.Context
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.DashPathEffect
import android.graphics.LinearGradient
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

/**
 * Home world-map card (flat, per Farham's reference image):
 * a rounded near-black card with thin orange continent
 * outlines and glowing hub dots (Europe/Middle East densest),
 * drawn with Canvas from the embedded simplified lon/lat
 * outlines below — no bitmap, no network, static: it redraws
 * only when the exit country changes (zero idle battery).
 * Light theme keeps the same drawing on a warm cream card.
 *
 * When connected, a glowing dashed arc runs from Iran to a
 * pin at the exit country's centroid ([CountryCentroids]);
 * disconnected, a home dot marks Iran among the hubs.
 * Class/id keep the old GlobeView/home_globe names so
 * HomeFragment wiring is untouched.
 */
class GlobeView @JvmOverloads constructor(
    context: Context, attrs: AttributeSet? = null,
) : View(context, attrs) {

    private val paint = Paint(Paint.ANTI_ALIAS_FLAG)
    private val scratchPath = Path()
    private val cardRect = RectF()
    private val mapRect = RectF()
    private var cachedOrange = 0
    private var cachedOrangeNight: Boolean? = null
    private val night: Boolean get() =
        (resources.configuration.uiMode and
            android.content.res.Configuration.UI_MODE_NIGHT_MASK) ==
            android.content.res.Configuration.UI_MODE_NIGHT_YES

    /** Exit country ISO code while connected; null = resting view. */
    var exitCountry: String? = null
        set(value) {
            val v = value?.uppercase()
            if (field == v) return
            field = v
            invalidate()
        }

    /** Equirectangular lon/lat -> point inside [rect]. */
    private fun project(
        lon: Double, lat: Double, rect: RectF,
    ): Pair<Float, Float> =
        (rect.left + ((lon - LON_MIN) / (LON_MAX - LON_MIN))
            .toFloat() * rect.width()) to
            (rect.top + ((LAT_MAX - lat) / (LAT_MAX - LAT_MIN))
                .toFloat() * rect.height())

    override fun onMeasure(widthMeasureSpec: Int, heightMeasureSpec: Int) {
        super.onMeasure(widthMeasureSpec, heightMeasureSpec)
        // Never collapse to a thin line when optional home
        // rows appear: the map keeps a readable minimum and
        // the flexible slot grows from there.
        val minH = (148f * resources.displayMetrics.density).toInt()
        if (measuredHeight < minH) {
            setMeasuredDimension(measuredWidth, minH)
        }
    }

    override fun onDraw(canvas: Canvas) {
        super.onDraw(canvas)
        val w = width.toFloat(); val h = height.toFloat()
        if (w <= 0 || h <= 0) return
        val dp = resources.displayMetrics.density
        val isNight = night
        if (cachedOrangeNight != isNight) {
            cachedOrangeNight = isNight
            cachedOrange =
                ContextCompat.getColor(context, R.color.ww_orange)
        }
        val orange = cachedOrange

        // Card: full width, ~1.85:1 like the reference, centred
        // in the flexible slot (slightly high); on short/landscape
        // slots it fills the height instead. Always wider and
        // taller than the connect disc below it.
        val cardH = min(h, w * 0.50f)
        val cardTop = (h - cardH) * 0.35f
        cardRect.set(0.5f * dp, cardTop, w - 0.5f * dp, cardTop + cardH)
        val radius = 20f * dp
        // Preserve the lon/lat aspect (355 x 146 degrees):
        // filling the card stretched continents ~30% tall
        // and turned Greenland into a diamond.
        val availW = cardRect.width() - 16f * dp
        val availH = cardRect.height() - 12f * dp
        val mapW = min(availW, availH * 2.43f)
        val mapH = mapW / 2.43f
        val mapLeft = cardRect.left + (cardRect.width() - mapW) / 2f
        val mapTop = cardRect.top + (cardRect.height() - mapH) / 2f
        mapRect.set(mapLeft, mapTop, mapLeft + mapW, mapTop + mapH)

        // Soft shadow (light theme), then card fill + border.
        paint.style = Paint.Style.FILL
        paint.shader = null
        if (!isNight) {
            paint.color = Color.argb(36, 90, 50, 10)
            canvas.save()
            canvas.translate(0f, 2f * dp)
            canvas.drawRoundRect(cardRect, radius, radius, paint)
            canvas.restore()
        }
        paint.shader = LinearGradient(
            0f, cardRect.top, 0f, cardRect.bottom,
            if (isNight) 0xFF171310.toInt() else 0xFFFFFDF8.toInt(),
            if (isNight) 0xFF0A0A0C.toInt() else 0xFFFBEEDD.toInt(),
            Shader.TileMode.CLAMP,
        )
        canvas.drawRoundRect(cardRect, radius, radius, paint)
        paint.shader = null

        canvas.save()
        scratchPath.reset()
        scratchPath.addRoundRect(cardRect, radius, radius, Path.Direction.CW)
        canvas.clipPath(scratchPath)

        // Warm glow behind Europe/Middle East, as in the reference.
        val (glowX, glowY) = project(35.0, 38.0, mapRect)
        val glowR = cardRect.width() * 0.42f
        paint.shader = RadialGradient(
            glowX, glowY, glowR,
            intArrayOf(
                Color.argb(
                    if (isNight) 40 else 30,
                    Color.red(orange), Color.green(orange),
                    Color.blue(orange),
                ),
                Color.argb(0, 0, 0, 0),
            ),
            floatArrayOf(0f, 1f), Shader.TileMode.CLAMP,
        )
        canvas.drawCircle(glowX, glowY, glowR, paint)
        paint.shader = null

        // Faint graticule under the land.
        paint.style = Paint.Style.STROKE
        paint.strokeWidth = 0.6f * dp
        paint.color = orange
        paint.alpha = if (isNight) 16 else 22
        for (lon in -150..150 step 30) {
            val (x, _) = project(lon.toDouble(), 0.0, mapRect)
            canvas.drawLine(x, mapRect.top, x, mapRect.bottom, paint)
        }
        for (lat in -60..60 step 30) {
            val (_, y) = project(0.0, lat.toDouble(), mapRect)
            canvas.drawLine(mapRect.left, y, mapRect.right, y, paint)
        }
        paint.alpha = 255

        // Continents: faint warm fill, thin orange outline with
        // a soft glow pass. Antarctica is skipped (reference
        // crops it out).
        for (land in CONTINENTS) {
            if (land.points.all { it.second < -60.0 }) continue
            val path = scratchPath
            path.reset()
            land.points.forEachIndexed { i, (lon, lat) ->
                val (x, y) = project(lon, lat, mapRect)
                if (i == 0) path.moveTo(x, y) else path.lineTo(x, y)
            }
            path.close()
            paint.style = Paint.Style.FILL
            paint.color = if (isNight) {
                Color.argb(42, 255, 140, 40)
            } else {
                Color.argb(150, 246, 223, 196)
            }
            canvas.drawPath(path, paint)
            paint.style = Paint.Style.STROKE
            paint.strokeJoin = Paint.Join.ROUND
            paint.color = orange
            paint.strokeWidth = 2.6f * dp
            paint.alpha = if (isNight) 34 else 26
            canvas.drawPath(path, paint)
            paint.strokeWidth = 1.05f * dp
            paint.alpha = if (isNight) 215 else 205
            canvas.drawPath(path, paint)
            paint.alpha = 255
        }

        // Glowing hub dots.
        paint.style = Paint.Style.FILL
        for (i in HUBS.indices step 2) {
            val (x, y) = project(
                HUBS[i].toDouble(), HUBS[i + 1].toDouble(), mapRect,
            )
            drawGlowDot(canvas, x, y, orange, dp, coreDp = 1.35f)
        }

        // Route arc Iran -> exit (connected only).
        val exit = CountryCentroids.of(exitCountry)
        val (homeX, homeY) = project(
            CountryCentroids.IRAN.second,
            CountryCentroids.IRAN.first, mapRect,
        )
        // Clamp: a few centroids sit outside the cropped map
        // window (e.g. Antarctica) — pin/arc land on the edge
        // instead of vanishing outside the card clip.
        val exitPoint = exit?.let {
            val (x, y) = project(it.second, it.first, mapRect)
            x.coerceIn(mapRect.left, mapRect.right) to
                y.coerceIn(mapRect.top, mapRect.bottom)
        }
        if (exitPoint != null && exitCountry != "IR") {
            drawArc(
                canvas, homeX, homeY,
                exitPoint.first, exitPoint.second, orange, dp,
            )
        }

        // Home (Iran) dot: white core, orange ring.
        drawGlowDot(canvas, homeX, homeY, orange, dp, coreDp = 2.1f)
        paint.style = Paint.Style.FILL
        paint.color = Color.WHITE
        canvas.drawCircle(homeX, homeY, 1.05f * dp, paint)

        if (exitPoint != null) {
            drawPin(
                canvas, exitPoint.first, exitPoint.second, orange, dp,
            )
        }
        canvas.restore()

        // Card border on top of the clipped drawing.
        paint.style = Paint.Style.STROKE
        paint.strokeWidth = 1f * dp
        paint.color = orange
        paint.alpha = if (isNight) 72 else 90
        canvas.drawRoundRect(cardRect, radius, radius, paint)
        paint.alpha = 255
    }

    private fun drawGlowDot(
        canvas: Canvas, x: Float, y: Float,
        color: Int, dp: Float, coreDp: Float,
    ) {
        paint.style = Paint.Style.FILL
        paint.color = color
        paint.alpha = 36
        canvas.drawCircle(x, y, coreDp * 3.6f * dp, paint)
        paint.alpha = 78
        canvas.drawCircle(x, y, coreDp * 2.0f * dp, paint)
        paint.alpha = 255
        canvas.drawCircle(x, y, coreDp * dp, paint)
        // Bright centre, like the lit points in the reference.
        paint.color = if (night) 0xFFFFC890.toInt() else Color.WHITE
        paint.alpha = 235
        canvas.drawCircle(x, y, coreDp * 0.45f * dp, paint)
        paint.alpha = 255
    }

    /** Dashed glowing arc, lifted above the straight line. */
    private fun drawArc(
        canvas: Canvas, x1: Float, y1: Float,
        x2: Float, y2: Float, color: Int, dp: Float,
    ) {
        val dist = kotlin.math.hypot(x2 - x1, y2 - y1)
        if (dist < 4f * dp) return
        val lift = (dist * 0.22f).coerceIn(12f * dp, 44f * dp)
        val path = Path().apply {
            moveTo(x1, y1)
            quadTo(
                (x1 + x2) / 2f,
                (min(y1, y2) - lift)
                    .coerceAtLeast(cardRect.top + 4f * dp),
                x2, y2,
            )
        }
        paint.style = Paint.Style.STROKE
        paint.strokeCap = Paint.Cap.ROUND
        paint.pathEffect = null
        paint.strokeWidth = 4.5f * dp
        paint.color = color; paint.alpha = 66
        canvas.drawPath(path, paint)
        paint.strokeWidth = 1.7f * dp
        paint.alpha = 255
        paint.pathEffect = DashPathEffect(
            floatArrayOf(5f * dp, 3.6f * dp), 0f,
        )
        canvas.drawPath(path, paint)
        paint.pathEffect = null
    }

    /** Exit pin: teardrop tip on the centroid, head clamped
     *  inside the card so edge exits never show half a pin. */
    private fun drawPin(
        canvas: Canvas, px: Float, py: Float, color: Int, dp: Float,
    ) {
        paint.style = Paint.Style.FILL
        paint.shader = RadialGradient(
            px, py, 17f * dp,
            intArrayOf(
                Color.argb(
                    130, Color.red(color), Color.green(color),
                    Color.blue(color),
                ),
                Color.argb(0, 0, 0, 0),
            ),
            floatArrayOf(0f, 1f), Shader.TileMode.CLAMP,
        )
        canvas.drawCircle(px, py, 17f * dp, paint)
        paint.shader = null
        val headR = 7.5f * dp
        val headX = px.coerceIn(
            cardRect.left + headR + dp, cardRect.right - headR - dp,
        )
        val headY = (py - headR * 1.55f)
            .coerceAtLeast(cardRect.top + headR + dp)
        val pin = Path().apply {
            moveTo(px, py)
            cubicTo(
                px - headR * 0.55f, py - headR * 0.85f,
                headX - headR, headY + headR * 0.55f,
                headX - headR, headY,
            )
            arcTo(
                RectF(
                    headX - headR, headY - headR,
                    headX + headR, headY + headR,
                ),
                180f, 180f, false,
            )
            cubicTo(
                headX + headR, headY + headR * 0.55f,
                px + headR * 0.55f, py - headR * 0.85f,
                px, py,
            )
            close()
        }
        paint.color = Color.argb(70, 0, 0, 0)
        canvas.save()
        canvas.translate(0f, 1.2f * dp)
        canvas.drawPath(pin, paint)
        canvas.restore()
        paint.color = color
        canvas.drawPath(pin, paint)
        paint.style = Paint.Style.STROKE
        paint.strokeWidth = 1.4f * dp
        paint.color = Color.WHITE
        canvas.drawPath(pin, paint)
        paint.style = Paint.Style.FILL
        canvas.drawCircle(headX, headY, headR * 0.42f, paint)
    }

    private data class Land(val points: List<Pair<Double, Double>>)

    private companion object {
        // Map window: whole world width, poles cropped.
        const val LON_MIN = -168.0
        const val LON_MAX = 187.0
        const val LAT_MAX = 84.0
        const val LAT_MIN = -62.0

        /** Glowing hubs as (lon, lat) pairs: densest over
         *  Europe/Middle East, sparse elsewhere, as in the
         *  reference. Iran itself is the home dot. */
        val HUBS = floatArrayOf(
            -0.1f, 51.5f,   // London
            2.3f, 48.9f,    // Paris
            4.9f, 52.4f,    // Amsterdam
            8.7f, 50.1f,    // Frankfurt
            13.4f, 52.5f,   // Berlin
            21.0f, 52.2f,   // Warsaw
            12.5f, 41.9f,   // Rome
            29.0f, 41.0f,   // Istanbul
            31.2f, 30.0f,   // Cairo
            44.8f, 41.7f,   // Tbilisi
            55.3f, 25.2f,   // Dubai
            67.0f, 24.9f,   // Karachi
            72.9f, 19.1f,   // Mumbai
            90.4f, 23.8f,   // Dhaka
            103.8f, 1.35f,  // Singapore
            116.4f, 39.9f,  // Beijing
            139.7f, 35.7f,  // Tokyo
            151.2f, -33.9f, // Sydney
            -74.0f, 40.7f,  // New York
            -87.6f, 41.9f,  // Chicago
            -118.2f, 34.1f, // Los Angeles
            -46.6f, -23.5f, // Sao Paulo
            28.0f, -26.2f,  // Johannesburg
            37.6f, 55.8f,   // Moscow
        )

        fun pts(vararg v: Double): List<Pair<Double, Double>> =
            v.toList().chunked(2).map { it[0] to it[1] }


        /**
         * Simplified continent outlines as (lon, lat) pairs,
         * hand-traced to stay recognisable at phone size while
         * keeping the embedded data tiny. Order: North America,
         * Greenland, South America, Africa, Madagascar, Eurasia,
         * Britain, Japan, Indonesia isles, Australia, New Zealand.
         */
        val CONTINENTS: List<Land> = listOf(
            Land(pts(
                -168.0, 65.0, -161.0, 70.0, -150.0, 70.0, -140.0, 70.0,
                -130.0, 70.0, -120.0, 69.0, -110.0, 68.0, -100.0, 69.0,
                -92.0, 66.0, -85.0, 69.0, -80.0, 73.0, -75.0, 72.0,
                -68.0, 58.0, -65.0, 50.0, -60.0, 46.0, -70.0, 44.0,
                -74.0, 40.0, -76.0, 35.0, -80.0, 32.0, -81.0, 26.0,
                -84.0, 30.0, -89.0, 30.0, -94.0, 29.0, -97.0, 26.0,
                -97.0, 22.0, -94.0, 18.0, -90.0, 21.0, -87.0, 21.0,
                -88.0, 16.0, -83.0, 9.0, -79.0, 9.0, -83.0, 15.0,
                -92.0, 15.0, -97.0, 16.0, -102.0, 18.0, -105.0, 20.0,
                -110.0, 24.0, -114.0, 29.0, -117.0, 33.0, -122.0, 37.0,
                -124.0, 46.0, -130.0, 54.0, -140.0, 60.0, -152.0, 60.0,
                -158.0, 58.0, -162.0, 61.0,
            )),
            Land(pts(
                -45.0, 60.0, -53.0, 64.0, -54.0, 68.0, -56.0, 71.0,
                -58.0, 76.0, -68.0, 80.0, -60.0, 82.0, -45.0, 83.0,
                -32.0, 83.0, -22.0, 80.0, -20.0, 76.0, -24.0, 72.0,
                -30.0, 68.0, -40.0, 63.0,
            )),
            Land(pts(
                -79.0, 9.0, -72.0, 12.0, -64.0, 10.0, -55.0, 6.0,
                -50.0, 0.0, -44.0, -3.0, -35.0, -8.0, -39.0, -13.0,
                -40.0, -22.0, -48.0, -26.0, -52.0, -33.0, -58.0, -39.0,
                -62.0, -41.0, -65.0, -45.0, -67.0, -50.0, -68.0, -55.0,
                -71.0, -54.0, -74.0, -50.0, -73.0, -44.0, -73.0, -37.0,
                -71.0, -30.0, -70.0, -20.0, -70.0, -18.0, -75.0, -15.0,
                -79.0, -8.0, -81.0, -4.0, -80.0, 1.0, -77.0, 4.0,
            )),
            Land(pts(
                -17.0, 15.0, -16.0, 21.0, -13.0, 27.0, -9.0, 31.0,
                -6.0, 35.0, 0.0, 36.0, 10.0, 37.0, 11.0, 34.0,
                20.0, 32.0, 30.0, 31.0, 32.0, 31.0, 34.0, 28.0,
                35.0, 24.0, 38.0, 22.0, 40.0, 15.0, 43.0, 12.0,
                48.0, 11.0, 51.0, 12.0, 48.0, 5.0, 42.0, -2.0,
                40.0, -10.0, 39.0, -18.0, 36.0, -22.0, 33.0, -26.0,
                28.0, -33.0, 20.0, -35.0, 17.0, -32.0, 15.0, -27.0,
                13.0, -18.0, 12.0, -10.0, 9.0, -1.0, 9.0, 4.0,
                4.0, 6.0, -2.0, 5.0, -8.0, 5.0, -13.0, 8.0,
            )),
            Land(pts(
                44.0, -16.0, 47.0, -15.0, 50.0, -18.0, 48.0, -24.0,
                45.0, -25.0, 44.0, -20.0,
            )),
            Land(pts(
                -9.0, 37.0, -9.0, 43.0, -2.0, 44.0, -1.0, 46.0,
                -5.0, 48.0, 0.0, 49.0, 2.0, 51.0, 5.0, 53.0,
                8.0, 55.0, 8.0, 57.0, 10.0, 59.0, 5.0, 60.0,
                5.0, 62.0, 10.0, 65.0, 14.0, 67.0, 18.0, 69.0,
                25.0, 71.0, 32.0, 70.0, 40.0, 68.0, 50.0, 69.0,
                60.0, 69.0, 70.0, 72.0, 80.0, 73.0, 90.0, 75.0,
                100.0, 77.0, 110.0, 74.0, 120.0, 73.0, 130.0, 72.0,
                140.0, 72.0, 150.0, 70.0, 160.0, 70.0, 170.0, 67.0,
                178.0, 65.0, 170.0, 60.0, 162.0, 60.0, 156.0, 52.0,
                142.0, 50.0, 141.0, 45.0, 135.0, 38.0, 127.0, 40.0,
                122.0, 38.0, 120.0, 34.0, 122.0, 31.0, 118.0, 25.0,
                110.0, 20.0, 108.0, 12.0, 104.0, 9.0, 101.0, 6.0,
                100.0, 8.0, 98.0, 13.0, 94.0, 17.0, 92.0, 21.0,
                88.0, 22.0, 86.0, 20.0, 80.0, 13.0, 77.0, 8.0,
                72.0, 19.0, 66.0, 25.0, 61.0, 25.0, 57.0, 27.0,
                52.0, 24.0, 59.0, 22.0, 55.0, 17.0, 45.0, 12.0,
                43.0, 12.0, 39.0, 20.0, 35.0, 28.0, 34.0, 31.0,
                36.0, 36.0, 30.0, 36.0, 27.0, 37.0, 23.0, 36.0,
                19.0, 40.0, 15.0, 38.0, 16.0, 40.0, 12.0, 44.0,
                7.0, 44.0, 3.0, 43.0, 0.0, 39.0, -2.0, 37.0,
                -6.0, 36.0,
            )),
            Land(pts(
                -5.0, 50.0, -3.0, 53.0, -5.0, 56.0, -3.0, 58.0,
                -1.0, 57.0, 0.0, 53.0, 1.0, 51.0,
            )),
            Land(pts(
                130.0, 31.0, 133.0, 34.0, 137.0, 35.0, 140.0, 36.0,
                141.0, 40.0, 142.0, 44.0, 140.0, 42.0, 139.0, 37.0,
                135.0, 34.0, 131.0, 33.0,
            )),
            Land(pts(
                95.0, 5.0, 100.0, 0.0, 104.0, -3.0, 106.0, -6.0,
                102.0, -4.0, 97.0, 2.0,
            )),
            Land(pts(
                109.0, 1.0, 113.0, 4.0, 117.0, 6.0, 119.0, 1.0,
                117.0, -3.0, 110.0, -3.0,
            )),
            Land(pts(
                131.0, -1.0, 138.0, -2.0, 146.0, -6.0, 150.0, -9.0,
                143.0, -8.0, 136.0, -4.0, 132.0, -4.0,
            )),
            Land(pts(
                113.0, -22.0, 114.0, -28.0, 115.0, -34.0, 118.0, -35.0,
                124.0, -33.0, 130.0, -32.0, 135.0, -35.0, 138.0, -36.0,
                140.0, -38.0, 145.0, -38.0, 150.0, -37.0, 153.0, -30.0,
                153.0, -25.0, 151.0, -20.0, 149.0, -15.0, 146.0, -11.0,
                142.0, -11.0, 142.0, -14.0, 141.0, -17.0, 136.0, -15.0,
                136.0, -12.0, 132.0, -11.0, 130.0, -13.0, 126.0, -14.0,
                122.0, -17.0, 118.0, -20.0,
            )),
            Land(pts(
                173.0, -35.0, 176.0, -38.0, 174.0, -41.0, 173.0, -39.0,
            )),
            Land(pts(
                167.0, -46.0, 171.0, -42.0, 174.0, -41.0, 169.0, -44.0,
            )),
            // Philippines (Luzon + Mindanao, simplified).
            Land(pts(
                120.0, 18.0, 122.0, 17.0, 122.0, 14.0, 121.0, 13.0,
                120.0, 14.0, 120.0, 16.0,
            )),
            Land(pts(
                122.0, 8.0, 124.0, 9.0, 126.0, 9.0, 126.0, 7.0,
                124.0, 6.0, 122.0, 7.0,
            )),
            // Antarctica: coast ring closed through the pole.
            Land(pts(
                -180.0, -72.0, -150.0, -74.0, -120.0, -73.0,
                -90.0, -72.0, -60.0, -68.0, -45.0, -70.0,
                -20.0, -71.0, 0.0, -70.0, 30.0, -69.0,
                60.0, -68.0, 90.0, -67.0, 120.0, -66.0,
                150.0, -68.0, 180.0, -72.0, 180.0, -90.0,
                -180.0, -90.0,
            )),
        )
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

        // (rxFrac, ryFrac, tiltDeg) per ring; static so
        // the animation frame allocates nothing.
        private val RINGS = floatArrayOf(
            0.98f, 0.62f, -18f,
            0.92f, 0.70f, 14f,
            1.0f, 0.55f, 32f,
        )
    }

    private val paint = Paint(Paint.ANTI_ALIAS_FLAG)
    private val scratchRect = RectF()
    private var cachedOrange = 0
    private var cachedGreen = 0
    private var colorsLoaded = false
    private var lastInvalidateMs = 0L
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
        if (mode == MODE_IDLE || !isAttachedToWindow ||
            windowVisibility != VISIBLE || !isShown
        ) {
            return
        }
        animator = ValueAnimator.ofFloat(phase, phase + 1f).apply {
            duration = if (mode == MODE_CONNECTING) 2600L else 9000L
            repeatCount = ValueAnimator.INFINITE
            interpolator = LinearInterpolator()
            addUpdateListener {
                phase = (it.animatedValue as Float) % 1f
                // 30 fps is plenty for a slow orbit and
                // halves redraw/battery vs vsync rate,
                // esp. the 9 s connected loop.
                val now = android.os.SystemClock.uptimeMillis()
                if (isShown && now - lastInvalidateMs >= 33L) {
                    lastInvalidateMs = now
                    invalidate()
                }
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

    override fun onWindowVisibilityChanged(visibility: Int) {
        super.onWindowVisibilityChanged(visibility)
        // Backgrounded app: the orbit kept animating (and
        // invalidating) while connected, for nobody.
        if (visibility != VISIBLE) { animator?.cancel(); animator = null }
        else updateAnimator()
    }

    override fun onDraw(canvas: Canvas) {
        super.onDraw(canvas)
        val cx = width / 2f; val cy = height / 2f
        val base = min(width, height) / 2f
        if (!colorsLoaded) {
            colorsLoaded = true
            cachedOrange =
                ContextCompat.getColor(context, R.color.ww_orange)
            cachedGreen =
                ContextCompat.getColor(context, R.color.ww_green)
        }
        val color = if (mode == MODE_CONNECTED) {
            cachedGreen
        } else {
            cachedOrange
        }
        // Horizontal reach: up to ~1.4x the disc radius where
        // the frame is wide, capped inside the view (rotated
        // extent + node glow) so nothing clips at the edges.
        val dp = resources.displayMetrics.density
        val rxBase = min(
            base * 1.42f,
            (width / 2f - 9f * dp).coerceAtLeast(base),
        )
        for (idx in RINGS.indices step 3) {
            val fx = RINGS[idx]
            val fy = RINGS[idx + 1]
            val angle = RINGS[idx + 2]
            val rx = rxBase * fx; val ry = base * fy
            paint.style = Paint.Style.STROKE
            paint.strokeWidth = 1.4f * dp
            paint.color = color
            paint.alpha = if (mode == MODE_IDLE) 90 else 190
            canvas.save()
            canvas.rotate(angle, cx, cy)
            scratchRect.set(cx - rx, cy - ry, cx + rx, cy + ry)
            canvas.drawOval(scratchRect, paint)
            canvas.restore()
            // Travelling node on each ring.
            val a = (phase + (idx / 3) * 0.37f) * Math.PI * 2
            val lx = cos(a) * rx; val ly = sin(a) * ry
            val rad = Math.toRadians(angle.toDouble())
            val x = cx + (lx * cos(rad) - ly * sin(rad)).toFloat()
            val y = cy + (lx * sin(rad) + ly * cos(rad)).toFloat()
            paint.style = Paint.Style.FILL
            paint.alpha = 255
            canvas.drawCircle(x, y, 2.8f * dp, paint)
            paint.alpha = 70
            canvas.drawCircle(x, y, 6f * dp, paint)
            paint.alpha = 255
        }
    }
}
