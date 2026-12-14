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
import app.wallweb.vpn.vpngate.VpnGateCountry
import kotlin.math.cos
import kotlin.math.min
import kotlin.math.sin

/**
 * Home world map, borderless (Farham 2026-12-14: no frame —
 * it blends into the home background): aurora glows, a
 * starfield, curved graticule ellipses, tilted orbit rings,
 * dashed hub-to-hub links, gradient-filled continents with a
 * glossy orange outline, a dot-matrix land texture, faint
 * country-border detail and many island marks. Drawn with Canvas
 * from the embedded simplified lon/lat outlines below — no
 * bitmap, no network, static: it redraws only when the exit
 * country changes (zero idle battery).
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
    private val ovalRect = RectF()
    private var cachedOrange = 0
    private var cachedOrangeNight: Boolean? = null
    // Dot-matrix land texture cache (x,y pairs in view
    // px), rebuilt only when the view size changes:
    // point-in-polygon over a 2.2-degree grid is a few
    // ms once, zero per redraw after that.
    private var dotCache: FloatArray? = null
    private var dotCacheKey: String? = null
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
        // Floor only: even 96dp overrode the flexible
        // weight slot when route+notice+target-country+
        // tested-methods rows were all visible, cutting
        // the bottom button in half (v1.0.5 screenshot).
        // The slot normally gives far more; this floor
        // just keeps the map present when squeezed.
        // Fixed map height comes from the layout
        // (224dp portrait / 180dp landscape, Farham
        // 2026-12-13) and never changes with rows.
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
        // in the flexible slot; on short/landscape slots it
        // fills the height instead. Always wider and taller
        // than the connect disc below it.
        // Bigger map (v1.0.4): taller card, tighter
        // padding, continents fill the card.
        // Borderless: no card, no frame, no fill — the
        // map floats on the home background in both
        // themes (fixed 224dp slot from the layout).
        cardRect.set(0f, 0f, w, h)
        // Preserve the lon/lat aspect (355 x 146 degrees):
        // filling the card stretched continents ~30% tall
        // and turned Greenland into a diamond.
        val availW = cardRect.width() - 4f * dp
        val availH = cardRect.height() - 4f * dp
        val mapW = min(availW, availH * 2.43f)
        val mapH = mapW / 2.43f
        val mapLeft = cardRect.left + (cardRect.width() - mapW) / 2f
        val mapTop = cardRect.top + (cardRect.height() - mapH) / 2f
        mapRect.set(mapLeft, mapTop, mapLeft + mapW, mapTop + mapH)

        // No card fill/shadow/clip: glows and rings fade
        // into the background; the view bounds clip.

        // Aurora glows: orange over Europe/Middle East,
        // violet over the Americas, teal over Asia-Pacific.
        fun glow(lon: Double, lat: Double, color: Int, alpha: Int) {
            val (gx, gy) = project(lon, lat, mapRect)
            val gr = cardRect.width() * 0.44f
            paint.style = Paint.Style.FILL
            paint.shader = RadialGradient(
                gx, gy, gr,
                intArrayOf(
                    Color.argb(
                        alpha, Color.red(color),
                        Color.green(color), Color.blue(color),
                    ),
                    Color.argb(0, 0, 0, 0),
                ),
                floatArrayOf(0f, 1f), Shader.TileMode.CLAMP,
            )
            canvas.drawCircle(gx, gy, gr, paint)
            paint.shader = null
        }
        glow(-100.0, 52.0, 0xFF7C4DFF.toInt(), if (isNight) 42 else 20)
        glow(118.0, -12.0, 0xFF00C2A8.toInt(), if (isNight) 34 else 18)
        glow(35.0, 38.0, orange, if (isNight) 52 else 36)

        // Starfield: deterministic sparkle (same sky every
        // draw, no allocation, no animation). A few stars
        // get a tiny cross flare.
        paint.style = Paint.Style.FILL
        paint.color = if (isNight) Color.WHITE else orange
        var seed = 987654321
        for (i in 0 until 90) {
            seed = seed * 1103515245 + 12345
            val fx = ((seed ushr 9) % 1000) / 1000f
            seed = seed * 1103515245 + 12345
            val fy = ((seed ushr 9) % 1000) / 1000f
            val sx = cardRect.left + fx * cardRect.width()
            val sy = cardRect.top + fy * cardRect.height()
            paint.alpha = (if (isNight) 40 else 22) + (i % 5) * 22
            canvas.drawCircle(sx, sy, (0.55f + (i % 3) * 0.3f) * dp, paint)
            if (i % 18 == 0) {
                paint.style = Paint.Style.STROKE
                paint.strokeWidth = 0.7f * dp
                val arm = 3.2f * dp
                canvas.drawLine(sx - arm, sy, sx + arm, sy, paint)
                canvas.drawLine(sx, sy - arm, sx, sy + arm, paint)
                paint.style = Paint.Style.FILL
            }
        }
        paint.alpha = 255

        // Faint straight graticule, then curved longitude /
        // latitude ellipses over it for a globe feel.
        paint.style = Paint.Style.STROKE
        paint.strokeWidth = 0.6f * dp
        paint.color = orange
        paint.alpha = if (isNight) 12 else 18
        // Finer graticule (v1.0.4 detail): every 15°.
        for (lon in -165..180 step 15) {
            val (x, _) = project(lon.toDouble(), 0.0, mapRect)
            paint.alpha = if (lon % 45 == 0) {
                if (isNight) 20 else 26
            } else {
                if (isNight) 8 else 12
            }
            canvas.drawLine(x, mapRect.top, x, mapRect.bottom, paint)
        }
        paint.alpha = if (isNight) 12 else 18
        for (lat in -60..75 step 15) {
            val (_, y) = project(0.0, lat.toDouble(), mapRect)
            canvas.drawLine(mapRect.left, y, mapRect.right, y, paint)
        }
        val mcx = mapRect.centerX(); val mcy = mapRect.centerY()
        paint.strokeWidth = 0.8f * dp
        paint.alpha = if (isNight) 34 else 42
        for (f in floatArrayOf(0.16f, 0.30f, 0.44f)) {
            ovalRect.set(
                mcx - mapRect.width() * f, mapRect.top,
                mcx + mapRect.width() * f, mapRect.bottom,
            )
            canvas.drawOval(ovalRect, paint)
        }
        for (f in floatArrayOf(0.20f, 0.36f)) {
            ovalRect.set(
                mapRect.left, mcy - mapRect.height() * f,
                mapRect.right, mcy + mapRect.height() * f,
            )
            canvas.drawOval(ovalRect, paint)
        }
        // Equator: brighter, dashed.
        val (_, eqY) = project(0.0, 0.0, mapRect)
        paint.alpha = if (isNight) 70 else 80
        paint.pathEffect = DashPathEffect(
            floatArrayOf(4f * dp, 4f * dp), 0f,
        )
        canvas.drawLine(mapRect.left, eqY, mapRect.right, eqY, paint)
        paint.pathEffect = null
        paint.alpha = 255

        // Continents: amber gradient fill, glowing orange
        // outline with a white gloss pass on top.
        // Antarctica is skipped (cropped out).
        val landShader = LinearGradient(
            0f, mapRect.top, 0f, mapRect.bottom,
            if (isNight) 0x4DFF8A2A else 0xF2FBE8CC.toInt(),
            if (isNight) 0x1AFF5E00 else 0xD9F6D9B8.toInt(),
            Shader.TileMode.CLAMP,
        )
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
            paint.shader = landShader
            paint.alpha = 255
            canvas.drawPath(path, paint)
            paint.shader = null
            paint.style = Paint.Style.STROKE
            paint.strokeJoin = Paint.Join.ROUND
            paint.color = orange
            paint.strokeWidth = 3.4f * dp
            paint.alpha = if (isNight) 48 else 34
            canvas.drawPath(path, paint)
            paint.strokeWidth = 1.2f * dp
            paint.alpha = if (isNight) 235 else 220
            canvas.drawPath(path, paint)
            paint.color = Color.WHITE
            paint.strokeWidth = 0.45f * dp
            paint.alpha = if (isNight) 90 else 130
            canvas.drawPath(path, paint)
            paint.alpha = 255
        }

        // Dot-matrix land texture + faint country borders
        // (Farham 2026-12-14: map had no detail). Dots sit
        // inside the continent outlines on a 2.2-degree
        // grid — cached per size, static redraw only.
        val dotKey = "${width}x$height"
        if (dotCacheKey != dotKey) {
            dotCacheKey = dotKey
            val pts = ArrayList<Float>(4096)
            var lon = LON_MIN + 1.0
            while (lon < LON_MAX) {
                var lat = LAT_MIN + 6.0
                while (lat < LAT_MAX) {
                    if (CONTINENTS.any { land ->
                            land.points.none { it.second < -60.0 } &&
                                pointInLand(lon, lat, land.points)
                        }
                    ) {
                        val (x, y) = project(lon, lat, mapRect)
                        pts.add(x); pts.add(y)
                    }
                    lat += 2.2
                }
                lon += 2.2
            }
            dotCache = pts.toFloatArray()
        }
        paint.style = Paint.Style.FILL
        paint.shader = null
        paint.color = orange
        paint.alpha = if (isNight) 96 else 78
        dotCache?.let { dots ->
            var i = 0
            while (i + 1 < dots.size) {
                canvas.drawCircle(
                    dots[i], dots[i + 1], 0.95f * dp, paint,
                )
                i += 2
            }
        }
        // Country-border detail: short faint segments
        // (Europe, Iran's neighbours, South/East Asia,
        // Americas, Africa) — suggestion of borders at
        // phone size, not a survey map.
        paint.style = Paint.Style.STROKE
        paint.strokeWidth = 0.55f * dp
        paint.color = if (isNight) Color.WHITE else 0xFF8A4B12.toInt()
        paint.alpha = if (isNight) 42 else 52
        for (i in BORDERS.indices step 4) {
            val (x1, y1) = project(
                BORDERS[i].toDouble(),
                BORDERS[i + 1].toDouble(), mapRect,
            )
            val (x2, y2) = project(
                BORDERS[i + 2].toDouble(),
                BORDERS[i + 3].toDouble(), mapRect,
            )
            canvas.drawLine(x1, y1, x2, y2, paint)
        }
        paint.alpha = 255

        // Island detail (v1.0.4): small land ellipses the
        // simplified outlines miss — Iceland, Cuba,
        // Sri Lanka, Taiwan, Hainan, Sakhalin, Tasmania,
        // Cyprus, Sicily, Sardinia, Corsica, Ireland,
        // Hokkaido, Sulawesi, Java, Timor, Falklands.
        paint.style = Paint.Style.FILL
        paint.shader = landShader
        paint.alpha = 255
        for (i in ISLANDS.indices step 4) {
            val (ix, iy) = project(
                ISLANDS[i].toDouble(),
                ISLANDS[i + 1].toDouble(), mapRect,
            )
            val iw = ISLANDS[i + 2] * dp
            val ih = ISLANDS[i + 3] * dp
            ovalRect.set(ix - iw, iy - ih, ix + iw, iy + ih)
            canvas.drawOval(ovalRect, paint)
        }
        paint.shader = null
        paint.style = Paint.Style.STROKE
        paint.color = orange
        paint.strokeWidth = 0.8f * dp
        paint.alpha = if (isNight) 200 else 190
        for (i in ISLANDS.indices step 4) {
            val (ix, iy) = project(
                ISLANDS[i].toDouble(),
                ISLANDS[i + 1].toDouble(), mapRect,
            )
            val iw = ISLANDS[i + 2] * dp
            val ih = ISLANDS[i + 3] * dp
            ovalRect.set(ix - iw, iy - ih, ix + iw, iy + ih)
            canvas.drawOval(ovalRect, paint)
        }
        paint.alpha = 255

        // Tilted orbit rings sweeping across the card, with
        // glowing nodes — echoes the connect-button orbit.
        paint.style = Paint.Style.STROKE
        val ccx = cardRect.centerX(); val ccy = cardRect.centerY()
        val rings = arrayOf(
            Triple(0.54f, 0.36f, -14f) to orange,
            Triple(0.50f, 0.44f, 11f) to
                if (isNight) 0xFF9D7BFF.toInt() else 0xFFB07FE8.toInt(),
        )
        for ((ring, ringColor) in rings) {
            val rx = cardRect.width() * ring.first
            val ry = cardRect.height() * ring.second
            paint.color = ringColor
            paint.strokeWidth = 1.1f * dp
            paint.alpha = if (isNight) 84 else 72
            canvas.save()
            canvas.rotate(ring.third, ccx, ccy)
            ovalRect.set(ccx - rx, ccy - ry, ccx + rx, ccy + ry)
            canvas.drawOval(ovalRect, paint)
            canvas.restore()
            paint.alpha = 255
            val a = Math.toRadians((ring.third + 38f).toDouble())
            val lx = cos(a) * rx; val ly = sin(a) * ry
            val rad = Math.toRadians(ring.third.toDouble())
            val nx = ccx + (lx * cos(rad) - ly * sin(rad)).toFloat()
            val ny = ccy + (lx * sin(rad) + ly * cos(rad)).toFloat()
            drawGlowDot(canvas, nx, ny, ringColor, dp, coreDp = 1.8f)
        }

        // Dashed links between major hubs.
        paint.style = Paint.Style.STROKE
        paint.strokeCap = Paint.Cap.ROUND
        paint.color = orange
        paint.strokeWidth = 0.9f * dp
        paint.alpha = if (isNight) 66 else 58
        paint.pathEffect = DashPathEffect(
            floatArrayOf(3f * dp, 3.4f * dp), 0f,
        )
        for (i in HUB_LINKS.indices step 2) {
            val a = HUB_LINKS[i] * 2; val b = HUB_LINKS[i + 1] * 2
            val (x1, y1) = project(
                HUBS[a].toDouble(), HUBS[a + 1].toDouble(), mapRect,
            )
            val (x2, y2) = project(
                HUBS[b].toDouble(), HUBS[b + 1].toDouble(), mapRect,
            )
            val dist = kotlin.math.hypot(x2 - x1, y2 - y1)
            scratchPath.reset()
            scratchPath.moveTo(x1, y1)
            scratchPath.quadTo(
                (x1 + x2) / 2f,
                min(y1, y2) - dist * 0.16f,
                x2, y2,
            )
            canvas.drawPath(scratchPath, paint)
        }
        paint.pathEffect = null
        paint.alpha = 255

        // Glowing hub dots.
        paint.style = Paint.Style.FILL
        for (i in HUBS.indices step 2) {
            val (x, y) = project(
                HUBS[i].toDouble(), HUBS[i + 1].toDouble(), mapRect,
            )
            drawGlowDot(canvas, x, y, orange, dp, coreDp = 1.5f)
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

        // No pin for an IR exit: it would sit on top of
        // the Iran home dot (same place, double marker).
        if (exitPoint != null && exitCountry != "IR") {
            drawPin(
                canvas, exitPoint.first, exitPoint.second, orange, dp,
            )
        }
        // Exit flag on the map while connected (Farham
        // 2026-12-14): pill above the pin, or above the
        // home dot for an honest Iran exit. Inside the
        // fixed map card — no layout growth. Drawn after
        // the sheen below via drawFlagLate values.
        val flagCode = exitCountry
        val flagAt: Pair<Float, Float>? = when {
            flagCode == null || flagCode.length != 2 -> null
            exitPoint != null && flagCode != "IR" ->
                exitPoint.first to exitPoint.second - 26f * dp
            flagCode == "IR" -> homeX to homeY - 18f * dp
            else -> null
        }

        if (flagCode != null && flagAt != null) {
            drawFlag(canvas, flagAt.first, flagAt.second, flagCode, dp)
        }

    }

    /** Ray-cast point-in-polygon on (lon, lat) pairs. */
    private fun pointInLand(
        lon: Double, lat: Double,
        points: List<Pair<Double, Double>>,
    ): Boolean {
        var inside = false
        var j = points.size - 1
        for (i in points.indices) {
            val (xi, yi) = points[i]
            val (xj, yj) = points[j]
            if ((yi > lat) != (yj > lat) &&
                lon < (xj - xi) * (lat - yi) / (yj - yi) + xi
            ) {
                inside = !inside
            }
            j = i
        }
        return inside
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
        paint.style = Paint.Style.STROKE
        paint.strokeWidth = 0.7f * dp
        paint.alpha = 64
        canvas.drawCircle(x, y, coreDp * 2.7f * dp, paint)
        paint.style = Paint.Style.FILL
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
        paint.color = Color.WHITE
        paint.strokeWidth = 0.7f * dp
        paint.alpha = 190
        canvas.drawPath(path, paint)
        paint.pathEffect = null
        paint.alpha = 255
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


    private val flagPaint = Paint(Paint.ANTI_ALIAS_FLAG)

    /** Flag emoji in a pill, clamped inside the card so
     *  edge exits (US/JP) never clip it; readable on
     *  both themes via the pill backing. */
    private fun drawFlag(
        canvas: Canvas, cx: Float, cy: Float,
        code: String, dp: Float,
    ) {
        val flag = VpnGateCountry.flagEmoji(code)
        flagPaint.style = Paint.Style.FILL
        flagPaint.textSize = 17f * dp
        flagPaint.textAlign = Paint.Align.CENTER
        val tw = flagPaint.measureText(flag)
        val pillW = tw + 10f * dp
        val pillH = 23f * dp
        val left = (cx - pillW / 2f).coerceIn(
            cardRect.left + 3f * dp,
            cardRect.right - pillW - 3f * dp,
        )
        val top = (cy - pillH / 2f).coerceIn(
            cardRect.top + 3f * dp,
            cardRect.bottom - pillH - 3f * dp,
        )
        ovalRect.set(left, top, left + pillW, top + pillH)
        flagPaint.color = if (night) {
            Color.argb(215, 24, 22, 38)
        } else {
            Color.argb(225, 255, 255, 255)
        }
        canvas.drawRoundRect(ovalRect, pillH / 2f, pillH / 2f, flagPaint)
        flagPaint.style = Paint.Style.STROKE
        flagPaint.strokeWidth = 1f * dp
        flagPaint.color = Color.argb(if (night) 160 else 120, 255, 140, 40)
        canvas.drawRoundRect(ovalRect, pillH / 2f, pillH / 2f, flagPaint)
        flagPaint.style = Paint.Style.FILL
        val fm = flagPaint.fontMetrics
        canvas.drawText(
            flag, left + pillW / 2f,
            top + pillH / 2f - (fm.ascent + fm.descent) / 2f,
            flagPaint,
        )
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
         *  reference. Iran itself is the home dot (no hub
         *  on top of it); no RU/CN hubs — those exits are
         *  excluded app-wide, so the map must not mark
         *  them as destinations. */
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
            139.7f, 35.7f,  // Tokyo
            151.2f, -33.9f, // Sydney
            -74.0f, 40.7f,  // New York
            -87.6f, 41.9f,  // Chicago
            -118.2f, 34.1f, // Los Angeles
            -46.6f, -23.5f, // Sao Paulo
            28.0f, -26.2f,  // Johannesburg
            -3.7f, 40.4f,   // Madrid
            18.1f, 59.3f,   // Stockholm
            23.7f, 38.0f,   // Athens
            44.4f, 33.3f,   // Baghdad
            58.4f, 23.6f,   // Muscat
            85.3f, 27.7f,   // Kathmandu
            100.5f, 13.8f,  // Bangkok
            106.7f, 10.8f,  // Ho Chi Minh
            126.9f, 37.6f,  // Seoul
            115.9f, -31.9f, // Perth
            174.8f, -41.3f, // Wellington
            -99.1f, 19.4f,  // Mexico City
            -58.4f, -34.6f, // Buenos Aires
            -70.7f, -33.4f, // Santiago
            -79.4f, 43.7f,  // Toronto
            -122.4f, 37.8f, // San Francisco
            3.4f, 6.5f,     // Lagos
            36.8f, -1.3f,   // Nairobi
            19.1f, 47.5f,   // Budapest
            25.6f, 45.7f,   // Bucharest
            30.5f, 50.4f,   // Kyiv
            44.4f, 40.2f,   // Yerevan
            49.9f, 40.4f,   // Baku
            60.6f, 41.3f,   // Tashkent
            74.6f, 42.9f,   // Bishkek
            77.2f, 28.6f,   // Delhi
            80.3f, 13.1f,   // Chennai
            88.4f, 22.6f,   // Kolkata
            96.2f, 16.8f,   // Yangon
            101.7f, 3.1f,   // Kuala Lumpur
            106.8f, -6.2f,  // Jakarta
            121.0f, 14.6f,  // Manila
            127.0f, 37.6f,  // Seoul (dup-safe glow)
            135.5f, 34.7f,  // Osaka
            145.0f, -37.8f, // Melbourne
            153.0f, -27.5f, // Brisbane
            -43.2f, -22.9f, // Rio
            -74.1f, 4.7f,   // Bogota
            -77.0f, -12.0f, // Lima
            -90.5f, 14.6f,  // Guatemala
            -103.3f, 20.7f, // Guadalajara
            -95.4f, 29.8f,  // Houston
            -84.4f, 33.7f,  // Atlanta
            -71.1f, 42.4f,  // Boston
            31.6f, -17.8f,  // Harare
            13.2f, -8.8f,   // Luanda
            -7.6f, 33.6f,   // Casablanca
            10.2f, 36.8f,   // Tunis
            32.6f, 15.6f,   // Khartoum
            38.8f, 9.0f,    // Addis Ababa
        )

        /** Island ellipses (lon, lat, rxDp, ryDp). */
        val ISLANDS = floatArrayOf(
            -18.0f, 65.0f, 4.5f, 2.2f,   // Iceland
            -78.0f, 21.5f, 5.0f, 1.4f,   // Cuba
            80.7f, 7.9f, 1.6f, 2.4f,     // Sri Lanka
            121.0f, 23.7f, 1.3f, 2.2f,   // Taiwan
            109.7f, 19.2f, 1.8f, 1.4f,   // Hainan
            142.7f, 49.5f, 1.5f, 4.0f,   // Sakhalin
            146.6f, -42.0f, 2.2f, 1.8f,  // Tasmania
            33.0f, 35.1f, 2.0f, 1.2f,    // Cyprus
            14.2f, 37.6f, 2.6f, 1.4f,    // Sicily
            9.0f, 40.1f, 1.8f, 2.4f,     // Sardinia
            9.2f, 42.2f, 1.4f, 1.9f,     // Corsica
            -8.2f, 53.2f, 2.2f, 2.0f,    // Ireland
            142.5f, 43.4f, 2.6f, 2.0f,   // Hokkaido
            120.4f, -1.9f, 2.6f, 2.6f,   // Sulawesi
            110.0f, -7.4f, 5.5f, 1.3f,   // Java
            125.5f, -9.5f, 3.0f, 1.1f,   // Timor
            -58.5f, -51.7f, 2.4f, 1.2f,  // Falklands
            47.5f, -18.9f, 0.1f, 0.1f,   // (Madagascar drawn)
            -17.0f, 32.7f, 1.2f, 0.9f,   // Madeira
            55.5f, -4.7f, 1.0f, 0.8f,    // Seychelles
            -56.0f, 49.0f, 2.6f, 1.8f,   // Newfoundland
            -77.0f, 25.0f, 2.2f, 1.0f,   // Bahamas
            -66.5f, 18.2f, 2.0f, 0.9f,   // Puerto Rico
            -90.5f, -0.7f, 1.4f, 1.0f,   // Galapagos
            -15.6f, 28.1f, 1.6f, 1.0f,   // Canary
            2.9f, 39.6f, 1.6f, 1.0f,     // Balearic
            24.8f, 35.2f, 2.4f, 0.8f,    // Crete
            28.2f, 36.2f, 1.0f, 0.8f,    // Rhodes
            14.4f, 35.9f, 0.9f, 0.7f,    // Malta
            73.5f, 3.2f, 0.8f, 1.6f,     // Maldives
            92.9f, 11.7f, 1.0f, 2.2f,    // Andaman
            117.0f, 9.5f, 1.2f, 2.6f,    // Palawan
            128.0f, -1.5f, 1.8f, 1.6f,   // Halmahera
            150.0f, -5.5f, 2.6f, 1.2f,   // New Britain
            160.0f, -9.5f, 2.4f, 1.0f,   // Solomon Is.
            178.0f, -17.8f, 1.6f, 1.2f,  // Fiji
            -171.8f, -13.8f, 1.4f, 1.0f, // Samoa
            -157.0f, 20.9f, 1.8f, 1.1f,  // Hawaii
            15.6f, 78.2f, 2.2f, 1.4f,    // Svalbard
            56.0f, 73.5f, 2.6f, 1.6f,    // Novaya Zemlya
            156.5f, 50.8f, 1.2f, 2.4f,   // Kuril
            126.5f, 33.4f, 1.1f, 0.8f,   // Jeju
            127.8f, 26.3f, 1.0f, 1.4f,   // Okinawa
            39.3f, -6.8f, 1.0f, 1.4f,    // Zanzibar
            43.9f, -11.9f, 1.1f, 0.9f,   // Comoros
            57.5f, -20.2f, 1.0f, 0.9f,  // Mauritius
            -28.0f, 38.6f, 1.5f, 0.9f,   // Azores
            -64.8f, 32.3f, 0.9f, 0.7f,   // Bermuda
            -125.5f, 49.6f, 2.0f, 1.6f,  // Vancouver I.
            -153.0f, 57.8f, 1.8f, 1.2f,  // Kodiak
            -73.8f, -42.6f, 1.2f, 2.4f,  // Chiloe
            51.5f, 26.2f, 0.9f, 1.2f,    // Qatar/Bahrain
            35.5f, 33.9f, 0.7f, 0.7f,    // Beirut coast mark
        )

        /** Faint border segments (lon1, lat1, lon2, lat2):
         *  approximate country borders for detail. */
        val BORDERS = floatArrayOf(
            // Europe
            -2f, 43f, 3f, 42f,  6f, 49f, 8f, 47f,
            8f, 47f, 13f, 47f,  14f, 50f, 19f, 52f,
            19f, 52f, 23f, 54f,  24f, 58f, 28f, 59f,
            21f, 45f, 28f, 45f,  22f, 41f, 28f, 41f,
            10f, 46f, 18f, 46f,  12f, 44f, 18f, 42f,
            -9f, 37f, -7f, 44f,  5f, 43f, 7f, 44f,
            18f, 56f, 21f, 60f,  24f, 65f, 31f, 70f,
            // Middle East / Iran neighbours
            44f, 37f, 48f, 30f,  48f, 30f, 54f, 26f,
            54f, 26f, 61f, 25f,  61f, 25f, 66f, 29f,
            66f, 29f, 70f, 35f,  70f, 35f, 74f, 37f,
            44f, 37f, 44f, 42f,  39f, 42f, 44f, 37f,
            36f, 36f, 42f, 37f,  35f, 31f, 39f, 32f,
            39f, 32f, 48f, 30f,  43f, 12f, 55f, 17f,
            55f, 17f, 59f, 22f,  34f, 31f, 35f, 28f,
            // South / East Asia (no RU/CN hubs; borders only)
            70f, 35f, 78f, 35f,  78f, 35f, 88f, 28f,
            88f, 28f, 92f, 22f,  92f, 22f, 94f, 17f,
            68f, 24f, 72f, 20f,  80f, 13f, 80f, 22f,
            72f, 20f, 80f, 22f,  88f, 22f, 89f, 26f,
            98f, 16f, 101f, 6f,  100f, 8f, 104f, 9f,
            104f, 9f, 108f, 12f,  108f, 12f, 107f, 17f,
            127f, 40f, 129f, 38f,  122f, 38f, 127f, 40f,
            95f, 29f, 97f, 28f,  85f, 28f, 88f, 28f,
            // Americas
            -125f, 49f, -95f, 49f,  -95f, 49f, -75f, 45f,
            -117f, 33f, -106f, 32f,  -106f, 32f, -97f, 26f,
            -83f, 9f, -77f, 7f,  -72f, 12f, -60f, 8f,
            -70f, -18f, -70f, -30f,  -58f, -22f, -58f, -34f,
            -52f, -33f, -58f, -39f,  -66f, 0f, -60f, -10f,
            -60f, -10f, -58f, -22f,  -75f, -5f, -70f, -18f,
            // Africa
            -6f, 35f, 10f, 37f,  10f, 32f, 20f, 32f,
            20f, 32f, 25f, 22f,  25f, 22f, 32f, 22f,
            32f, 22f, 35f, 12f,  35f, 12f, 42f, 12f,
            42f, 12f, 48f, 11f,  33f, -2f, 40f, -10f,
            13f, -18f, 20f, -22f,  20f, -22f, 28f, -26f,
            28f, -26f, 33f, -26f,  9f, 4f, 14f, 4f,
            -8f, 5f, -2f, 5f,  4f, 6f, 9f, 4f,
            22f, 10f, 22f, 22f,  14f, 4f, 22f, 10f,
        )

        /** Hub index pairs joined by dashed links. */
        val HUB_LINKS = intArrayOf(
            17, 0,   // New York - London
            0, 7,    // London - Istanbul
            6, 8,    // Rome - Cairo
            7, 10,   // Istanbul - Dubai
            10, 12,  // Dubai - Mumbai
            12, 14,  // Mumbai - Singapore
            14, 15,  // Singapore - Tokyo
            19, 15,  // Los Angeles - Tokyo
            20, 21,  // Sao Paulo - Johannesburg
            16, 14,  // Sydney - Singapore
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
                -92.0, 66.0, -94.0, 69.0, -90.0, 72.0, -85.0, 70.0,
                -82.0, 66.0, -78.0, 62.0, -80.0, 58.0, -84.0, 55.0,
                -82.0, 52.0, -79.0, 51.0, -76.0, 55.0, -72.0, 58.0,
                -68.0, 58.0, -65.0, 52.0, -64.0, 49.0, -60.0, 46.0,
                -66.0, 45.0, -70.0, 44.0, -71.0, 42.0, -74.0, 40.0,
                -75.0, 38.0, -76.0, 35.0, -79.0, 33.0, -81.0, 31.0,
                -80.0, 27.0, -81.0, 25.0, -82.0, 28.0, -84.0, 30.0,
                -87.0, 30.0, -89.0, 29.0, -92.0, 29.0, -94.0, 29.0,
                -97.0, 26.0,
                -97.0, 22.0, -94.0, 18.0, -90.0, 21.0, -87.0, 21.0,
                -88.0, 16.0, -83.0, 9.0, -79.0, 9.0, -83.0, 15.0,
                -92.0, 15.0, -97.0, 16.0, -102.0, 18.0, -105.0, 20.0,
                -110.0, 24.0, -112.0, 27.0, -114.0, 30.0,
                -117.0, 33.0, -120.0, 34.0, -122.0, 37.0,
                -124.0, 40.0, -124.0, 46.0, -123.0, 49.0,
                -128.0, 51.0, -132.0, 55.0, -137.0, 58.0,
                -145.0, 60.0, -152.0, 60.0, -156.0, 58.0,
                -158.0, 56.0, -162.0, 58.0, -165.0, 60.0,
                -162.0, 62.0,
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
                20.0, 32.0, 25.0, 32.0, 30.0, 31.0, 32.0, 31.0,
                34.0, 28.0, 35.0, 24.0, 37.0, 22.0, 38.0, 20.0,
                40.0, 15.0, 41.0, 13.0, 43.0, 12.0, 45.0, 11.0,
                48.0, 11.0, 51.0, 12.0, 50.0, 10.0, 48.0, 5.0,
                46.0, 2.0, 42.0, -2.0,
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
                8.0, 55.0, 8.0, 57.0, 10.0, 57.0, 12.0, 56.0,
                18.0, 56.0, 21.0, 55.0, 21.0, 60.0, 23.0, 64.0,
                25.0, 66.0, 23.0, 61.0, 18.0, 59.0, 12.0, 59.0,
                10.0, 59.0, 5.0, 60.0, 5.0, 62.0, 8.0, 64.0,
                11.0, 65.0, 14.0, 67.0, 18.0, 69.0,
                25.0, 71.0, 32.0, 70.0, 40.0, 68.0, 50.0, 69.0,
                60.0, 69.0, 70.0, 72.0, 80.0, 73.0, 90.0, 75.0,
                100.0, 77.0, 110.0, 74.0, 120.0, 73.0, 130.0, 72.0,
                140.0, 72.0, 150.0, 70.0, 160.0, 70.0, 170.0, 67.0,
                178.0, 65.0, 170.0, 60.0, 162.0, 60.0, 156.0, 52.0,
                142.0, 50.0, 141.0, 46.0, 140.0, 42.0,
                135.0, 38.0, 130.0, 38.0, 127.0, 40.0,
                126.0, 38.0, 122.0, 38.0, 120.0, 35.0,
                122.0, 31.0, 120.0, 28.0, 118.0, 25.0,
                114.0, 22.0, 110.0, 20.0, 108.0, 16.0,
                109.0, 12.0, 106.0, 9.0, 104.0, 8.0,
                101.0, 6.0, 100.0, 8.0, 99.0, 10.0,
                98.0, 13.0, 96.0, 16.0, 94.0, 17.0,
                92.0, 21.0, 89.0, 22.0, 86.0, 20.0,
                82.0, 16.0, 80.0, 13.0, 78.0, 9.0,
                77.0, 8.0, 75.0, 12.0, 72.0, 19.0,
                70.0, 22.0, 66.0, 25.0, 62.0, 25.0,
                61.0, 25.0, 57.0, 27.0, 56.0, 27.0,
                54.0, 26.0, 51.0, 28.0, 49.0, 30.0,
                48.0, 30.0, 50.0, 26.0, 52.0, 24.0,
                56.0, 24.0, 59.0, 22.0, 58.0, 20.0,
                55.0, 17.0, 52.0, 15.0, 48.0, 14.0,
                45.0, 12.0, 43.0, 12.0, 42.0, 15.0,
                39.0, 20.0, 37.0, 24.0, 35.0, 28.0,
                34.0, 28.0, 34.0, 31.0, 36.0, 36.0,
                33.0, 36.0, 30.0, 36.0, 27.0, 37.0,
                26.0, 38.0, 23.0, 36.0, 22.0, 37.0,
                19.0, 40.0, 18.0, 40.0, 16.0, 38.0,
                16.0, 40.0, 15.0, 40.0, 12.0, 44.0,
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
                140.0, -38.0, 144.0, -38.0, 147.0, -38.0,
                150.0, -37.0, 151.0, -34.0, 153.0, -30.0,
                153.0, -27.0, 151.0, -24.0, 149.0, -20.0,
                146.0, -19.0, 146.0, -15.0, 144.0, -13.0,
                142.0, -11.0, 142.0, -14.0, 141.0, -17.0,
                139.0, -17.0, 136.0, -15.0, 136.0, -12.0,
                134.0, -12.0, 132.0, -11.0, 130.0, -12.0,
                128.0, -14.0, 126.0, -14.0,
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
                // Connecting: 30 fps. Connected: the
                // 9 s loop needs only ~15 fps; halving
                // redraws again is free battery while
                // Home sits open connected.
                val now = android.os.SystemClock.uptimeMillis()
                val frameMs =
                    if (mode == MODE_CONNECTED) 66L else 33L
                if (isShown && now - lastInvalidateMs >= frameMs) {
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
