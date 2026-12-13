package app.wallweb.vpn.ui

import android.animation.ValueAnimator
import android.content.Context
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.DashPathEffect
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
import kotlin.math.acos
import kotlin.math.cos
import kotlin.math.min
import kotlin.math.sin
import kotlin.random.Random

/**
 * Home globe (v0.7.28 redesign): a real world map drawn on a
 * sphere with Canvas — embedded simplified continent outlines
 * (lon/lat polygons below), orthographic projection, limb
 * clipping. No image assets, no network, static: it redraws
 * only when the exit country changes (zero idle battery cost).
 *
 * When connected, the globe rotates so both Iran and the exit
 * country are visible, with a glowing great-circle arc from
 * Iran to a pin at the exit country's centroid
 * ([CountryCentroids]). Disconnected it rests centred on
 * Africa/Europe/Asia with a small home dot on Iran.
 */
class GlobeView @JvmOverloads constructor(
    context: Context, attrs: AttributeSet? = null,
) : View(context, attrs) {

    private val paint = Paint(Paint.ANTI_ALIAS_FLAG)
    // Reused scratch: onDraw allocated a Path/RectF per
    // ring/pin/line and re-rolled 50 stars every redraw.
    private val scratchPath = Path()
    private val scratchRect = RectF()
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

    // View centre (degrees). Resting: lon 18E, lat 20N.
    private fun centre(): Pair<Double, Double> {
        val exit = CountryCentroids.of(exitCountry)
            ?: return 18.0 to 20.0
        val (irLat, irLon) = CountryCentroids.IRAN
        if (exitCountry == "IR") return irLon to 24.0
        // Midpoint along the shortest longitude arc Iran -> exit,
        // so both ends of the arc stay on the visible hemisphere.
        var dLon = exit.second - irLon
        while (dLon > 180) dLon -= 360
        while (dLon < -180) dLon += 360
        val lon = irLon + dLon / 2
        val lat = ((irLat + exit.first) / 2).coerceIn(-5.0, 42.0)
        return lon to lat
    }

    /** Project lon/lat to view-space (x, y, z); z > 0 = visible. */
    private fun project(
        lon: Double, lat: Double, lon0: Double, lat0: Double,
    ): Triple<Double, Double, Double> {
        val phi = Math.toRadians(lat)
        val phi0 = Math.toRadians(lat0)
        val dLam = Math.toRadians(lon - lon0)
        val x = cos(phi) * sin(dLam)
        val y = sin(phi) * cos(phi0) - cos(phi) * cos(dLam) * sin(phi0)
        val z = sin(phi) * sin(phi0) + cos(phi) * cos(dLam) * cos(phi0)
        return Triple(x, y, z)
    }

    override fun onDraw(canvas: Canvas) {
        super.onDraw(canvas)
        val w = width.toFloat(); val h = height.toFloat()
        if (w <= 0 || h <= 0) return
        val cx = w / 2f; val cy = h / 2f
        // Orbit rings extend past the sphere: the rotated outer
        // ellipse reaches 1.373r horizontally and the atmosphere
        // 1.12r vertically, so cap r by both sides or the rings
        // clip at the view edges when width limits (visual audit).
        val r = min(w * 0.355f, h * 0.44f)
        val dp = resources.displayMetrics.density
        val isNight = night
        if (cachedOrangeNight != isNight) {
            cachedOrangeNight = isNight
            cachedOrange =
                ContextCompat.getColor(context, R.color.ww_orange)
        }
        val orange = cachedOrange
        val (lon0, lat0) = centre()

        // Stars (deterministic, dark theme only).
        if (isNight) {
            paint.style = Paint.Style.FILL
            paint.shader = null
            for (i in STARS.indices step 4) {
                paint.color = Color.argb(
                    STARS[i + 3].toInt(), 255, 255, 255,
                )
                canvas.drawCircle(
                    STARS[i] * w, STARS[i + 1] * h,
                    STARS[i + 2] * dp, paint,
                )
            }
        }

        // Orbit rings behind the globe.
        drawOrbit(canvas, cx, cy, r * 1.42f, r * 0.50f, -16f, orange, 80)
        drawOrbit(canvas, cx, cy, r * 1.28f, r * 0.44f, 10f, orange, 50)

        // Atmosphere glow.
        paint.style = Paint.Style.FILL
        paint.shader = RadialGradient(
            cx, cy, r * 1.12f,
            intArrayOf(
                Color.argb(0, 0, 0, 0),
                Color.argb(if (isNight) 70 else 45, 90, 150, 220),
                Color.argb(0, 90, 150, 220),
            ),
            floatArrayOf(0.82f, 0.94f, 1f), Shader.TileMode.CLAMP,
        )
        canvas.drawCircle(cx, cy, r * 1.12f, paint)
        paint.shader = null

        // Ocean sphere.
        paint.shader = RadialGradient(
            cx - r * 0.4f, cy - r * 0.45f, r * 1.65f,
            if (isNight) intArrayOf(0xFF2A4A73.toInt(), 0xFF13263F.toInt(), 0xFF060D1A.toInt())
            else intArrayOf(0xFFC7E0F5.toInt(), 0xFF8AB8E2.toInt(), 0xFF5588BC.toInt()),
            floatArrayOf(0f, 0.55f, 1f), Shader.TileMode.CLAMP,
        )
        canvas.drawCircle(cx, cy, r, paint)
        paint.shader = null

        canvas.save()
        scratchPath.reset()
        scratchPath.addCircle(cx, cy, r, Path.Direction.CW)
        canvas.clipPath(scratchPath)

        // Lat/long graticule (under the land).
        paint.style = Paint.Style.STROKE
        paint.strokeWidth = 0.7f * dp
        paint.color = Color.argb(if (isNight) 46 else 70, 255, 255, 255)
        for (lat in -60..60 step 30) {
            drawGeoLine(canvas, cx, cy, r, lon0, lat0) { t ->
                (lon0 - 90 + t * 180) to lat.toDouble()
            }
        }
        for (dLon in -60..60 step 30) {
            drawGeoLine(canvas, cx, cy, r, lon0, lat0) { t ->
                (lon0 + dLon) to (-85 + t * 170)
            }
        }

        // Continents: real outlines, per-landmass tone, darker
        // coastline stroke, soft drop shadow toward the terminator.
        for (land in CONTINENTS) {
            val path = landPath(land.points, cx, cy, r, lon0, lat0)
                ?: continue
            paint.style = Paint.Style.FILL
            paint.color = Color.argb(if (isNight) 90 else 60, 10, 30, 20)
            canvas.save()
            canvas.translate(r * 0.012f, r * 0.018f)
            canvas.drawPath(path, paint)
            canvas.restore()
            paint.color = if (isNight) land.nightColor else land.dayColor
            canvas.drawPath(path, paint)
            paint.style = Paint.Style.STROKE
            paint.strokeWidth = (r * 0.008f).coerceAtLeast(0.8f * dp)
            paint.color = if (isNight) 0xFF2C4A34.toInt() else 0xFF3E6B45.toInt()
            paint.alpha = 170
            canvas.drawPath(path, paint)
            paint.alpha = 255
        }

        // Specular highlight + terminator shading over land/ocean.
        paint.style = Paint.Style.FILL
        paint.shader = RadialGradient(
            cx - r * 0.45f, cy - r * 0.5f, r * 1.5f,
            intArrayOf(
                Color.argb(if (isNight) 36 else 70, 255, 255, 255),
                Color.argb(0, 255, 255, 255),
                Color.argb(if (isNight) 110 else 55, 4, 10, 24),
            ),
            floatArrayOf(0f, 0.5f, 1f), Shader.TileMode.CLAMP,
        )
        canvas.drawCircle(cx, cy, r, paint)
        paint.shader = null

        canvas.restore()

        // Route arc Iran -> exit + pins (connected only), drawn
        // OUTSIDE the sphere clip: the arc lifts 10% off the
        // surface and exit pins sit near the limb for far exits
        // (US, NZ), so clipping cut the arc ends and half the pin.
        val exit = CountryCentroids.of(exitCountry)
        if (exit != null && exitCountry != "IR") {
            drawArc(canvas, cx, cy, r, lon0, lat0, exit, orange)
        }
        drawPin(
            canvas, cx, cy, r, lon0, lat0,
            CountryCentroids.IRAN, orange, home = true,
            big = exitCountry == "IR",
        )
        if (exit != null && exitCountry != "IR") {
            drawPin(canvas, cx, cy, r, lon0, lat0, exit, orange,
                home = false, big = true)
        }

        // Rim light + front orbit arc + glowing nodes.
        paint.style = Paint.Style.STROKE
        paint.strokeWidth = 1.2f * dp
        paint.color = orange; paint.alpha = 150
        canvas.drawCircle(cx, cy, r, paint)
        paint.alpha = 255
        drawOrbit(canvas, cx, cy, r * 1.42f, r * 0.50f, -16f, orange, 190, frontOnly = true)
        paint.style = Paint.Style.FILL
        paint.color = orange
        for (t in NODE_PHASES) {
            val a = t * Math.PI * 2
            val lx = cos(a) * r * 1.42f
            val ly = sin(a) * r * 0.50f
            val rad = Math.toRadians(-16.0)
            canvas.drawCircle(
                cx + (lx * cos(rad) - ly * sin(rad)).toFloat(),
                cy + (lx * sin(rad) + ly * cos(rad)).toFloat(),
                2f * dp, paint,
            )
        }
    }

    /** Polyline through projected lon/lat samples (visible part). */
    private fun drawGeoLine(
        canvas: Canvas, cx: Float, cy: Float, r: Float,
        lon0: Double, lat0: Double,
        sample: (Double) -> Pair<Double, Double>,
    ) {
        val path = scratchPath
        path.reset()
        var started = false
        for (i in 0..60) {
            val (lon, lat) = sample(i / 60.0)
            val (x, y, z) = project(lon, lat, lon0, lat0)
            if (z <= 0.01) { started = false; continue }
            val px = cx + (x * r).toFloat()
            val py = cy - (y * r).toFloat()
            if (!started) { path.moveTo(px, py); started = true }
            else path.lineTo(px, py)
        }
        canvas.drawPath(path, paint)
    }

    /**
     * Continent polygon clipped to the visible hemisphere
     * (Sutherland–Hodgman against z >= 0 in view space), then
     * projected. Null when the landmass is fully on the far side.
     */
    private fun landPath(
        points: List<Pair<Double, Double>>,
        cx: Float, cy: Float, r: Float, lon0: Double, lat0: Double,
    ): Path? {
        var poly = points.map { (lon, lat) -> project(lon, lat, lon0, lat0) }
        val clipped = mutableListOf<Triple<Double, Double, Double>>()
        for (i in poly.indices) {
            val cur = poly[i]
            val prev = poly[(i + poly.size - 1) % poly.size]
            val curIn = cur.third >= 0
            val prevIn = prev.third >= 0
            if (curIn != prevIn) {
                val t = prev.third / (prev.third - cur.third)
                clipped += Triple(
                    prev.first + (cur.first - prev.first) * t,
                    prev.second + (cur.second - prev.second) * t,
                    0.0,
                )
            }
            if (curIn) clipped += cur
        }
        poly = clipped
        if (poly.size < 3) return null
        val path = Path()
        poly.forEachIndexed { i, (x, y, _) ->
            val px = cx + (x * r).toFloat()
            val py = cy - (y * r).toFloat()
            if (i == 0) path.moveTo(px, py) else path.lineTo(px, py)
        }
        path.close()
        return path
    }

    /** Great-circle arc (slerp) Iran -> exit, lifted off surface. */
    private fun drawArc(
        canvas: Canvas, cx: Float, cy: Float, r: Float,
        lon0: Double, lat0: Double,
        exit: Pair<Double, Double>, color: Int,
    ) {
        fun vec(lat: Double, lon: Double): DoubleArray {
            val phi = Math.toRadians(lat); val lam = Math.toRadians(lon)
            return doubleArrayOf(
                cos(phi) * cos(lam), cos(phi) * sin(lam), sin(phi),
            )
        }
        val a = vec(CountryCentroids.IRAN.first, CountryCentroids.IRAN.second)
        val b = vec(exit.first, exit.second)
        val dot = (a[0] * b[0] + a[1] * b[1] + a[2] * b[2]).coerceIn(-1.0, 1.0)
        val omega = acos(dot)
        if (omega < 0.01) return
        val path = Path()
        var started = false
        val steps = 64
        for (i in 0..steps) {
            val t = i.toDouble() / steps
            val s = sin(omega)
            val ka = sin((1 - t) * omega) / s
            val kb = sin(t * omega) / s
            val vx = a[0] * ka + b[0] * kb
            val vy = a[1] * ka + b[1] * kb
            val vz = a[2] * ka + b[2] * kb
            val lat = Math.toDegrees(kotlin.math.asin(vz.coerceIn(-1.0, 1.0)))
            val lon = Math.toDegrees(kotlin.math.atan2(vy, vx))
            val (x, y, z) = project(lon, lat, lon0, lat0)
            if (z <= -0.05) { started = false; continue }
            // Lift: arc bulges away from the centre, most mid-route.
            val lift = 1.0 + 0.10 * sin(t * Math.PI)
            val px = cx + (x * r * lift).toFloat()
            val py = cy - (y * r * lift).toFloat()
            if (!started) { path.moveTo(px, py); started = true }
            else path.lineTo(px, py)
        }
        paint.style = Paint.Style.STROKE
        paint.strokeCap = Paint.Cap.ROUND
        // Glow pass, then bright dashed core.
        paint.pathEffect = null
        paint.strokeWidth = (r * 0.045f).coerceAtLeast(2f * resources.displayMetrics.density)
        paint.color = color; paint.alpha = 70
        canvas.drawPath(path, paint)
        paint.strokeWidth = (r * 0.018f).coerceAtLeast(1.2f * resources.displayMetrics.density)
        paint.alpha = 255
        paint.pathEffect = DashPathEffect(
            floatArrayOf(r * 0.07f, r * 0.045f), 0f,
        )
        canvas.drawPath(path, paint)
        paint.pathEffect = null
    }

    private fun drawPin(
        canvas: Canvas, cx: Float, cy: Float, r: Float,
        lon0: Double, lat0: Double,
        at: Pair<Double, Double>, color: Int,
        home: Boolean, big: Boolean,
    ) {
        val (x, y, z) = project(at.second, at.first, lon0, lat0)
        if (z <= 0.02) return
        val px = cx + (x * r).toFloat()
        val py = cy - (y * r).toFloat()
        paint.style = Paint.Style.FILL
        if (big) {
            // Exit map pin: soft glow at the anchor, then a
            // teardrop whose tip sits exactly on the centroid
            // and whose head stays inside the view (clamped),
            // so a limb exit never shows half a pin.
            val dp = resources.displayMetrics.density
            paint.shader = RadialGradient(
                px, py, r * 0.20f,
                intArrayOf(
                    Color.argb(140, Color.red(color), Color.green(color), Color.blue(color)),
                    Color.argb(0, Color.red(color), Color.green(color), Color.blue(color)),
                ),
                floatArrayOf(0f, 1f), Shader.TileMode.CLAMP,
            )
            canvas.drawCircle(px, py, r * 0.20f, paint)
            paint.shader = null
            val headR = (r * 0.085f).coerceIn(5f * dp, 11f * dp)
            val headX = px.coerceIn(headR + dp, width - headR - dp)
            val headY = (py - headR * 1.55f)
                .coerceAtLeast(headR + dp)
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
            // Soft shadow, white keyline, orange body, white core.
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
        } else {
            // Home (Iran) dot: small, white core with orange ring.
            paint.color = color
            canvas.drawCircle(px, py, (r * 0.030f).coerceAtLeast(2f * resources.displayMetrics.density), paint)
            paint.color = Color.WHITE
            canvas.drawCircle(px, py, r * 0.014f, paint)
        }
        paint.alpha = 255
    }

    private fun drawOrbit(
        canvas: Canvas, cx: Float, cy: Float, rx: Float, ry: Float,
        angle: Float, color: Int, alpha: Int, frontOnly: Boolean = false,
    ) {
        paint.style = Paint.Style.STROKE
        paint.strokeWidth = 1.3f * resources.displayMetrics.density
        paint.color = color; paint.alpha = alpha
        canvas.save()
        canvas.rotate(angle, cx, cy)
        val rect = scratchRect
        rect.set(cx - rx, cy - ry, cx + rx, cy + ry)
        if (frontOnly) canvas.drawArc(rect, 10f, 160f, false, paint)
        else canvas.drawOval(rect, paint)
        canvas.restore()
        paint.alpha = 255
    }

    private data class Land(
        val dayColor: Int,
        val nightColor: Int,
        val points: List<Pair<Double, Double>>,
    )

    private companion object {
        fun pts(vararg v: Double): List<Pair<Double, Double>> =
            v.toList().chunked(2).map { it[0] to it[1] }

        private val NODE_PHASES = floatArrayOf(0.15f, 0.55f, 0.85f)

        /** Star field as (xFrac, yFrac, radiusDp, alpha)
         *  quads, rolled once with the same seed/order the
         *  per-draw Random(42) used. */
        private val STARS: FloatArray = run {
            val rnd = Random(42)
            FloatArray(50 * 4).also { out ->
                for (i in out.indices step 4) {
                    out[i + 3] = rnd.nextInt(50, 170).toFloat()
                    out[i] = rnd.nextFloat()
                    out[i + 1] = rnd.nextFloat()
                    out[i + 2] = rnd.nextFloat() * 0.9f + 0.3f
                }
            }
        }

        /**
         * Simplified continent outlines as (lon, lat) pairs,
         * hand-traced to stay recognisable at phone size while
         * keeping the embedded data tiny. Order: North America,
         * Greenland, South America, Africa, Madagascar, Eurasia,
         * Britain, Japan, Indonesia isles, Australia, New Zealand.
         */
        val CONTINENTS: List<Land> = listOf(
            Land(0xFF6FA463.toInt(), 0xFF3F6B45.toInt(), pts(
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
            Land(0xFFE8F0F2.toInt(), 0xFF9FB4BC.toInt(), pts(
                -58.0, 64.0, -52.0, 70.0, -45.0, 76.0, -32.0, 83.0,
                -22.0, 76.0, -30.0, 68.0, -40.0, 60.0, -52.0, 60.0,
            )),
            Land(0xFF5E9B5C.toInt(), 0xFF37603C.toInt(), pts(
                -79.0, 9.0, -72.0, 12.0, -64.0, 10.0, -55.0, 6.0,
                -50.0, 0.0, -44.0, -3.0, -35.0, -8.0, -39.0, -13.0,
                -40.0, -22.0, -48.0, -26.0, -52.0, -33.0, -58.0, -39.0,
                -62.0, -41.0, -65.0, -45.0, -67.0, -50.0, -68.0, -55.0,
                -71.0, -54.0, -74.0, -50.0, -73.0, -44.0, -73.0, -37.0,
                -71.0, -30.0, -70.0, -20.0, -70.0, -18.0, -75.0, -15.0,
                -79.0, -8.0, -81.0, -4.0, -80.0, 1.0, -77.0, 4.0,
            )),
            Land(0xFF93A65E.toInt(), 0xFF5C6B3A.toInt(), pts(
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
            Land(0xFF7FA05E.toInt(), 0xFF4C6338.toInt(), pts(
                44.0, -16.0, 47.0, -15.0, 50.0, -18.0, 48.0, -24.0,
                45.0, -25.0, 44.0, -20.0,
            )),
            Land(0xFF7CA05F.toInt(), 0xFF47663A.toInt(), pts(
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
            Land(0xFF6FA463.toInt(), 0xFF3F6B45.toInt(), pts(
                -5.0, 50.0, -3.0, 53.0, -5.0, 56.0, -3.0, 58.0,
                -1.0, 57.0, 0.0, 53.0, 1.0, 51.0,
            )),
            Land(0xFF6FA463.toInt(), 0xFF3F6B45.toInt(), pts(
                130.0, 31.0, 133.0, 34.0, 137.0, 35.0, 140.0, 36.0,
                141.0, 40.0, 142.0, 44.0, 140.0, 42.0, 139.0, 37.0,
                135.0, 34.0, 131.0, 33.0,
            )),
            Land(0xFF5E9B5C.toInt(), 0xFF37603C.toInt(), pts(
                95.0, 5.0, 100.0, 0.0, 104.0, -3.0, 106.0, -6.0,
                102.0, -4.0, 97.0, 2.0,
            )),
            Land(0xFF5E9B5C.toInt(), 0xFF37603C.toInt(), pts(
                109.0, 1.0, 113.0, 4.0, 117.0, 6.0, 119.0, 1.0,
                117.0, -3.0, 110.0, -3.0,
            )),
            Land(0xFF5E9B5C.toInt(), 0xFF37603C.toInt(), pts(
                131.0, -1.0, 138.0, -2.0, 146.0, -6.0, 150.0, -9.0,
                143.0, -8.0, 136.0, -4.0, 132.0, -4.0,
            )),
            Land(0xFFB09A68.toInt(), 0xFF6E5F3E.toInt(), pts(
                113.0, -22.0, 114.0, -28.0, 115.0, -34.0, 118.0, -35.0,
                124.0, -33.0, 130.0, -32.0, 135.0, -35.0, 138.0, -36.0,
                140.0, -38.0, 145.0, -38.0, 150.0, -37.0, 153.0, -30.0,
                153.0, -25.0, 151.0, -20.0, 149.0, -15.0, 146.0, -11.0,
                142.0, -11.0, 142.0, -14.0, 141.0, -17.0, 136.0, -15.0,
                136.0, -12.0, 132.0, -11.0, 130.0, -13.0, 126.0, -14.0,
                122.0, -17.0, 118.0, -20.0,
            )),
            Land(0xFF6FA463.toInt(), 0xFF3F6B45.toInt(), pts(
                173.0, -35.0, 176.0, -38.0, 174.0, -41.0, 173.0, -39.0,
            )),
            Land(0xFF6FA463.toInt(), 0xFF3F6B45.toInt(), pts(
                167.0, -46.0, 171.0, -42.0, 174.0, -41.0, 169.0, -44.0,
            )),
            // Philippines (Luzon + Mindanao, simplified).
            Land(0xFF5E9B5C.toInt(), 0xFF37603C.toInt(), pts(
                120.0, 18.0, 122.0, 17.0, 122.0, 14.0, 121.0, 13.0,
                120.0, 14.0, 120.0, 16.0,
            )),
            Land(0xFF5E9B5C.toInt(), 0xFF37603C.toInt(), pts(
                122.0, 8.0, 124.0, 9.0, 126.0, 9.0, 126.0, 7.0,
                124.0, 6.0, 122.0, 7.0,
            )),
            // Antarctica: coast ring closed through the pole.
            Land(0xFFE8F0F2.toInt(), 0xFF9FB4BC.toInt(), pts(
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
