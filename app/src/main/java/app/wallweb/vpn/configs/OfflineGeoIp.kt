package app.wallweb.vpn.configs

import android.content.Context
import app.wallweb.vpn.DiagLog
import java.util.zip.InflaterInputStream

/**
 * Offline IPv4 -> country (v0.7.21). The cap-3000 catalog
 * broke online country lookup on the phone (log: country=
 * 352 unknown=2648, providers rate-limited/truncated), so
 * grouping now starts from a bundled dataset: DB-IP IP to
 * Country Lite (Dec 2026), CC BY 4.0, attribution in the
 * Configs footer + licenses. 366,769 IPv4 ranges compacted
 * to a 725 KB zlib asset (varint start-delta + span + ISO
 * code); lookup is a binary search, no network, no rate
 * limit, works for every resolved IPv4 config instantly.
 * Online providers still fill risk/type and IPv6/ZZ gaps.
 */
object OfflineGeoIp {

    private const val ASSET = "geoip-country.bin"

    @Volatile
    private var starts: IntArray? = null
    @Volatile
    private var ends: IntArray? = null
    @Volatile
    private var codes: ByteArray? = null

    // Negative cache (v0.7.23): a failed asset load
    // retried the full parse on every lookup.
    @Volatile private var loadFailedUntilMs = 0L

    @Synchronized
    private fun ensureLoaded(context: Context): Boolean {
        if (starts != null) return true
        if (System.currentTimeMillis() < loadFailedUntilMs) {
            return false
        }
        return try {
            val raw = context.assets.open(ASSET).use { input ->
                InflaterInputStream(input).readBytes()
            }
            var pos = 0
            fun varint(): Int {
                var result = 0
                var shift = 0
                while (true) {
                    val b = raw[pos++].toInt() and 0xFF
                    result = result or ((b and 0x7F) shl shift)
                    if (b and 0x80 == 0) return result
                    shift += 7
                }
            }
            val startList = ArrayList<Int>(370_000)
            val endList = ArrayList<Int>(370_000)
            val codeList = ArrayList<Byte>(740_000)
            var prev = 0
            while (pos < raw.size) {
                val start = prev + varint()
                val end = start + varint()
                startList.add(start)
                endList.add(end)
                codeList.add(raw[pos++])
                codeList.add(raw[pos++])
                prev = start
            }
            starts = startList.toIntArray()
            ends = endList.toIntArray()
            codes = ByteArray(codeList.size) { codeList[it] }
            DiagLog.log(
                "offline geoip loaded",
                "ranges=${startList.size} asset=$ASSET",
            )
            true
        } catch (t: Throwable) {
            loadFailedUntilMs =
                System.currentTimeMillis() + 10 * 60_000
            DiagLog.log("offline geoip load failed", t.toString())
            false
        }
    }

    /** ISO country code for an IPv4 literal, or null. */
    fun countryCode(context: Context, ip: String): String? {
        val parts = ip.split(".")
        if (parts.size != 4) return null
        var value = 0L
        for (part in parts) {
            val octet = part.toIntOrNull() ?: return null
            if (octet !in 0..255) return null
            value = (value shl 8) or octet.toLong()
        }
        if (!ensureLoaded(context)) return null
        val startArr = starts ?: return null
        val endArr = ends ?: return null
        val codeArr = codes ?: return null
        // Unsigned compare via Long keys in a signed array:
        // binary search on (value xor sign bit) ordering.
        val key = (value xor 0x8000_0000L).toInt()
        var lo = 0
        var hi = startArr.size - 1
        var found = -1
        while (lo <= hi) {
            val mid = (lo + hi) ushr 1
            val midKey = startArr[mid] xor Int.MIN_VALUE
            if (key < midKey) {
                hi = mid - 1
            } else {
                found = mid
                lo = mid + 1
            }
        }
        if (found < 0) return null
        val endKey = endArr[found] xor Int.MIN_VALUE
        if (key > endKey) return null
        val code = String(
            codeArr, found * 2, 2, Charsets.US_ASCII,
        )
        // ZZ/EU/XX/T1/A1/A2 = unknown/reserved, never a
        // pinnable country (v0.7.26); UK normalizes to GB
        // so hint and verified groups do not split.
        if (code == "UK") return "GB"
        return code.takeIf {
            it.length == 2 &&
                it !in setOf("ZZ", "EU", "XX", "T1", "A1", "A2")
        }
    }
}

