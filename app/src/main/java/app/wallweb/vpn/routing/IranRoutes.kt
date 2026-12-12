package app.wallweb.vpn.routing

import android.content.Context
import android.util.Log
import java.net.InetAddress

/**
 * Smart Iran routing: traffic to Iranian IP ranges goes direct (faster,
 * banking/government sites keep working), everything else uses the tunnel.
 * Pattern used by Lantern/MahsaNG. Prefix list bundled from RIPE delegated
 * stats (assets/iran-ipv4.txt, 1750 prefixes); refresh in later versions.
 */
object IranRoutes {

    private const val TAG = "IranRoutes"

    // Sorted [start, end] inclusive ranges as unsigned longs.
    @Volatile
    private var ranges: LongArray = LongArray(0)

    fun load(context: Context) {
        if (ranges.isNotEmpty()) return
        try {
            val list = mutableListOf<Long>()
            context.assets.open("iran-ipv4.txt").bufferedReader().useLines { lines ->
                for (line in lines) {
                    val parts = line.trim().split("/")
                    if (parts.size != 2) continue
                    val base = ipv4ToLong(parts[0]) ?: continue
                    // Strict prefix (v0.7.5): digits
                    // only, 0..32 — a signed/oversized
                    // prefix made a bogus huge range.
                    val prefix = parts[1]
                        .takeIf {
                            it.length in 1..2 &&
                                it.all { c -> c.isDigit() }
                        }?.toIntOrNull()
                        ?.takeIf { it in 0..32 }
                        ?: continue
                    val size = 1L shl (32 - prefix)
                    list.add(base)
                    list.add(base + size - 1)
                }
            }
            ranges = list.toLongArray()
            Log.i(TAG, "loaded ${ranges.size / 2} Iran prefixes")
        } catch (e: Exception) {
            Log.w(TAG, "Iran prefix load failed; smart routing off", e)
        }
    }

    fun isIranian(address: InetAddress): Boolean {
        val bytes = address.address
        if (bytes.size != 4) return false
        val value = ((bytes[0].toLong() and 0xFF) shl 24) or
            ((bytes[1].toLong() and 0xFF) shl 16) or
            ((bytes[2].toLong() and 0xFF) shl 8) or
            (bytes[3].toLong() and 0xFF)
        val r = ranges
        var lo = 0
        var hi = r.size / 2 - 1
        while (lo <= hi) {
            val mid = (lo + hi) / 2
            when {
                value < r[mid * 2] -> hi = mid - 1
                value > r[mid * 2 + 1] -> lo = mid + 1
                else -> return true
            }
        }
        return false
    }

    private fun ipv4ToLong(ip: String): Long? {
        val parts = ip.split(".")
        if (parts.size != 4) return null
        var value = 0L
        for (part in parts) {
            // Strict octets (v0.7.5): digits only,
            // no sign/leading zero, 0..255 — an
            // out-of-range octet used to shift into
            // the neighbouring octet's bits.
            if (part.length !in 1..3 ||
                !part.all { it.isDigit() } ||
                (part.length > 1 && part[0] == '0')
            ) {
                return null
            }
            val octet = part.toLong()
            if (octet !in 0..255) return null
            value = (value shl 8) or octet
        }
        return value
    }
}
