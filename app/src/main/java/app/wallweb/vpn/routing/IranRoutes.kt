package app.wallweb.vpn.routing

import android.content.Context
import android.util.Log
import java.net.InetAddress

/**
 * Smart Iran routing (geo rules): Iranian sites/apps go
 * direct (faster, banking/government sites keep working
 * even on a foreign exit), everything else uses the
 * tunnel. Local rules only, nothing leaves the phone:
 *  - embedded Iranian IPv4 prefixes (RIPE delegated
 *    stats, assets/iran-ipv4.txt, 1750 prefixes);
 *  - embedded domain rules: every `.ir` name plus a
 *    short list of well-known Iranian services on
 *    other TLDs. The TUN sees IPs, so a domain rule is
 *    applied by learning the answer IPs of that name
 *    from DNS replies passing through Tun2Socks —
 *    in memory only, TTL-bounded, never logged and
 *    never persisted (no visited-domain history).
 * Per-app picks stay in SplitTunnel (Settings); an
 * Iranian app's domestic endpoints match the rules
 * above without a hardcoded package list.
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

    /** Well-known Iranian services whose main domain is
     *  not `.ir` (suffix match, subdomains included).
     *  Kept short and obvious on purpose: a wrong entry
     *  would route a foreign service direct. */
    private val IRANIAN_DOMAINS = setOf(
        "digikala.com", "aparat.com", "filimo.com",
        "telewebion.com", "eitaa.com", "bale.ai",
        "soroush-app.ir", "rubika.ir", "namava.ir",
        "snapp.ir", "tapsi.ir", "divar.ir",
    )

    /** True for `.ir` names and [IRANIAN_DOMAINS]
     *  (exact or subdomain). Pure suffix logic on the
     *  query name; the name itself is never stored. */
    fun isIranianDomain(domain: String): Boolean {
        val name = domain.trim().lowercase()
            .trimEnd('.')
        if (name.isEmpty() || name.length > 253) {
            return false
        }
        if (name == "ir" || name.endsWith(".ir")) {
            return true
        }
        return IRANIAN_DOMAINS.any {
            name == it || name.endsWith(".$it")
        }
    }

    // Answer IPs learned from DNS replies for Iranian
    // domains (see class doc): ip-as-long -> expiry ms.
    // Memory only, capped, short TTL — a shared-CDN IP
    // must not stay "Iranian" after the answer expires.
    private val learned =
        java.util.concurrent.ConcurrentHashMap<Long, Long>()
    private const val MAX_LEARNED = 512
    private const val MAX_LEARNED_TTL_MS = 300_000L

    fun learnIranianAnswer(
        address: InetAddress,
        ttlSeconds: Long,
    ) {
        val bytes = address.address
        if (bytes.size != 4) return
        val value = ((bytes[0].toLong() and 0xFF) shl 24) or
            ((bytes[1].toLong() and 0xFF) shl 16) or
            ((bytes[2].toLong() and 0xFF) shl 8) or
            (bytes[3].toLong() and 0xFF)
        if (learned.size >= MAX_LEARNED) {
            val now = System.currentTimeMillis()
            learned.entries.removeIf { it.value <= now }
            if (learned.size >= MAX_LEARNED) return
        }
        val ttlMs = (ttlSeconds * 1000)
            .coerceIn(10_000L, MAX_LEARNED_TTL_MS)
        learned[value] =
            System.currentTimeMillis() + ttlMs
    }

    private fun isLearned(value: Long): Boolean {
        val expiry = learned[value] ?: return false
        if (expiry <= System.currentTimeMillis()) {
            learned.remove(value, expiry)
            return false
        }
        return true
    }

    /** Session over / routing toggled off: forget every
     *  learned answer at once. */
    fun clearLearned() = learned.clear()

    fun isIranian(address: InetAddress): Boolean {
        val bytes = address.address
        if (bytes.size != 4) return false
        val value = ((bytes[0].toLong() and 0xFF) shl 24) or
            ((bytes[1].toLong() and 0xFF) shl 16) or
            ((bytes[2].toLong() and 0xFF) shl 8) or
            (bytes[3].toLong() and 0xFF)
        if (isLearned(value)) return true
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
