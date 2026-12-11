package app.wallweb.vpn.dns

import androidx.annotation.StringRes
import app.wallweb.vpn.R
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import kotlin.random.Random

/** What a DNS service is for — shown in plain words in the UI. */
enum class DnsPurpose(@StringRes val labelRes: Int) {
    PUBLIC(R.string.dns_purpose_public),
    GAMING(R.string.dns_purpose_gaming),
    ANTI_SANCTION(R.string.dns_purpose_anti_sanction),
    ADS(R.string.dns_purpose_ads),
    SECURITY(R.string.dns_purpose_security),
}

data class DnsService(
    val id: String,
    /** Brand name, shown as-is in both languages. */
    val name: String,
    val purpose: DnsPurpose,
    val primary: String,
    val secondary: String,
    val dohUrl: String? = null,
    /**
     * Iranian anti-sanction/gaming resolver: only works queried
     * directly from inside Iran (answers are transparent-proxy IPs).
     * Never used as the in-tunnel resolver on a foreign exit and
     * never auto-picked; DNS-only/direct mode only.
     */
    val iranOnly: Boolean = false,
)

/**
 * Built-in free DNS services. Addresses verified from provider documentation
 * (2026-12-11): Cloudflare 1.1.1.1, Google Public DNS, AdGuard DNS
 * (adguard-dns.io/public-dns), Quad9, OpenDNS.
 *
 * Iranian services added v0.4.0: Electro (addresses + DoH from its
 * official channel) and Shecan free tier (convergent sources; daily
 * cap on free). Radar/403 use private 10.202.x.x addresses and
 * Begzar has no encrypted endpoint — not shipped. Iranian resolvers
 * see your queries and sanctioned-domain traffic transits their
 * proxy: the UI purpose label says what they are for, nothing more.
 */
object DnsServices {
    const val AUTO_ID = "auto"

    val all: List<DnsService> = listOf(
        DnsService(
            "cloudflare", "Cloudflare", DnsPurpose.PUBLIC,
            "1.1.1.1", "1.0.0.1", "https://cloudflare-dns.com/dns-query",
        ),
        DnsService(
            "google", "Google", DnsPurpose.PUBLIC,
            "8.8.8.8", "8.8.4.4", "https://dns.google/dns-query",
        ),
        DnsService(
            "adguard", "AdGuard", DnsPurpose.ADS,
            "94.140.14.14", "94.140.15.15", "https://dns.adguard-dns.com/dns-query",
        ),
        DnsService(
            "quad9", "Quad9", DnsPurpose.SECURITY,
            "9.9.9.9", "149.112.112.112", "https://dns.quad9.net/dns-query",
        ),
        DnsService(
            "opendns", "OpenDNS", DnsPurpose.PUBLIC,
            "208.67.222.222", "208.67.220.220", null,
        ),
        DnsService(
            "electro", "Electro", DnsPurpose.GAMING,
            "78.157.42.100", "78.157.42.101",
            "https://dns.electrotm.org/dns-query", iranOnly = true,
        ),
        DnsService(
            "shecan", "Shecan", DnsPurpose.ANTI_SANCTION,
            "178.22.122.100", "185.51.200.2",
            "https://free.shecan.ir/dns-query", iranOnly = true,
        ),
    )

    fun byId(id: String?): DnsService? = all.firstOrNull { it.id == id }

    /** Effective service for a stored selection; AUTO falls back to Cloudflare until measured. */
    fun effective(selectedId: String?, autoPickedId: String?): DnsService =
        byId(selectedId) ?: byId(autoPickedId) ?: all.first()
}

/**
 * Measures real DNS response time: sends an A query for a stable name and
 * times the answer. Median of [samples]. Blocking — call on IO dispatcher.
 * Returns null if the resolver does not answer.
 */
object DnsPing {

    fun measureMs(serverIp: String, samples: Int = 3, timeoutMs: Int = 2_000): Long? {
        val times = mutableListOf<Long>()
        repeat(samples) {
            val elapsed = singleQueryMs(serverIp, timeoutMs)
            if (elapsed != null) times.add(elapsed)
        }
        if (times.isEmpty()) return null
        times.sort()
        return times[times.size / 2]
    }

    private fun singleQueryMs(serverIp: String, timeoutMs: Int): Long? {
        val query = buildQuery("cloudflare.com")
        return try {
            DatagramSocket().use { socket ->
                socket.soTimeout = timeoutMs
                val address = InetAddress.getByName(serverIp)
                val started = System.currentTimeMillis()
                socket.connect(address, 53)
                socket.send(DatagramPacket(query, query.size, address, 53))
                val buffer = ByteArray(512)
                val response = DatagramPacket(buffer, buffer.size)
                socket.receive(response)
                // Must be a real answer: txid match, QR set, rcode 0,
                // at least one answer — a filtered/SERVFAIL/spoofed
                // reply must not win auto-pick (audit).
                val valid = response.length >= 12 &&
                    buffer[0] == query[0] && buffer[1] == query[1] &&
                    (buffer[2].toInt() and 0x80) != 0 &&
                    (buffer[3].toInt() and 0x0F) == 0 &&
                    (((buffer[6].toInt() and 0xFF) shl 8) or
                        (buffer[7].toInt() and 0xFF)) > 0
                if (valid) System.currentTimeMillis() - started else null
            }
        } catch (e: Exception) {
            null
        }
    }

    private fun buildQuery(hostname: String): ByteArray {
        val id = Random.nextInt(0x10000)
        val out = mutableListOf<Byte>()
        out.add((id shr 8).toByte()); out.add(id.toByte())
        out.add(0x01); out.add(0x00) // RD
        out.add(0); out.add(1)       // QDCOUNT
        out.add(0); out.add(0)       // ANCOUNT
        out.add(0); out.add(0)       // NSCOUNT
        out.add(0); out.add(0)       // ARCOUNT
        hostname.split(".").forEach { label ->
            out.add(label.length.toByte())
            label.toByteArray(Charsets.US_ASCII).forEach { out.add(it) }
        }
        out.add(0)                   // root
        out.add(0); out.add(1)       // QTYPE A
        out.add(0); out.add(1)       // QCLASS IN
        return out.toByteArray()
    }
}
