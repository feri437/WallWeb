package app.wallweb.vpn.dns

import androidx.annotation.StringRes
import app.wallweb.vpn.HttpBody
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
    ANTI_SANCTION_PLAIN(R.string.dns_purpose_anti_sanction_plain),
    ADS(R.string.dns_purpose_ads),
    SECURITY(R.string.dns_purpose_security),
    ENCRYPTED(R.string.dns_purpose_encrypted),
    ANON(R.string.dns_purpose_anon),
}

data class DnsService(
    val id: String,
    /** Brand name, shown as-is in both languages. */
    val name: String,
    val purpose: DnsPurpose,
    val primary: String,
    val secondary: String,
    val dohUrl: String? = null,
    /** IP literal the DoH endpoint is dialed at (SNI/Host carry
     *  the name). Per-service: Shecan's DoH answers on its
     *  secondary 185.51.200.2, not the primary (v0.7.13). */
    val dohIp: String? = null,
    /**
     * Iranian anti-sanction/gaming resolver: only works queried
     * directly from inside Iran (answers are transparent-proxy IPs).
     * Never used as the in-tunnel resolver on a foreign exit and
     * never auto-picked; DNS-only/direct mode only.
     */
    val iranOnly: Boolean = false,
    /**
     * Encrypted-only service served by the DNS helper
     * (DoQ / DNSCrypt / anonymized): [EncryptedDns] group
     * id, or null for legacy DoH/plain services. When set,
     * DNS-only forwards ONLY through the helper and fails
     * closed (SERVFAIL) — never plain DNS — and the
     * in-tunnel resolver falls back to Cloudflare because
     * the tunnel DNS path cannot speak these transports.
     * primary/secondary are the TUN route/addDnsServer IPs.
     */
    val encryptedGroup: Int? = null,
)

/**
 * Built-in free DNS services. Addresses verified from provider documentation
 * (2026-12-11): Cloudflare 1.1.1.1, Google Public DNS, AdGuard DNS
 * (adguard-dns.io/public-dns), Quad9, OpenDNS.
 *
 * Iranian services added v0.4.0: Electro (addresses + DoH from its
 * official channel) and Shecan free tier (convergent sources; daily
 * cap on free). Begzar + 403.online added v0.7.53 as
 * free Iran-national-network anti-sanction resolvers
 * (plain DNS only, no encrypted endpoint; 403 uses a
 * private in-country address). Iranian resolvers
 * see your queries and sanctioned-domain traffic transits their
 * proxy: the UI purpose label says what they are for, nothing more.
 */
object DnsServices {
    const val AUTO_ID = "auto"

    val all: List<DnsService> = listOf(
        DnsService(
            "cloudflare", "Cloudflare", DnsPurpose.PUBLIC,
            "1.1.1.1", "1.0.0.1", "https://cloudflare-dns.com/dns-query", dohIp = "1.1.1.1",
        ),
        DnsService(
            "google", "Google", DnsPurpose.PUBLIC,
            "8.8.8.8", "8.8.4.4", "https://dns.google/dns-query", dohIp = "8.8.8.8",
        ),
        DnsService(
            "adguard", "AdGuard", DnsPurpose.ADS,
            "94.140.14.14", "94.140.15.15", "https://dns.adguard-dns.com/dns-query", dohIp = "94.140.14.14",
        ),
        DnsService(
            "quad9", "Quad9", DnsPurpose.SECURITY,
            // dohUrl null (v0.7.9): Quad9 DoH is HTTP/2-only
            // and the app's DoH client is HTTP/1.1, so the
            // URL could only fail — plain DNS (like OpenDNS)
            // is the honest transport for this service.
            "9.9.9.9", "149.112.112.112", null,
        ),
        DnsService(
            "opendns", "OpenDNS", DnsPurpose.PUBLIC,
            "208.67.222.222", "208.67.220.220", null,
        ),
        // Encrypted-only services (helper process). The
        // resolver still sees the queries (except the
        // anonymized one, where a relay hides the client
        // IP from the resolver) and the user's IP does not
        // change — the purpose label says exactly that.
        DnsService(
            "doq", "DNS-over-QUIC", DnsPurpose.ENCRYPTED,
            "9.9.9.9", "94.140.14.14", null,
            encryptedGroup = EncryptedDns.GROUP_DOQ,
        ),
        DnsService(
            "dnscrypt", "DNSCrypt", DnsPurpose.ENCRYPTED,
            "9.9.9.9", "94.140.14.14", null,
            encryptedGroup = EncryptedDns.GROUP_DNSCRYPT,
        ),
        DnsService(
            "dnscrypt-anon", "Anonymized DNSCrypt",
            DnsPurpose.ANON,
            "9.9.9.9", "185.111.188.46", null,
            encryptedGroup = EncryptedDns.GROUP_ANON,
        ),
        DnsService(
            "electro", "Electro", DnsPurpose.GAMING,
            "78.157.42.100", "78.157.42.101",
            "https://dns.electrotm.org/dns-query", dohIp = "78.157.42.100", iranOnly = true,
        ),
        DnsService(
            "shecan", "Shecan", DnsPurpose.ANTI_SANCTION,
            "178.22.122.100", "185.51.200.2",
            "https://free.shecan.ir/dns-query", dohIp = "185.51.200.2", iranOnly = true,
        ),
        DnsService(
            "begzar", "Begzar", DnsPurpose.ANTI_SANCTION_PLAIN,
            "185.55.226.26", "185.55.226.26", null,
            iranOnly = true,
        ),
        DnsService(
            "403online", "403.online", DnsPurpose.ANTI_SANCTION_PLAIN,
            "10.202.10.202", "10.202.10.202", null,
            iranOnly = true,
        ),
    )

    fun byId(id: String?): DnsService? = all.firstOrNull { it.id == id }

    /** Effective service for a stored selection; AUTO falls back to Cloudflare until measured. */
    fun effective(selectedId: String?, autoPickedId: String?): DnsService =
        byId(selectedId) ?: byId(autoPickedId) ?: all.first()

    // Session snapshot for cores (v0.7.23): Aether/
    // AmneziaWG read DNS at process start; the service
    // publishes its connect-time snapshot here so a
    // mid-session settings change cannot re-aim a
    // failover restart. Null = no session yet (Prefs).
    @Volatile var sessionSelectedId: String? = null
    @Volatile var sessionAutoPickedId: String? = null
    @Volatile var sessionSnapshotSet: Boolean = false

    /** Session over: cores started outside a session
     *  (diagnostics throwaway core) must read the
     *  current Settings pick, not the last session's
     *  snapshot. The snapshot was never cleared, so a
     *  DNS change made while disconnected was ignored
     *  by diagnostics until the next real connect. */
    fun clearSessionSnapshot() {
        sessionSnapshotSet = false
        sessionSelectedId = null
        sessionAutoPickedId = null
    }

    fun effectiveSession(
        prefsSelectedId: String?,
        prefsAutoPickedId: String?,
    ): DnsService = if (sessionSnapshotSet) {
        effective(sessionSelectedId, sessionAutoPickedId)
    } else {
        effective(prefsSelectedId, prefsAutoPickedId)
    }

    /**
     * In-tunnel/core resolver rule (v0.7.23): Iranian
     * anti-sanction and encrypted-only picks cannot be
     * spoken by the tunnel/core DNS path, so they fall
     * back to Cloudflare — explicitly, with a UI
     * notice, never a silent plain downgrade to the
     * encrypted service's plain primary.
     */
    fun inTunnel(service: DnsService): DnsService =
        if (service.iranOnly ||
            service.encryptedGroup != null
        ) {
            byId("cloudflare") ?: service
        } else {
            service
        }
}

/**
 * DNS response validation shared by DNS-only forwarding
 * and [DnsPing] (v0.7.7): txid + QR alone accepted the
 * Iranian filter sink — a hijacked answer for a blocked
 * name points at 10.10.34.0/24, and probe()/auto-pick
 * claimed a working resolver on it. A valid response
 * echoes the question (name labels + qtype/qclass, the
 * ResolverRacer rule; EDNS additional in the query is
 * not part of the question and is not compared) and
 * carries no A answer inside the sink range. Only that
 * /24 is rejected: Electro/Shecan legitimately answer
 * with their own public proxy IPs, which pass.
 */
internal object DnsResponseCheck {

    /** [requireComplete] (probe/ping): a TC=1 answer proves
     *  nothing about usable resolution — reject it there.
     *  Forwarding paths accept TC so the stub retries TCP. */
    fun isValid(
        query: ByteArray, response: ByteArray,
        requireComplete: Boolean = false,
    ): Boolean {
        if (response.size < 12 || query.size < 12) return false
        if (response[0] != query[0] || response[1] != query[1]) {
            return false
        }
        if (response[2].toInt() and 0x80 == 0) return false // QR
        if (requireComplete &&
            response[2].toInt() and 0x02 != 0
        ) return false // TC: probe/ping need a full answer
        val queryQuestions = u16(query, 4)
        val responseQuestions = u16(response, 4)
        if (queryQuestions < 1 || responseQuestions < 1) return false
        // Question echo: walk the query's first question
        // (labels + qtype/qclass) and compare byte-for-byte
        // with the response's first question. A query name
        // cannot use compression.
        val questionEnd = questionEnd(query, 12) ?: return false
        val questionLength = questionEnd - 12
        if (response.size < 12 + questionLength) return false
        // Case-insensitive label compare (0x20 randomization:
        // resolvers may echo different case); length bytes and
        // qtype/qclass stay exact.
        var qi = 12
        val qEnd = 12 + questionLength
        while (qi < qEnd - 4) {
            val labelLen = query[qi].toInt() and 0xFF
            if (response[qi] != query[qi]) return false
            if (labelLen == 0) { qi++; break }
            if (labelLen and 0xC0 != 0) return false
            for (j in 1..labelLen) {
                val a = query[qi + j].toInt() and 0xFF
                val b = response[qi + j].toInt() and 0xFF
                val la = if (a in 65..90) a + 32 else a
                val lb = if (b in 65..90) b + 32 else b
                if (la != lb) return false
            }
            qi += 1 + labelLen
        }
        for (i in qEnd - 4 until qEnd) {
            if (response[i] != query[i]) return false
        }
        // Answer walk: skip every question, then scan A
        // records for the sink range. Compression pointers
        // in answer names are skipped, never followed.
        var pos = 12
        repeat(responseQuestions) {
            pos = questionEnd(response, pos) ?: return false
        }
        // Scan answer + authority + additional: a sink A
        // hidden in additional (glue) is still a hijack.
        val answers = u16(response, 6) + u16(response, 8) +
            u16(response, 10)
        val truncated = response[2].toInt() and 0x02 != 0
        repeat(answers) {
            pos = skipName(response, pos) ?: return truncated
            if (pos + 10 > response.size) return truncated
            val type = u16(response, pos)
            val rdLength = u16(response, pos + 8)
            val rdata = pos + 10
            if (rdata + rdLength > response.size) return truncated
            if (type == 1 && rdLength == 4 &&
                !isPublicAnswerV4(response, rdata)
            ) {
                // Sinkhole/rebinding (v0.7.23): any
                // non-public A answer (Iran filter sink
                // 10.10.34.0/24, private, CGNAT,
                // loopback, link-local, documentation,
                // multicast, reserved) rejects the
                // whole response. 0.0.0.0 stays allowed:
                // it is an explicit block answer
                // (AdGuard-style), connects nowhere.
                return false
            }
            if (type == 28 && rdLength == 16 &&
                !isPublicAnswerV6(response, rdata)
            ) {
                return false
            }
            pos = rdata + rdLength
        }
        return true
    }

    private fun isPublicAnswerV4(
        response: ByteArray, offset: Int,
    ): Boolean {
        val a = response[offset].toInt() and 0xFF
        val b = response[offset + 1].toInt() and 0xFF
        val c = response[offset + 2].toInt() and 0xFF
        if (a == 0 && b == 0 && c == 0 &&
            (response[offset + 3].toInt() and 0xFF) == 0
        ) {
            return true // explicit block answer
        }
        return when {
            a == 0 || a == 10 || a == 127 -> false
            a == 100 && b in 64..127 -> false // CGNAT
            a == 169 && b == 254 -> false // link-local
            a == 172 && b in 16..31 -> false
            a == 192 && b == 168 -> false
            a == 192 && b == 0 && c == 0 -> false
            a == 192 && b == 0 && c == 2 -> false // TEST-NET-1
            a == 198 && b == 51 && c == 100 -> false
            a == 203 && b == 0 && c == 113 -> false
            a == 198 && b in 18..19 -> false // benchmarking
            a >= 224 -> false // multicast/reserved
            else -> true
        }
    }

    private fun isPublicAnswerV6(
        response: ByteArray, offset: Int,
    ): Boolean {
        fun b(i: Int) = response[offset + i].toInt() and 0xFF
        // Index checks, no 16-element list per AAAA
        // record on the forwarding hot path.
        if ((0 until 16).all { b(it) == 0 }) return true
        if ((0 until 15).all { b(it) == 0 } && b(15) == 1) {
            return false // loopback
        }
        val first = b(0)
        val second = b(1)
        return when {
            first == 0xFF -> false // multicast
            first == 0xFE && (second and 0xC0) == 0x80 ->
                false // link-local fe80::/10
            (first and 0xFE) == 0xFC -> false // ULA fc00::/7
            first == 0x20 && second == 0x01 &&
                b(2) == 0x0D && b(3) == 0xB8 ->
                false // documentation
            // IPv4-mapped ::ffff:a.b.c.d judged by v4.
            (0 until 10).all { b(it) == 0 } &&
                b(10) == 0xFF && b(11) == 0xFF ->
                isPublicAnswerV4(response, offset + 12)
            else -> true
        }
    }

    /** SERVFAIL echoing the query (header+question only,
     *  counts zeroed): upstream failure must answer fast so
     *  the stub retries another resolver instead of hanging
     *  to its own timeout (v0.7.13). Null if unparseable. */
    fun servfail(query: ByteArray): ByteArray? =
        synthesize(query, rcode = 2, truncated = false)

    /** Proper TC truncation: header (TC set) + question
     *  only, AN/NS/AR zeroed — never a mid-record cut,
     *  which stubs reject as malformed (v0.7.13). */
    fun truncated(queryOrResponse: ByteArray): ByteArray? =
        synthesize(queryOrResponse, rcode = -1, truncated = true)

    /** Fit [response] to [maxPayload]: oversize becomes a
     *  proper TC answer built from its own question. */
    fun fit(response: ByteArray, maxPayload: Int): ByteArray {
        if (response.size <= maxPayload) return response
        return truncated(response) ?: response.copyOf(
            minOf(maxPayload, response.size),
        ).also {
            if (it.size >= 3) {
                it[2] = (it[2].toInt() or 0x02).toByte()
            }
        }
    }

    private fun synthesize(
        source: ByteArray, rcode: Int, truncated: Boolean,
    ): ByteArray? {
        if (source.size < 12) return null
        val qd = u16(source, 4)
        if (qd < 1) return null
        var pos = 12
        repeat(qd) { pos = questionEnd(source, pos) ?: return null }
        val out = source.copyOf(pos)
        out[2] = ((out[2].toInt() and 0x01) or 0x80 or
            if (truncated) 0x02 else 0).toByte() // QR+RD(+TC)
        val oldRcode = out[3].toInt() and 0x0F
        out[3] = ((out[3].toInt() and 0x70) or 0x80 or
            if (rcode >= 0) rcode else oldRcode).toByte() // RA
        out[6] = 0; out[7] = 0; out[8] = 0; out[9] = 0
        out[10] = 0; out[11] = 0
        return out
    }

    private fun u16(bytes: ByteArray, offset: Int): Int =
        ((bytes[offset].toInt() and 0xFF) shl 8) or
            (bytes[offset + 1].toInt() and 0xFF)

    /** End offset (exclusive) of the question at [start]:
     *  labels (or one compression pointer) + qtype/qclass. */
    private fun questionEnd(bytes: ByteArray, start: Int): Int? {
        val nameEnd = skipName(bytes, start) ?: return null
        val end = nameEnd + 4
        return if (end <= bytes.size) end else null
    }

    private fun skipName(bytes: ByteArray, start: Int): Int? {
        var pos = start
        while (true) {
            if (pos >= bytes.size) return null
            val length = bytes[pos].toInt() and 0xFF
            when {
                length == 0 -> return pos + 1
                length and 0xC0 == 0xC0 ->
                    return if (pos + 2 <= bytes.size) pos + 2 else null
                length and 0xC0 != 0 -> return null
                else -> pos += 1 + length
            }
        }
    }
}

/**
 * Measures real DNS response time: sends an A query for a stable name and
 * times the answer. Median of [samples]. Blocking — call on IO dispatcher.
 * Returns null if the resolver does not answer.
 */
object DnsPing {

    fun measureMs(serverIp: String, samples: Int = 3, timeoutMs: Int = 2_000): Long? {
        val times = mutableListOf<Long>()
        repeat(samples.coerceIn(1, 10)) {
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
                // Must be a real answer: txid + question echo,
                // QR set, rcode 0, at least one answer, and no
                // Iran sink (10.10.34.0/24) A record — a
                // filtered/SERVFAIL/spoofed reply must not win
                // auto-pick (audit; sink check v0.7.7).
                val bytes = buffer.copyOf(response.length)
                val valid = DnsResponseCheck.isValid(query, bytes, requireComplete = true) &&
                    (bytes[3].toInt() and 0x0F) == 0 &&
                    (((bytes[6].toInt() and 0xFF) shl 8) or
                        (bytes[7].toInt() and 0xFF)) > 0
                if (valid) System.currentTimeMillis() - started else null
            }
        } catch (e: Exception) {
            null
        }
    }

    /** Time an actual DoH round trip (auto-pick, v0.7.13):
     *  plain-UDP ping ranked resolvers whose DoH — the
     *  transport the tunnel actually uses — was dead/slow.
     *  Median of [samples]; null = DoH unusable. */
    fun measureDohMs(
        service: DnsService, samples: Int = 2,
        timeoutMs: Int = 3_000,
    ): Long? {
        val url = service.dohUrl ?: return null
        val ip = service.dohIp ?: service.primary
        val times = mutableListOf<Long>()
        repeat(samples.coerceIn(1, 10)) {
            val query = buildQuery("cloudflare.com")
            val started = System.currentTimeMillis()
            val body = DohIp.post(url, ip, query, timeoutMs)
            if (body != null &&
                DnsResponseCheck.isValid(
                    query, body, requireComplete = true,
                ) && (body[3].toInt() and 0x0F) == 0
            ) {
                times.add(System.currentTimeMillis() - started)
            }
        }
        if (times.isEmpty()) return null
        times.sort()
        return times[times.size / 2]
    }

    /**
     * Measure the transport the service actually uses:
     * encrypted services through the helper, DoH services
     * over DoH, the rest plain. Auto-pick and diagnostics
     * must never rank an encrypted service by a plain-UDP
     * answer it would never use. Median of [samples];
     * null = unusable. Blocking — IO dispatcher.
     */
    fun measureServiceMs(
        service: DnsService, samples: Int = 2,
        timeoutMs: Int = 4_000,
    ): Long? {
        val group = service.encryptedGroup
        if (group != null) {
            if (!DnsHelperProcess.available()) return null
            val times = mutableListOf<Long>()
            repeat(samples.coerceIn(1, 10)) {
                val query = buildQuery("cloudflare.com")
                val started = System.currentTimeMillis()
                val result = DnsHelperProcess.query(
                    group, query, timeoutMs,
                )
                val body = result?.first
                if (body != null &&
                    DnsResponseCheck.isValid(
                        query, body, requireComplete = true,
                    ) && (body[3].toInt() and 0x0F) == 0
                ) {
                    times.add(
                        System.currentTimeMillis() - started,
                    )
                }
            }
            if (times.isEmpty()) return null
            times.sort()
            return times[times.size / 2]
        }
        // DoH service measured by DoH only (v0.7.26):
        // plain-UDP fallback let a DoH-dead service win
        // auto-pick, then DNS-only fail-closed SERVFAIL.
        // Plain-only services (Quad9/OpenDNS, dohUrl
        // null) measure by plain DNS (all-cores audit):
        // they returned null unconditionally, so they
        // could never win auto-pick or show a ping.
        return if (service.dohUrl != null) {
            measureDohMs(service, samples, timeoutMs)
        } else {
            measureMs(service.primary, samples, timeoutMs)
        }
    }

    private fun buildQuery(hostname: String): ByteArray {
        val id = Random.nextInt(0x10000)
        val out = java.io.ByteArrayOutputStream(32)
        out.write(id shr 8); out.write(id and 0xFF)
        out.write(0x01); out.write(0x00) // RD
        out.write(0); out.write(1)       // QDCOUNT
        out.write(0); out.write(0)       // ANCOUNT
        out.write(0); out.write(0)       // NSCOUNT
        out.write(0); out.write(0)       // ARCOUNT
        hostname.split(".").forEach { label ->
            val bytes = label.toByteArray(Charsets.US_ASCII)
            out.write(bytes.size)
            out.write(bytes, 0, bytes.size)
        }
        out.write(0)                   // root
        out.write(0); out.write(1)     // QTYPE A
        out.write(0); out.write(1)     // QCLASS IN
        return out.toByteArray()
    }
}

/**
 * DoH POST to an IP-literal endpoint (core audit P2): the
 * hostname form (https://cloudflare-dns.com/…) made Android's
 * system resolver look the DoH host up in the clear — a leak
 * and a sinkhole point that killed DoH before fallback. Here
 * we dial [dohIp] directly, carry the name in SNI + Host, and
 * verify the certificate against the hostname (the
 * ResolverRacer pattern). No system DNS is ever consulted.
 * [proxy] routes through the tunnel SOCKS when given.
 * Returns the wire-format response body or null. Blocking.
 */
object DohIp {
    // Shared SSLSocketFactory per DoH host (v0.7.13 speed):
    // a fresh factory per query defeated HttpsURLConnection
    // connection pooling — every DNS query paid TCP+TLS.
    // Keyed by host (SNI is baked into the factory), bounded.
    private val factories =
        java.util.concurrent.ConcurrentHashMap<
            String, javax.net.ssl.SSLSocketFactory,
            >()

    private fun factoryFor(
        host: String,
    ): javax.net.ssl.SSLSocketFactory {
        // computeIfAbsent (getOrPut on a ConcurrentHashMap
        // is not atomic) + hard cap: hosts are a fixed
        // service set, anything past 32 is not cached.
        factories[host]?.let { return it }
        if (factories.size >= 32) {
            return makeFactory(host)
        }
        return factories.computeIfAbsent(host) {
            makeFactory(it)
        }
    }

    private fun makeFactory(
        host: String,
    ): javax.net.ssl.SSLSocketFactory {
        val defaultFactory =
            javax.net.ssl.SSLSocketFactory.getDefault()
                as javax.net.ssl.SSLSocketFactory
        return object : javax.net.ssl.SSLSocketFactory() {
                override fun getDefaultCipherSuites() =
                    defaultFactory.defaultCipherSuites
                override fun getSupportedCipherSuites() =
                    defaultFactory.supportedCipherSuites
                override fun createSocket(
                    s: java.net.Socket, h: String,
                    port: Int, autoClose: Boolean,
                ): java.net.Socket {
                    val socket = defaultFactory.createSocket(
                        s, h, port, autoClose,
                    ) as javax.net.ssl.SSLSocket
                    socket.sslParameters =
                        javax.net.ssl.SSLParameters().apply {
                            serverNames = listOf(
                                javax.net.ssl.SNIHostName(host),
                            )
                        }
                    return socket
                }
                override fun createSocket(h: String, port: Int) =
                    defaultFactory.createSocket(h, port)
                override fun createSocket(
                    h: String, port: Int,
                    localHost: InetAddress, localPort: Int,
                ) = defaultFactory.createSocket(
                    h, port, localHost, localPort,
                )
                override fun createSocket(
                    address: InetAddress, port: Int,
                ) = defaultFactory.createSocket(address, port)
                override fun createSocket(
                    address: InetAddress, port: Int,
                    localAddress: InetAddress, localPort: Int,
            ) = defaultFactory.createSocket(
                address, port, localAddress, localPort,
            )
        }
    }

    fun post(
        dohUrl: String,
        dohIp: String,
        query: ByteArray,
        timeoutMs: Int,
        proxy: java.net.Proxy? = null,
    ): ByteArray? {
        if (timeoutMs < 100) return null
        return try {
            val parsed = java.net.URL(dohUrl)
            val host = parsed.host
            val path = parsed.path.ifEmpty { "/dns-query" }
            val url = java.net.URL("https://$dohIp$path")
            val conn = (if (proxy != null) {
                url.openConnection(proxy)
            } else {
                url.openConnection()
            }) as javax.net.ssl.HttpsURLConnection
            conn.connectTimeout = timeoutMs
            conn.readTimeout = timeoutMs
            conn.requestMethod = "POST"
            conn.doOutput = true
            conn.setRequestProperty(
                "Content-Type", "application/dns-message",
            )
            conn.setRequestProperty(
                "Accept", "application/dns-message",
            )
            conn.setRequestProperty("Host", host)
            conn.sslSocketFactory = factoryFor(host)
            conn.setRequestProperty("Connection", "keep-alive")
            // Certificate is issued for the hostname, not the IP.
            conn.hostnameVerifier =
                javax.net.ssl.HostnameVerifier { _, session ->
                    javax.net.ssl.HttpsURLConnection
                        .getDefaultHostnameVerifier()
                        .verify(host, session)
                }
            val deadlineMs =
                System.currentTimeMillis() + timeoutMs
            val body = HttpBody.withDeadline(conn, deadlineMs) {
                conn.outputStream.use { it.write(query) }
                if (conn.responseCode != 200) {
                    null
                } else {
                    HttpBody.read(
                        conn, deadlineMs, 65_536,
                    ).takeIf { it.complete }?.bytes
                }
            }
            body?.takeIf { it.size >= 12 }
        } catch (_: Throwable) {
            null
        }
    }
}
