package app.wallweb.vpn

import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.util.concurrent.Callable
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import kotlin.random.Random

/**
 * Shutdown / whitelist-mode detection (ACTIONABLE rank 3).
 *
 * Everyday Iranian filtering already sinkholes foreign DNS
 * to 10.10.34.x, so that signal ALONE must never stop a
 * retry — the verdict needs the full pattern:
 *
 *  - WHITELIST: sinkholed DNS + foreign UDP dead + foreign
 *    TCP/443 dead + a domestic (whitelisted) site reachable.
 *    Only approved services pass; no tunnel method can work.
 *  - SHUTDOWN: foreign TCP dead + UDP dead + domestic also
 *    unreachable + DNS sinkholed or no public DNS answer.
 *
 * Anything else is NONE and auto-retry proceeds as before.
 * The probe is bounded (~4 s worst case, signals in
 * parallel) and runs only on the auto-reconnect path,
 * never blocking a manual connect the user asked for.
 * Own package is excluded from the TUN/placeholder, so
 * these sockets measure the physical network.
 */
object ShutdownDetector {

    enum class Verdict { NONE, WHITELIST, SHUTDOWN }

    data class Signals(
        val sinkholeDns: Boolean,
        val udpDead: Boolean,
        val foreignTcpDead: Boolean,
        val domesticOk: Boolean,
        val dnsPublicAnswer: Boolean,
    )

    /** Pure verdict rule (mirrored in tools/sim_test.py). */
    fun classify(s: Signals): Verdict = when {
        s.sinkholeDns && s.udpDead && s.foreignTcpDead &&
            s.domesticOk -> Verdict.WHITELIST
        s.foreignTcpDead && s.udpDead && !s.domesticOk &&
            (s.sinkholeDns || !s.dnsPublicAnswer) ->
            Verdict.SHUTDOWN
        else -> Verdict.NONE
    }

    /** Iran filter sinkhole range 10.10.34.0/24. */
    fun isSinkholeIp(ip: String): Boolean =
        ip.startsWith("10.10.34.")

    // Foreign TCP/443 anchors (IP literals, no DNS needed).
    private val FOREIGN_TCP = listOf(
        "1.1.1.1", "8.8.8.8", "94.140.14.14",
    )
    // Plain-DNS resolvers asked directly (UDP/53).
    private val DNS_SERVERS = listOf("8.8.8.8", "1.1.1.1")
    // Foreign names the filter sinkholes in normal times.
    private val FOREIGN_NAMES = listOf(
        "www.youtube.com", "twitter.com",
    )
    // Domestic names that stay up in whitelist mode.
    private val DOMESTIC_NAMES = listOf(
        "www.aparat.com", "www.digikala.com",
    )

    /**
     * Probe all signals in parallel under ONE shared
     * deadline. Blocking — IO thread.
     *
     * Service-lifecycle audit: the old shape ran each
     * signal as one sequential task (4 DNS queries, 3 TCP
     * connects, domestic DNS+TCP per IP) and then got()
     * each future with its own fresh 4.5 s — worst case
     * ~18 s blocking the reconnect loop, and a timed-out
     * domestic/DNS task fell back to domesticOk=false /
     * dnsPublic=false, which MANUFACTURED a SHUTDOWN
     * verdict from an incomplete probe. Now every
     * sub-probe is its own future (wall ~3 s), and any
     * signal that does not complete by the deadline
     * makes the verdict NONE: an unfinished probe proves
     * nothing, so auto-retry proceeds as before.
     */
    fun probe(): Pair<Verdict, Signals> {
        val pool = Executors.newFixedThreadPool(12) { r ->
            Thread(r, "wallweb-shutdown-probe").apply {
                isDaemon = true
            }
        }
        val deadlineMs = System.currentTimeMillis() + 4_500
        var complete = true
        fun <T> get(
            f: java.util.concurrent.Future<T>,
            fallback: T,
        ): T {
            val remaining = deadlineMs -
                System.currentTimeMillis()
            if (remaining <= 0) {
                complete = false
                return fallback
            }
            return try {
                f.get(remaining, TimeUnit.MILLISECONDS)
            } catch (_: Throwable) {
                complete = false
                fallback
            }
        }
        try {
            val isPublic = { ip: String ->
                app.wallweb.vpn.dns.ResolverRacer
                    .isPublicIpv4(ip)
            }
            // Wave 1: foreign DNS, QUIC UDP, foreign TCP,
            // domestic DNS — all sub-probes in parallel.
            val foreignDns = FOREIGN_NAMES.flatMap { name ->
                DNS_SERVERS.map { server ->
                    pool.submit(Callable {
                        plainDnsA(name, server, 1_200)
                    })
                }
            }
            val udp = listOf("1.1.1.1", "8.8.8.8").map { ip ->
                pool.submit(Callable { quicUdpAlive(ip) })
            }
            val tcp = FOREIGN_TCP.map { ip ->
                pool.submit(Callable { tcpAlive(ip, 443, 1_800) })
            }
            val domesticDns = DOMESTIC_NAMES.flatMap { name ->
                DNS_SERVERS.map { server ->
                    pool.submit(Callable {
                        plainDnsA(name, server, 1_200)
                    })
                }
            }
            val foreignIps = foreignDns.flatMap {
                get(it, emptyList())
            }
            val sinkhole = foreignIps.any { isSinkholeIp(it) }
            val public = foreignIps.any(isPublic)
            val udpDead = udp.none { get(it, true) }
            val foreignTcpDead = tcp.none { get(it, true) }
            // Wave 2: domestic TCP to a bounded set of the
            // resolved public IPs, in parallel.
            val domesticIps = domesticDns
                .flatMap { get(it, emptyList()) }
                .filter(isPublic)
                .distinct()
                .take(4)
            val domesticTcp = domesticIps.map { ip ->
                pool.submit(Callable { tcpAlive(ip, 443, 1_800) })
            }
            val domesticOk = domesticTcp.any { get(it, false) }
            val signals = Signals(
                sinkholeDns = sinkhole,
                udpDead = udpDead,
                foreignTcpDead = foreignTcpDead,
                domesticOk = domesticOk,
                dnsPublicAnswer = public,
            )
            val verdict = if (complete) {
                classify(signals)
            } else {
                Verdict.NONE
            }
            DiagLog.log(
                "shutdown probe",
                "verdict=$verdict complete=$complete " +
                    "sinkhole=${signals.sinkholeDns} " +
                    "udpDead=${signals.udpDead} " +
                    "foreignTcpDead=${signals.foreignTcpDead} " +
                    "domesticOk=${signals.domesticOk} " +
                    "dnsPublic=${signals.dnsPublicAnswer}",
            )
            return verdict to signals
        } finally {
            pool.shutdownNow()
        }
    }

    private fun tcpAlive(
        ip: String, port: Int, timeoutMs: Int,
    ): Boolean = try {
        Socket().use { socket ->
            socket.connect(
                InetSocketAddress(ip, port), timeoutMs,
            )
            true
        }
    } catch (_: Throwable) {
        false
    }

    /**
     * QUIC UDP reachability: a long-header packet with an
     * unsupported version must draw a Version Negotiation
     * reply (RFC 9000 §6.1) from any QUIC server, with no
     * crypto state needed. Padded to 1200 bytes (the QUIC
     * minimum datagram) so anti-amplification limits do
     * not suppress the reply. Any datagram back = UDP to
     * foreign :443 passes; silence on both anchors after
     * 1.5 s each = UDP dead. Supporting signal only — the
     * verdict also needs sinkhole + TCP + domestic.
     */
    private fun quicUdpAlive(ip: String): Boolean = try {
        DatagramSocket().use { socket ->
            val dcid = ByteArray(8).also { Random.nextBytes(it) }
            val packet = ByteArray(1200)
            packet[0] = 0xC0.toByte() // long header, Initial
            // Unsupported (greased) version 0x1a2a3a4a.
            packet[1] = 0x1a; packet[2] = 0x2a
            packet[3] = 0x3a; packet[4] = 0x4a
            packet[5] = dcid.size.toByte()
            dcid.copyInto(packet, 6)
            packet[6 + dcid.size] = 0 // SCID length
            socket.soTimeout = 1_500
            socket.send(
                DatagramPacket(
                    packet, packet.size,
                    InetAddress.getByName(ip), 443,
                ),
            )
            val buffer = ByteArray(2048)
            val reply = DatagramPacket(buffer, buffer.size)
            socket.receive(reply)
            reply.length > 0
        }
    } catch (_: Throwable) {
        false
    }

    /**
     * One plain UDP DNS A query. The reply source is NOT
     * checked against the server: Iran's injector answers
     * with a spoofed source, and seeing that answer (the
     * 10.10.34.x sinkhole) is the point. TxID + echoed
     * question + QR bit still validated so stray datagrams
     * cannot fake a signal.
     */
    private fun plainDnsA(
        hostname: String, serverIp: String, timeoutMs: Int,
    ): List<String> {
        val txid = Random.nextInt(0x10000)
        val query = buildQuery(hostname, txid)
        return try {
            DatagramSocket().use { socket ->
                socket.soTimeout = timeoutMs
                socket.send(
                    DatagramPacket(
                        query, query.size,
                        InetAddress.getByName(serverIp), 53,
                    ),
                )
                val deadline =
                    System.currentTimeMillis() + timeoutMs
                val buffer = ByteArray(2048)
                while (System.currentTimeMillis() < deadline) {
                    socket.soTimeout = (deadline -
                        System.currentTimeMillis())
                        .coerceAtLeast(50).toInt()
                    val packet =
                        DatagramPacket(buffer, buffer.size)
                    socket.receive(packet)
                    val response =
                        buffer.copyOf(packet.length)
                    if (!isValidReply(query, txid, response)) {
                        continue
                    }
                    return app.wallweb.vpn.dns.ResolverRacer
                        .parseARecords(response)
                }
                emptyList()
            }
        } catch (_: Throwable) {
            emptyList()
        }
    }

    private fun isValidReply(
        query: ByteArray, txid: Int, response: ByteArray,
    ): Boolean {
        if (response.size < 12) return false
        val id = ((response[0].toInt() and 0xFF) shl 8) or
            (response[1].toInt() and 0xFF)
        if (id != txid) return false
        if (response[2].toInt() and 0x80 == 0) return false
        // Question section echoed (case-insensitive).
        val question = query.copyOfRange(12, query.size)
        if (response.size < 12 + question.size) return false
        for (i in question.indices) {
            val a = question[i].toInt() and 0xFF
            val b = response[12 + i].toInt() and 0xFF
            if (a != b &&
                !(a in 65..90 && b == a + 32) &&
                !(b in 65..90 && a == b + 32)
            ) {
                return false
            }
        }
        return true
    }

    private fun buildQuery(
        hostname: String, txid: Int,
    ): ByteArray {
        val out = java.io.ByteArrayOutputStream()
        out.write(txid shr 8); out.write(txid and 0xFF)
        out.write(0x01); out.write(0x00) // RD
        out.write(0); out.write(1) // QDCOUNT
        out.write(0); out.write(0)
        out.write(0); out.write(0)
        out.write(0); out.write(0)
        for (label in hostname.split(".")) {
            val bytes = label.toByteArray(Charsets.US_ASCII)
            out.write(bytes.size)
            out.write(bytes, 0, bytes.size)
        }
        out.write(0)
        out.write(0); out.write(1) // A
        out.write(0); out.write(1) // IN
        return out.toByteArray()
    }
}
