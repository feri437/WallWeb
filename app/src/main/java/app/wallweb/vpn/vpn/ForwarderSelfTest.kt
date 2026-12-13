package app.wallweb.vpn.vpn

import android.os.ParcelFileDescriptor
import android.system.ErrnoException
import android.system.Os
import android.system.OsConstants
import android.system.StructPollfd
import app.wallweb.vpn.DiagLog
import app.wallweb.vpn.dns.DnsResponseCheck
import app.wallweb.vpn.dns.ResolverRacer
import java.io.FileDescriptor
import java.nio.ByteBuffer

/**
 * Traffic self-test THROUGH the TUN forwarder (audit C1).
 *
 * The SOCKS HTTPS probe proves the core works, but apps don't talk
 * SOCKS — they send IP packets into the TUN. Field report 2026-12-11:
 * "connected, ping 145 ms, Telegram dead" while every probe passed.
 * This test exercises exactly what apps use: a synthetic DNS query and
 * a synthetic TCP flow (SYN -> SYN-ACK -> HTTP GET -> response bytes)
 * injected as raw IP packets into a throwaway [Tun2Socks] instance
 * backed by a socketpair, talking to the real running core SOCKS port.
 *
 * Blocking — call on IO. Never throws.
 */
object ForwarderSelfTest {

    data class Result(
        val dnsOk: Boolean,
        val tcpOk: Boolean,
        val latencyMs: Long,
        val detail: String,
    ) {
        val ok: Boolean get() = dnsOk && tcpOk
    }

    private const val CLIENT_IP = 0x0A0A0A02 // 10.10.10.2
    private const val DNS_IP = 0x01010101 // 1.1.1.1
    private const val CLIENT_PORT = 53000
    private const val TCP_PORT = 53100

    fun run(
        proxyPort: Int,
        dnsDohUrl: String? = null,
        dnsDohIp: String? = null,
        dnsUdpPort: Int? = null,
        timeoutMs: Long = 20_000,
        /** Chosen service primary: the query goes to THIS
         *  resolver (v0.7.13) — no silent Cloudflare
         *  substitution masking a dead chosen service. */
        dnsResolverIp: String? = null,
    ): Result {
        val startedAt = System.currentTimeMillis()
        var forwarder: Tun2Socks? = null
        var pfd: ParcelFileDescriptor? = null
        var peer: FileDescriptor? = null
        return try {
            val fd0 = FileDescriptor()
            val fd1 = FileDescriptor()
            Os.socketpair(
                OsConstants.AF_UNIX, OsConstants.SOCK_DGRAM, 0, fd0, fd1,
            )
            peer = fd1
            pfd = ParcelFileDescriptor.dup(fd0)
            try { Os.close(fd0) } catch (_: Throwable) {}
            val peerFd = fd1
            forwarder = Tun2Socks(
                tunFd = pfd,
                proxyHost = "127.0.0.1",
                proxyPort = proxyPort,
                udpDropNonDns = dnsUdpPort != null,
                dnsUdpPort = dnsUdpPort,
                dnsDohUrl = dnsDohUrl,
                dnsDohIp = dnsDohIp,
                dnsResolverIp = dnsResolverIp,
            ).also { it.start() }
            val dnsTargetIp = dnsResolverIp?.let { ip ->
                ip.split(".").mapNotNull { it.toIntOrNull() }
                    .takeIf { it.size == 4 }
                    ?.fold(0) { acc, o -> (acc shl 8) or o }
            } ?: DNS_IP

            val deadline = startedAt + timeoutMs
            // DNS gets 3/5 of the budget; the rest is
            // reserved for the TCP proof. The old single
            // query waited out the WHOLE deadline on a
            // first-query SERVFAIL (no retransmit), so
            // the test failed at 20 s and the retry —
            // warm by then — passed in 3.9 s.
            val dnsDeadline = minOf(
                deadline, startedAt + timeoutMs * 3 / 5,
            )

            // 1) DNS query for example.com through the
            // forwarder, retransmitted like a real stub:
            // on SERVFAIL/invalid answer and on 3 s of
            // silence, until the DNS budget ends.
            val query = buildDnsQuery("example.com", 0x4242)
            var resolvedIp: Int? = null
            var dnsOk = false
            var dnsAttempts = 0
            while (System.currentTimeMillis() < dnsDeadline &&
                !dnsOk
            ) {
                dnsAttempts++
                writePacket(
                    peerFd,
                    udpPacket(
                        CLIENT_IP, CLIENT_PORT,
                        dnsTargetIp, 53, query,
                    ),
                )
                val attemptDeadline = minOf(
                    dnsDeadline,
                    System.currentTimeMillis() + 3_000,
                )
                var retryNow = false
                while (System.currentTimeMillis() <
                    attemptDeadline && !dnsOk && !retryNow
                ) {
                    val waitMs = (attemptDeadline -
                        System.currentTimeMillis())
                        .coerceIn(1, 3_000).toInt()
                    val packet = readPacket(peerFd, waitMs)
                        ?: break
                    val payload = udpPayload(packet) ?: continue
                    if (payload.size < 12) continue
                    if ((payload[0].toInt() and 0xFF) != 0x42 ||
                        (payload[1].toInt() and 0xFF) != 0x42
                    ) continue
                    // Validated + public A only (v0.7.13):
                    // sink/private answers are DNS-dead, and
                    // SERVFAIL/TC never count as success —
                    // but they DO trigger a retransmit
                    // instead of waiting out the deadline.
                    if (!DnsResponseCheck.isValid(
                            query, payload,
                            requireComplete = true,
                        ) || (payload[3].toInt() and 0x0F) != 0
                    ) {
                        retryNow = true
                        break
                    }
                    resolvedIp = parseFirstA(payload)
                    dnsOk = resolvedIp != null &&
                        ResolverRacer.isPublicIpv4(
                            Tun2Socks.ipToString(resolvedIp),
                        )
                    if (!dnsOk) retryNow = true
                }
                if (!dnsOk &&
                    System.currentTimeMillis() < dnsDeadline
                ) {
                    // Brief pause so a transient negative
                    // cache / cold core can clear; the
                    // retransmit is the recovery path a
                    // real stub resolver would take.
                    Thread.sleep(700)
                }
            }
            // DNS dead != tunnel dead: still prove TCP so
            // the label can say tunnel-ok/DNS-dead.
            val targetIp = if (dnsOk) {
                resolvedIp ?: DNS_IP
            } else DNS_IP

            // 2) TCP SYN -> SYN-ACK -> ACK + HTTP GET -> response data.
            // SYN retransmitted every 3 s until SYN-ACK
            // (one lost SYN used to wait out the deadline).
            val clientSeq = 1000
            fun sendSyn() {
                writePacket(
                    peerFd,
                    tcpPacket(
                        CLIENT_IP, TCP_PORT, targetIp, 80,
                        seq = clientSeq, ack = 0,
                        flags = 0x02, payload = null,
                    ),
                )
            }
            sendSyn()
            var nextSynAt = System.currentTimeMillis() + 3_000
            var serverSeqNext: Int? = null
            var tcpOk = false
            var sentGet = false
            while (System.currentTimeMillis() < deadline && !tcpOk) {
                val waitMs = (minOf(deadline, nextSynAt) -
                    System.currentTimeMillis())
                    .coerceIn(1, 3_000).toInt()
                val packet = readPacket(peerFd, waitMs)
                if (packet == null) {
                    if (serverSeqNext == null &&
                        System.currentTimeMillis() >= nextSynAt &&
                        System.currentTimeMillis() < deadline
                    ) {
                        sendSyn()
                        nextSynAt =
                            System.currentTimeMillis() + 3_000
                    }
                    continue
                }
                val tcp = parseTcp(packet) ?: continue
                if (tcp.dstPort != TCP_PORT) continue
                if (tcp.flags and 0x04 != 0) break // RST
                if (tcp.flags and 0x12 == 0x12 && serverSeqNext == null) {
                    // SYN-ACK
                    serverSeqNext = tcp.seq + 1
                    val get = "GET / HTTP/1.0\r\nHost: example.com\r\n\r\n"
                        .toByteArray(Charsets.US_ASCII)
                    writePacket(
                        peer,
                        tcpPacket(
                            CLIENT_IP, TCP_PORT, targetIp, 80,
                            seq = clientSeq + 1, ack = serverSeqNext,
                            flags = 0x18, payload = get,
                        ),
                    )
                    sentGet = true
                    continue
                }
                if (sentGet && tcp.payload.isNotEmpty()) {
                    val text = String(tcp.payload, Charsets.US_ASCII)
                    if (text.contains("HTTP/")) tcpOk = true
                }
            }
            finish(
                Result(
                    dnsOk = dnsOk,
                    tcpOk = tcpOk,
                    latencyMs = elapsed(startedAt),
                    detail = when {
                        dnsOk && tcpOk -> "dns=ok tcp=ok"
                        !dnsOk && tcpOk ->
                            "tunnel-ok/DNS-dead"
                        dnsOk -> "dns=ok tcp=no-data"
                        else -> "dns=no-answer tcp=no-data"
                    } + " target=${Tun2Socks.ipToString(targetIp)}" +
                        " dnsAttempts=$dnsAttempts",
                )
            )
        } catch (t: Throwable) {
            finish(
                Result(false, false, elapsed(startedAt), "exception: $t"),
            )
        } finally {
            try { forwarder?.stop() } catch (_: Throwable) {}
            try { pfd?.close() } catch (_: Throwable) {}
            try { peer?.let { Os.close(it) } } catch (_: Throwable) {}
        }
    }

    private fun finish(result: Result): Result {
        DiagLog.log(
            "forwarder self-test ${if (result.ok) "ok" else "FAILED"}",
            "${result.detail} latency=${result.latencyMs}ms",
        )
        return result
    }

    private fun elapsed(startedAt: Long) =
        System.currentTimeMillis() - startedAt

    // ------------------------------------------------------------ packets

    private fun writePacket(fd: FileDescriptor, packet: ByteArray) {
        Os.write(fd, ByteBuffer.wrap(packet))
    }

    private fun readPacket(fd: FileDescriptor, timeoutMs: Int): ByteArray? {
        val pollFd = StructPollfd().apply {
            this.fd = fd
            events = OsConstants.POLLIN.toShort()
        }
        val ready = try {
            Os.poll(arrayOf(pollFd), timeoutMs)
        } catch (e: ErrnoException) {
            return null
        }
        if (ready <= 0) return null
        val buffer = ByteBuffer.allocate(65535)
        val read = try {
            Os.read(fd, buffer)
        } catch (e: ErrnoException) {
            return null
        }
        if (read <= 0) return null
        return ByteArray(read).also {
            buffer.flip()
            buffer.get(it)
        }
    }

    private fun ipHeader(
        srcIp: Int, dstIp: Int, protocol: Int, payloadLength: Int,
    ): ByteArray {
        val header = ByteArray(20)
        header[0] = 0x45
        Tun2Socks.put16(header, 2, 20 + payloadLength)
        Tun2Socks.put16(header, 6, 0x4000) // DF
        header[8] = 64
        header[9] = protocol.toByte()
        Tun2Socks.put32(header, 12, srcIp)
        Tun2Socks.put32(header, 16, dstIp)
        Tun2Socks.put16(header, 10, checksum(header, 0, 20))
        return header
    }

    private fun udpPacket(
        srcIp: Int, srcPort: Int, dstIp: Int, dstPort: Int, payload: ByteArray,
    ): ByteArray {
        val udp = ByteArray(8 + payload.size)
        Tun2Socks.put16(udp, 0, srcPort)
        Tun2Socks.put16(udp, 2, dstPort)
        Tun2Socks.put16(udp, 4, udp.size)
        payload.copyInto(udp, 8)
        return ipHeader(srcIp, dstIp, 17, udp.size) + udp
    }

    private fun tcpPacket(
        srcIp: Int, srcPort: Int, dstIp: Int, dstPort: Int,
        seq: Int, ack: Int, flags: Int, payload: ByteArray?,
    ): ByteArray {
        val body = payload ?: ByteArray(0)
        val tcp = ByteArray(20 + body.size)
        Tun2Socks.put16(tcp, 0, srcPort)
        Tun2Socks.put16(tcp, 2, dstPort)
        Tun2Socks.put32(tcp, 4, seq)
        Tun2Socks.put32(tcp, 8, ack)
        tcp[12] = (5 shl 4).toByte()
        tcp[13] = flags.toByte()
        Tun2Socks.put16(tcp, 14, 65535)
        body.copyInto(tcp, 20)
        return ipHeader(srcIp, dstIp, 6, tcp.size) + tcp
    }

    private data class TcpSegment(
        val dstPort: Int,
        val seq: Int,
        val flags: Int,
        val payload: ByteArray,
    )

    private fun parseTcp(packet: ByteArray): TcpSegment? {
        if (packet.size < 40) return null
        if ((packet[0].toInt() shr 4) != 4) return null
        val ihl = (packet[0].toInt() and 0xF) * 4
        if ((packet[9].toInt() and 0xFF) != 6) return null
        val total = Tun2Socks.u16(packet, 2).coerceAtMost(packet.size)
        if (total < ihl + 20) return null
        val dataOffset = ((packet[ihl + 12].toInt() shr 4) and 0xF) * 4
        val payloadStart = ihl + dataOffset
        return TcpSegment(
            dstPort = Tun2Socks.u16(packet, ihl + 2),
            seq = Tun2Socks.i32(packet, ihl + 4),
            flags = packet[ihl + 13].toInt() and 0xFF,
            payload = if (payloadStart < total) {
                packet.copyOfRange(payloadStart, total)
            } else {
                ByteArray(0)
            },
        )
    }

    private fun udpPayload(packet: ByteArray): ByteArray? {
        if (packet.size < 28) return null
        if ((packet[0].toInt() shr 4) != 4) return null
        val ihl = (packet[0].toInt() and 0xF) * 4
        if ((packet[9].toInt() and 0xFF) != 17) return null
        val total = Tun2Socks.u16(packet, 2).coerceAtMost(packet.size)
        if (total < ihl + 8) return null
        if (Tun2Socks.u16(packet, ihl + 2) != CLIENT_PORT) return null
        return packet.copyOfRange(ihl + 8, total)
    }

    private fun checksum(data: ByteArray, offset: Int, length: Int): Int {
        var sum = 0L
        var i = offset
        while (i + 1 < offset + length) {
            sum += Tun2Socks.u16(data, i)
            i += 2
        }
        if (i < offset + length) sum += (data[i].toInt() and 0xFF) shl 8
        while (sum shr 16 != 0L) sum = (sum and 0xFFFF) + (sum shr 16)
        return (sum.inv() and 0xFFFF).toInt()
    }

    private fun buildDnsQuery(host: String, id: Int): ByteArray {
        val out = mutableListOf<Byte>()
        out += (id shr 8).toByte(); out += id.toByte()
        out += 0x01; out += 0x00 // RD
        out += 0; out += 1 // QDCOUNT
        out += 0; out += 0; out += 0; out += 0; out += 0; out += 0
        for (label in host.split(".")) {
            out += label.length.toByte()
            label.forEach { out += it.code.toByte() }
        }
        out += 0
        out += 0; out += 1 // A
        out += 0; out += 1 // IN
        return out.toByteArray()
    }

    private fun parseFirstA(response: ByteArray): Int? {
        if (response.size < 12) return null
        val qd = Tun2Socks.u16(response, 4)
        val an = Tun2Socks.u16(response, 6)
        var pos = 12
        repeat(qd) {
            pos = skipName(response, pos) ?: return null
            pos += 4
        }
        repeat(an) {
            pos = skipName(response, pos) ?: return null
            if (pos + 10 > response.size) return null
            val type = Tun2Socks.u16(response, pos)
            val rdLength = Tun2Socks.u16(response, pos + 8)
            val rdata = pos + 10
            if (type == 1 && rdLength == 4 && rdata + 4 <= response.size) {
                return Tun2Socks.i32(response, rdata)
            }
            pos = rdata + rdLength
        }
        return null
    }

    private fun skipName(data: ByteArray, start: Int): Int? {
        var pos = start
        while (pos < data.size) {
            val len = data[pos].toInt() and 0xFF
            if (len == 0) return pos + 1
            if (len and 0xC0 == 0xC0) return pos + 2
            pos += 1 + len
        }
        return null
    }
}

private fun MutableList<Byte>.toByteArray(): ByteArray {
    val out = ByteArray(size)
    forEachIndexed { index, byte -> out[index] = byte }
    return out
}
