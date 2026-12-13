package app.wallweb.vpn.vpn

import android.os.ParcelFileDescriptor
import android.util.Log
import app.wallweb.vpn.dns.DnsResponseCheck
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.Socket
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock
import kotlin.random.Random

/**
 * DNS-only mode forwarder: the TUN routes only the chosen resolver IPs, so
 * the only packets arriving here are DNS queries. Each query is forwarded
 * directly to the resolver (our process is excluded from the VPN, so these
 * sockets take the normal network path) and the answer is written back as
 * an IP/UDP packet. Everything else on the phone stays direct — lightweight,
 * no full tunnel. Useful for gaming / sanction-blocked services that only
 * need a different resolver.
 */
class DnsOnlyForwarder(
    private val tunFd: ParcelFileDescriptor,
    private val resolverPrimary: String,
    private val resolverSecondary: String,
    /** DoH endpoint of the chosen service, when it has one. Plain UDP
     *  DNS to 1.1.1.1/8.8.8.8 is exactly what Iran filters (audit D1),
     *  so DoH is tried first whenever available. */
    private val dohUrl: String? = null,
    /** IP-literal endpoint for [dohUrl] (no system DNS
     *  lookup of the DoH hostname — core audit P2). */
    private val dohIp: String? = null,
    /** Encrypted-only service: [app.wallweb.vpn.dns.EncryptedDns]
     *  group served by the DNS helper. When set, queries go
     *  ONLY through the helper (DoQ/DNSCrypt/anonymized)
     *  and fail closed with SERVFAIL — plain DNS and DoH
     *  are never tried, so a dead helper or filtered
     *  encrypted transport cannot leak queries. */
    private val encryptedGroup: Int? = null,
) {
    private val running = AtomicBoolean(false)
    private val tunIn = FileInputStream(tunFd.fileDescriptor)
    private val tunOut = FileOutputStream(tunFd.fileDescriptor)
    private val tunWriteLock = ReentrantLock()
    private val ipId = AtomicInteger(Random.nextInt(0x10000))
    private val executor = ThreadPoolExecutor(
        0, 32, 30, TimeUnit.SECONDS,
        java.util.concurrent.SynchronousQueue(),
    ) { r -> Thread(r, "dns-only-worker").apply { isDaemon = true } }
    // Hedged-race workers (leader parks polling, so the
    // racers cannot share the leader pool).
    private val raceExecutor = ThreadPoolExecutor(
        0, 32, 30, TimeUnit.SECONDS,
        java.util.concurrent.SynchronousQueue(),
    ) { r -> Thread(r, "dns-only-race").apply { isDaemon = true } }

    @Volatile private var readerThread: Thread? = null

    fun start() {
        if (!running.compareAndSet(false, true)) return
        readerThread = Thread({
            try { readerLoop() } catch (t: Throwable) { Log.w(TAG, "DNS reader died", t) }
        }, "dns-only-tun").apply { isDaemon = true; start() }
    }

    fun isReaderAlive(): Boolean =
        running.get() && readerThread?.isAlive == true

    fun stop() {
        if (!running.compareAndSet(true, false)) return
        // Write barrier (v0.7.7), same fd-reuse guard as
        // Tun2Socks.stop: bounded wait for a writeTun past
        // its running check before the service closes the
        // TUN fd and the next session may reuse the number.
        try {
            if (tunWriteLock.tryLock(300, TimeUnit.MILLISECONDS)) {
                tunWriteLock.unlock()
            }
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
        }
        executor.shutdownNow()
        raceExecutor.shutdownNow()
        try { tunIn.close() } catch (_: Throwable) {}
        try { tunOut.close() } catch (_: Throwable) {}
        val t = readerThread
        if (t != null && t !== Thread.currentThread()) {
            try { t.join(500) } catch (_: InterruptedException) {
                Thread.currentThread().interrupt()
            }
        }
    }

    /**
     * Validated probe query through the same paths real queries
     * take (DoH first, then primary/secondary resolver): true only
     * when a response echoes the query id, is a response, has
     * rcode 0 and at least one answer. DNS-only must prove this
     * before claiming CONNECTED (audit: fake-connected DNS).
     * Blocking — IO dispatcher.
     */
    fun probe(): Boolean {
        // example.com A query, RD set.
        val query = byteArrayOf(
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00,
            7, 'e'.code.toByte(), 'x'.code.toByte(), 'a'.code.toByte(),
            'm'.code.toByte(), 'p'.code.toByte(), 'l'.code.toByte(),
            'e'.code.toByte(),
            3, 'c'.code.toByte(), 'o'.code.toByte(), 'm'.code.toByte(),
            0, 0x00, 0x01, 0x00, 0x01,
        )
        fun valid(response: ByteArray?): Boolean {
            if (response == null || !validComplete(query, response)) {
                return false
            }
            val rcode = response[3].toInt() and 0x0F
            val answers = ((response[6].toInt() and 0xFF) shl 8) or
                (response[7].toInt() and 0xFF)
            return rcode == 0 && answers > 0
        }
        if (encryptedGroup != null) {
            return valid(queryViaHelper(query, 6_000))
        }
        // Same hedged race as real queries (a single
        // sequential probe burned 2.5+2.5 s on a dead
        // primary before trying the secondary).
        val deadlineMs = System.currentTimeMillis() + 6_000
        fun remainingMs(): Int =
            (deadlineMs - System.currentTimeMillis())
                .coerceIn(1, Int.MAX_VALUE.toLong()).toInt()
        val tasks = if (dohUrl != null) {
            // DoH-only probe (v0.7.23): plain success
            // must not claim a DoH service works. The
            // secondary IP is the same DoH service
            // (same SNI/cert), hedged 900 ms later.
            val primaryIp = dohIp ?: resolverPrimary
            listOf(
                HedgedDnsRace.Task("doh", 0) {
                    queryViaDoh(query, remainingMs(), primaryIp)
                        ?.takeIf { valid(it) }
                },
                HedgedDnsRace.Task("doh2", 900) {
                    if (resolverSecondary == primaryIp) {
                        null
                    } else {
                        queryViaDoh(
                            query, remainingMs(),
                            resolverSecondary,
                        )?.takeIf { valid(it) }
                    }
                },
            )
        } else {
            listOf(
                HedgedDnsRace.Task("primary", 0) {
                    queryResolver(
                        resolverPrimary, query, remainingMs(),
                    )?.takeIf { valid(it) }
                },
                HedgedDnsRace.Task("secondary", 500) {
                    queryResolver(
                        resolverSecondary, query, remainingMs(),
                    )?.takeIf { valid(it) }
                },
            )
        }
        return HedgedDnsRace.run(
            raceExecutor, deadlineMs, tasks,
        ) != null
    }

    private fun readerLoop() {
        val buffer = ByteArray(32767)
        while (running.get()) {
            val length = try {
                tunIn.read(buffer)
            } catch (e: Exception) {
                if (running.get()) Log.w(TAG, "TUN read failed", e)
                break
            }
            if (length <= 0) {
                if (length < 0) break
                continue
            }
            try {
                handle(buffer, length)
            } catch (t: Throwable) {
                Log.w(TAG, "DNS packet handling failed", t)
            }
        }
    }

    private fun handle(packet: ByteArray, length: Int) {
        if (length < 28) return
        if ((packet[0].toInt() shr 4) == 6) {
            // IPv6 fast-reject (core audit P1): ::/0 is
            // routed here, and silently dropping it stalled
            // Happy Eyeballs. TCP RST / ICMPv6 unreachable
            // makes apps fall back to IPv4 immediately.
            handleIpv6(packet, length)
            return
        }
        if ((packet[0].toInt() shr 4) != 4) return
        val ihl = (packet[0].toInt() and 0xF) * 4
        val protocol = packet[9].toInt() and 0xFF
        val srcIp = Tun2Socks.i32(packet, 12)
        val dstIp = Tun2Socks.i32(packet, 16)
        val totalLength = Tun2Socks.u16(packet, 2).coerceAtMost(length)
        when (protocol) {
            17 -> { // UDP
                if (totalLength < ihl + 8) return
                val srcPort = Tun2Socks.u16(packet, ihl)
                val dstPort = Tun2Socks.u16(packet, ihl + 2)
                if (dstPort != 53) return
                val payloadStart = ihl + 8
                val payloadLength = totalLength - payloadStart
                if (payloadLength <= 0) return
                val query = packet.copyOfRange(payloadStart, payloadStart + payloadLength)
                try {
                    executor.execute {
                        try {
                            forwardUdp(srcIp, srcPort, dstIp, query)
                        } catch (t: Throwable) {
                            Log.w(TAG, "DNS forward failed", t)
                        }
                    }
                } catch (t: Throwable) {
                    Log.w(TAG, "DNS pool rejected task", t)
                    DnsResponseCheck.servfail(query)?.let {
                        writeTun(buildUdpReply(srcIp, srcPort, dstIp, it))
                    }
                }
            }
            6 -> {
                // TCP DNS forwarding (v0.7.13): minimal
                // server emulation — SYN/SYN-ACK, collect
                // the length-prefixed query, answer via
                // the same upstream chain, FIN. A stub
                // that fell back to TCP after TC now gets
                // a real answer instead of RST.
                if (totalLength < ihl + 20) return
                handleTcpDns(packet, ihl, totalLength, srcIp, dstIp)
            }
            else -> Unit
        }
    }

    // In-flight dedupe (core audit P1): identical concurrent
    // queries (txid aside) share one upstream resolution.
    private val inFlight = java.util.concurrent.ConcurrentHashMap<
        String,
        java.util.concurrent.CompletableFuture<ByteArray?>,
        >()

    // Answer cache with real TTL (v0.7.13 speed): DNS-only
    // paid a full DoH/UDP round trip per query. Cap 512.
    private data class CacheEntry(
        val response: ByteArray, val expiresAtMs: Long,
        val storedAtMs: Long,
    )
    private val cache =
        java.util.concurrent.ConcurrentHashMap<String, CacheEntry>()

    private fun cacheKeyOf(query: ByteArray): String? =
        if (query.size > 2) {
            query.copyOfRange(2, query.size)
                .joinToString("") { "%02x".format(it) }
        } else null

    private fun minTtlSeconds(response: ByteArray): Long {
        if (response.size < 12) return 0
        if ((response[3].toInt() and 0x0F) != 0) return 0
        if (response[2].toInt() and 0x02 != 0) return 0
        val qd = Tun2Socks.u16(response, 4)
        val an = Tun2Socks.u16(response, 6)
        if (an == 0) return 0
        var off = 12
        fun skip(start: Int): Int {
            var i = start
            while (i < response.size) {
                val len = response[i].toInt() and 0xFF
                if (len == 0) return i + 1
                if (len and 0xC0 == 0xC0) return i + 2
                i += len + 1
            }
            return i
        }
        repeat(qd) { off = skip(off) + 4 }
        var min = Long.MAX_VALUE
        repeat(an) {
            off = skip(off)
            if (off + 10 > response.size) return@repeat
            val ttl = Tun2Socks.i32(response, off + 4)
                .toLong() and 0xFFFFFFFFL
            if (ttl < min) min = ttl
            off += 10 + Tun2Socks.u16(response, off + 8)
        }
        return if (min == Long.MAX_VALUE) 0
        else min.coerceIn(0, 600)
    }

    /** Encrypted upstream via the helper; validated with
     *  the same sinkhole/question rules as every path. */
    private fun queryViaHelper(
        query: ByteArray, timeoutMs: Int,
    ): ByteArray? {
        val group = encryptedGroup ?: return null
        val body = app.wallweb.vpn.dns.DnsHelperProcess
            .query(group, query, timeoutMs)?.first ?: return null
        return body.takeIf { validResponse(query, it) }
    }

    /** Shared upstream resolution (UDP + TCP DNS). */
    private fun resolveUpstream(
        queriedIp: Int, query: ByteArray,
    ): ByteArray? {
        if (encryptedGroup != null) {
            // Fail closed: no DoH/plain fallback for an
            // encrypted-only service, ever.
            return queryViaHelper(query, 6_000)
        }
        // Well-known hardcoded resolver IPs routed here
        // are answered from the CHOSEN service, never by
        // querying that resolver directly (v0.7.13).
        val queried = Tun2Socks.ipToString(queriedIp)
        val resolver = if (queried == resolverPrimary ||
            queried == resolverSecondary
        ) queried else resolverPrimary
        // Hedged parallel race in one 6 s budget (was
        // sequential: primary up to 2.5 s, then secondary
        // with the rest of 8 s — a filtered/dead primary
        // made every first query slow). Cache + in-flight
        // dedupe in forwardUdp sit in front of this.
        val deadlineMs = System.currentTimeMillis() + 6_000
        fun remainingMs(): Int =
            (deadlineMs - System.currentTimeMillis())
                .coerceIn(1, Int.MAX_VALUE.toLong()).toInt()
        if (dohUrl != null) {
            // DoH service = DoH only (v0.7.23): a DoH
            // failure used to fall back silently to
            // plain UDP/TCP DNS, leaking every query.
            // Fail closed; caller answers SERVFAIL.
            // Fallback within DoH: the service's
            // secondary IP (same SNI/cert), hedged
            // 900 ms after the primary endpoint.
            val primaryIp = dohIp ?: resolverPrimary
            val tasks = listOf(
                HedgedDnsRace.Task("doh", 0) {
                    queryViaDoh(query, remainingMs(), primaryIp)
                },
                HedgedDnsRace.Task("doh2", 900) {
                    if (resolverSecondary == primaryIp) {
                        null
                    } else {
                        queryViaDoh(
                            query, remainingMs(),
                            resolverSecondary,
                        )
                    }
                },
            )
            return HedgedDnsRace.run(
                raceExecutor, deadlineMs, tasks,
            )?.second
        }
        val other = if (resolver == resolverPrimary) {
            resolverSecondary
        } else {
            resolverPrimary
        }
        val tasks = listOf(
            HedgedDnsRace.Task("primary", 0) {
                queryResolver(resolver, query, remainingMs())
            },
            HedgedDnsRace.Task("secondary", 500) {
                if (other == resolver) {
                    null
                } else {
                    queryResolver(other, query, remainingMs())
                }
            },
        )
        return HedgedDnsRace.run(
            raceExecutor, deadlineMs, tasks,
        )?.second
    }

    private fun ageCachedTtls(response: ByteArray, ageSec: Long) {
        if (ageSec <= 0 || response.size < 12) return
        val qd = Tun2Socks.u16(response, 4)
        val counts = listOf(6, 8, 10).sumOf { Tun2Socks.u16(response, it) }
        var off = 12
        fun skip(start: Int): Int {
            var i = start
            while (i < response.size) {
                val len = response[i].toInt() and 0xFF
                if (len == 0) return i + 1
                if (len and 0xC0 == 0xC0) return i + 2
                i += len + 1
            }
            return i
        }
        repeat(qd) { off = skip(off) + 4 }
        repeat(counts) {
            off = skip(off)
            if (off + 10 > response.size) return
            // Skip the EDNS OPT pseudo-record (all-cores
            // audit): its "TTL" carries extended rcode /
            // version / DO flag — aging it corrupted the
            // flags. Tun2Socks.ageDnsTtls already skips.
            if (Tun2Socks.u16(response, off) != 41) {
                val ttl = (Tun2Socks.i32(response, off + 4).toLong()
                    and 0xFFFFFFFFL)
                val aged = (ttl - ageSec).coerceAtLeast(0)
                for (i in 0..3) {
                    response[off + 4 + i] =
                        (aged shr (24 - 8 * i)).toByte()
                }
            }
            off += 10 + Tun2Socks.u16(response, off + 8)
        }
    }

    private fun forwardUdp(clientIp: Int, clientPort: Int, queriedIp: Int, query: ByteArray) {
        // Answer from the exact IP the client queried (primary or secondary).
        val deadlineMs = System.currentTimeMillis() + 8_000
        fun upstream(): ByteArray? =
            resolveUpstream(queriedIp, query)
        val key = cacheKeyOf(query)
        if (key != null) {
            val hit = cache[key]
            val now = System.currentTimeMillis()
            if (hit != null && hit.expiresAtMs > now) {
                val cached = hit.response.copyOf()
                // Age the TTLs (v0.7.32): clients must not
                // keep answers past real expiry.
                ageCachedTtls(cached, (now - hit.storedAtMs) / 1000)
                if (cached.size >= 2 && query.size >= 2) {
                    cached[0] = query[0]; cached[1] = query[1]
                }
                writeTun(
                    buildUdpReply(
                        clientIp, clientPort, queriedIp, cached,
                    ),
                )
                return
            }
        }
        val response: ByteArray?
        if (key == null) {
            response = upstream()
        } else {
            val mine =
                java.util.concurrent.CompletableFuture<ByteArray?>()
            val existing = inFlight.putIfAbsent(key, mine)
            if (existing != null) {
                response = try {
                    existing.get(
                        (deadlineMs - System.currentTimeMillis())
                            .coerceAtLeast(1),
                        TimeUnit.MILLISECONDS,
                    )
                } catch (_: Throwable) {
                    null
                }
            } else {
                try {
                    response = upstream()
                    mine.complete(response)
                } catch (t: Throwable) {
                    mine.complete(null)
                    throw t
                } finally {
                    inFlight.remove(key, mine)
                }
            }
        }
        if (response == null) {
            // SERVFAIL fast (v0.7.13), never blackhole.
            DnsResponseCheck.servfail(query)?.let {
                writeTun(
                    buildUdpReply(
                        clientIp, clientPort, queriedIp, it,
                    ),
                )
            }
            return
        }
        if (key != null && response.size <= 8_192) {
            val ttl = minTtlSeconds(response)
            if (ttl > 0) {
                while (cache.size >= 512) {
                    val oldest = cache.entries
                        .minByOrNull { it.value.storedAtMs }
                        ?: break
                    cache.remove(oldest.key, oldest.value)
                }
                val now = System.currentTimeMillis()
                cache[key] = CacheEntry(
                    response.copyOf(), now + ttl * 1000, now,
                )
            }
        }
        val reply = response.copyOf()
        if (reply.size >= 2 && query.size >= 2) {
            reply[0] = query[0]
            reply[1] = query[1]
        }
        writeTun(buildUdpReply(clientIp, clientPort, queriedIp, reply))
    }

    private fun queryViaDoh(
        query: ByteArray, timeoutMs: Int,
        ipOverride: String? = null,
    ): ByteArray? {
        val url = dohUrl ?: return null
        val host = try {
            java.net.URL(url).host
        } catch (_: Throwable) {
            return null
        }
        // IP-literal dial (core audit P2): the hostname form
        // leaked a system-DNS lookup of the DoH host and a
        // sinkholed answer killed DoH before fallback.
        // ipOverride = the service's secondary endpoint IP
        // (hedged DoH fallback, same SNI/cert).
        val ip = ipOverride ?: dohIp ?: when (host) {
            "cloudflare-dns.com" -> "1.1.1.1"
            "dns.google" -> "8.8.8.8"
            "dns.adguard-dns.com" -> "94.140.14.14"
            else -> return null
        }
        val body = app.wallweb.vpn.dns.DohIp.post(
            url, ip, query, timeoutMs,
        ) ?: return null
        return body.takeIf { validResponse(query, it) }
    }

    /** Response must echo txid + question, be a response, and
     *  carry no Iranian filter-sink (10.10.34.0/24) A answer
     *  (v0.7.7: the old txid+QR check accepted sink answers,
     *  so probe() claimed CONNECTED on a hijacked resolver).
     *  Electro/Shecan public proxy IPs are unaffected. */
    private fun validResponse(query: ByteArray, response: ByteArray): Boolean =
        DnsResponseCheck.isValid(query, response)

    private fun validComplete(
        query: ByteArray, response: ByteArray,
    ): Boolean = DnsResponseCheck.isValid(
        query, response, requireComplete = true,
    )

    private fun queryResolver(
        resolver: String, query: ByteArray, timeoutMs: Int,
    ): ByteArray? {
        // timeoutMs is the TOTAL budget (UDP + TCP share
        // one deadline; each phase used to get its own
        // slice of a fresh timeout and overshoot).
        val deadlineMs = System.currentTimeMillis() +
            timeoutMs.coerceAtLeast(300)
        fun remainingMs(): Long =
            deadlineMs - System.currentTimeMillis()
        // UDP first (resend once after 900 ms — a single
        // dropped datagram used to burn the whole UDP
        // slice), DNS-over-TCP fallback for
        // truncated/blocked UDP.
        try {
            DatagramSocket().use { socket ->
                val address = InetAddress.getByName(resolver)
                // connect() BEFORE send (v0.7.13): only the
                // resolver's replies are accepted, and an
                // ICMP error surfaces on this socket.
                socket.connect(address, 53)
                // UDP gets at most half the budget so the
                // TCP fallback always has room.
                val udpDeadlineMs = minOf(
                    deadlineMs,
                    System.currentTimeMillis() +
                        timeoutMs.coerceAtLeast(300) / 2,
                )
                val buffer = ByteArray(4096)
                var valid: ByteArray? = null
                while (valid == null) {
                    val remaining = udpDeadlineMs -
                        System.currentTimeMillis()
                    if (remaining <= 0) break
                    socket.soTimeout =
                        minOf(remaining, 900L)
                            .coerceAtLeast(1).toInt()
                    socket.send(
                        DatagramPacket(
                            query, query.size, address, 53,
                        ),
                    )
                    val packet =
                        DatagramPacket(buffer, buffer.size)
                    try {
                        socket.receive(packet)
                    } catch (
                        _: java.net.SocketTimeoutException
                    ) {
                        continue // resend until UDP deadline
                    }
                    valid = buffer.copyOf(packet.length)
                        .takeIf { validResponse(query, it) }
                }
                // TC bit (v0.7.8): a truncated UDP answer
                // was returned as-is, so the client got an
                // incomplete record set with no retry cue
                // (we answer over UDP ourselves). Fall
                // through to the TCP path below instead;
                // only a non-truncated answer returns here.
                if (valid != null &&
                    valid.size >= 3 &&
                    valid[2].toInt() and 0x02 == 0
                ) {
                    return valid
                }
                if (valid != null) {
                    Log.d(
                        TAG,
                        "UDP DNS truncated (TC), retrying TCP",
                    )
                }
            }
        } catch (e: Exception) {
            Log.d(TAG, "UDP DNS to $resolver failed: ${e.message}")
        }
        if (remainingMs() <= 100) return null
        return try {
            Socket().use { socket ->
                socket.connect(
                    java.net.InetSocketAddress(resolver, 53),
                    remainingMs().coerceIn(100, Int.MAX_VALUE.toLong())
                        .toInt(),
                )
                val out = socket.getOutputStream()
                out.write(byteArrayOf((query.size shr 8).toByte(), query.size.toByte()))
                out.write(query)
                out.flush()
                val input = socket.getInputStream()
                val lenBytes = Socks5.readFully(
                    socket, input, 2, deadlineMs,
                )
                val len = ((lenBytes[0].toInt() and 0xFF) shl 8) or (lenBytes[1].toInt() and 0xFF)
                if (len <= 0 || len > 65535) null
                else Socks5.readFully(
                    socket, input, len, deadlineMs,
                ).takeIf { validResponse(query, it) }
            }
        } catch (e: Exception) {
            Log.d(TAG, "TCP DNS to $resolver failed: ${e.message}")
            null
        }
    }

    // ---- TCP DNS server emulation (v0.7.13) ----
    private class TcpDnsFlow(
        val clientIp: Int, val clientPort: Int,
        val serverIp: Int,
        var clientSeqNext: Int, var serverSeqNext: Int,
    ) {
        val buffer = java.io.ByteArrayOutputStream()
        var lastMs = System.currentTimeMillis()
        var answered = false
    }
    private val tcpDnsFlows =
        java.util.concurrent.ConcurrentHashMap<String, TcpDnsFlow>()

    private fun handleTcpDns(
        packet: ByteArray, ihl: Int, totalLength: Int,
        srcIp: Int, dstIp: Int,
    ) {
        val srcPort = Tun2Socks.u16(packet, ihl)
        val dstPort = Tun2Socks.u16(packet, ihl + 2)
        if (dstPort != 53) {
            val seq0 = Tun2Socks.i32(packet, ihl + 4)
            writeTun(buildTcpRst(srcIp, srcPort, dstIp, dstPort, seq0 + 1))
            return
        }
        val seq = Tun2Socks.i32(packet, ihl + 4)
        val flags = packet[ihl + 13].toInt() and 0xFF
        val dataOffset =
            ((packet[ihl + 12].toInt() shr 4) and 0xF) * 4
        if (dataOffset < 20) return
        val payloadStart = ihl + dataOffset
        val payloadLen =
            (totalLength - payloadStart).coerceAtLeast(0)
        // Key includes the queried resolver (all-cores
        // audit): same client port to primary AND
        // secondary collided into one flow, and the
        // second SYN overwrote the first flow's state.
        val key = "$srcIp:$srcPort>$dstIp"
        if (flags and 0x04 != 0) { // RST
            tcpDnsFlows.remove(key)
            return
        }
        if (flags and 0x02 != 0 && flags and 0x10 == 0) {
            // Prune idle flows (all-cores audit): flows
            // only left on RST/answer, so 64 abandoned
            // SYNs permanently RST-ed real TCP DNS.
            val nowMs = System.currentTimeMillis()
            tcpDnsFlows.entries.removeIf {
                nowMs - it.value.lastMs > 60_000
            }
            if (tcpDnsFlows.size >= 64) {
                writeTun(buildTcpRst(srcIp, srcPort, dstIp, 53, seq + 1))
                return
            }
            val flow = TcpDnsFlow(
                srcIp, srcPort, dstIp,
                clientSeqNext = seq + 1,
                serverSeqNext = Random.nextInt(),
            )
            tcpDnsFlows[key] = flow
            writeTun(buildTcpSegment(flow, 0x02 or 0x10, null))
            flow.serverSeqNext += 1
            return
        }
        val flow = tcpDnsFlows[key] ?: run {
            writeTun(buildTcpRst(srcIp, srcPort, dstIp, 53, seq + payloadLen))
            return
        }
        flow.lastMs = System.currentTimeMillis()
        if (payloadLen > 0 && seq == flow.clientSeqNext &&
            !flow.answered
        ) {
            flow.buffer.write(packet, payloadStart, payloadLen)
            flow.clientSeqNext += payloadLen
            writeTun(buildTcpSegment(flow, 0x10, null))
            val data = flow.buffer.toByteArray()
            if (data.size >= 2) {
                val qlen = Tun2Socks.u16(data, 0)
                if (qlen in 12..65535 && data.size >= 2 + qlen) {
                    flow.answered = true
                    val query = data.copyOfRange(2, 2 + qlen)
                    try {
                        executor.execute {
                            val response =
                                resolveUpstream(flow.serverIp, query)
                                    ?: DnsResponseCheck.servfail(query)
                            if (response != null && running.get()) {
                                val framed = ByteArray(2 + response.size)
                                Tun2Socks.put16(framed, 0, response.size)
                                response.copyInto(framed, 2)
                                // Segment at MSS.
                                var off = 0
                                while (off < framed.size) {
                                    val chunk = framed.copyOfRange(
                                        off,
                                        minOf(framed.size, off + 1360),
                                    )
                                    writeTun(
                                        buildTcpSegment(
                                            flow, 0x18, chunk,
                                        ),
                                    )
                                    flow.serverSeqNext += chunk.size
                                    off += chunk.size
                                }
                                writeTun(
                                    buildTcpSegment(flow, 0x11, null),
                                )
                                flow.serverSeqNext += 1
                            }
                            tcpDnsFlows.remove(key, flow)
                        }
                    } catch (_: Throwable) {
                        tcpDnsFlows.remove(key, flow)
                        writeTun(buildTcpRst(srcIp, srcPort, dstIp, 53, flow.clientSeqNext))
                    }
                } else if (data.size > 65537) {
                    tcpDnsFlows.remove(key, flow)
                    writeTun(buildTcpRst(srcIp, srcPort, dstIp, 53, flow.clientSeqNext))
                }
            }
        } else if (payloadLen > 0) {
            writeTun(buildTcpSegment(flow, 0x10, null))
        }
        if (flags and 0x01 != 0) { // FIN
            if (seq + payloadLen == flow.clientSeqNext) {
                flow.clientSeqNext += 1
            }
            writeTun(buildTcpSegment(flow, 0x10, null))
            if (flow.answered) tcpDnsFlows.remove(key, flow)
        }
    }

    private fun buildTcpSegment(
        flow: TcpDnsFlow, flags: Int, payload: ByteArray?,
    ): ByteArray {
        val payloadLen = payload?.size ?: 0
        val total = 20 + 20 + payloadLen
        val packet = ByteArray(total)
        packet[0] = 0x45
        Tun2Socks.put16(packet, 2, total)
        Tun2Socks.put16(packet, 4, ipId.incrementAndGet() and 0xFFFF)
        Tun2Socks.put16(packet, 6, 0x4000)
        packet[8] = 64
        packet[9] = 6
        Tun2Socks.put32(packet, 12, flow.serverIp)
        Tun2Socks.put32(packet, 16, flow.clientIp)
        Tun2Socks.put16(packet, 10, ipChecksum(packet))
        val t = 20
        Tun2Socks.put16(packet, t, 53)
        Tun2Socks.put16(packet, t + 2, flow.clientPort)
        Tun2Socks.put32(packet, t + 4, flow.serverSeqNext)
        Tun2Socks.put32(packet, t + 8, flow.clientSeqNext)
        packet[t + 12] = (5 shl 4).toByte()
        packet[t + 13] = flags.toByte()
        Tun2Socks.put16(packet, t + 14, 65535)
        payload?.copyInto(packet, t + 20)
        var sum = 0L
        sum += (flow.serverIp ushr 16) and 0xFFFF
        sum += flow.serverIp and 0xFFFF
        sum += (flow.clientIp ushr 16) and 0xFFFF
        sum += flow.clientIp and 0xFFFF
        sum += 6
        sum += 20 + payloadLen
        var i = t
        while (i + 1 < total) {
            sum += Tun2Socks.u16(packet, i)
            i += 2
        }
        if (i < total) sum += (packet[i].toInt() and 0xFF) shl 8
        while (sum shr 16 != 0L) {
            sum = (sum and 0xFFFF) + (sum shr 16)
        }
        Tun2Socks.put16(
            packet, t + 16, (sum.inv() and 0xFFFF).toInt(),
        )
        return packet
    }

    // ---- IPv6 fast-reject + TCP RST (core audit P1) ----

    private fun handleIpv6(packet: ByteArray, length: Int) {
        if (length < 40) return
        val payloadLength = Tun2Socks.u16(packet, 4)
        val nextHeader = packet[6].toInt() and 0xFF
        val total = minOf(length, 40 + payloadLength)
        when (nextHeader) {
            6 -> { // TCP -> RST
                if (total < 40 + 20) return
                val srcPort = Tun2Socks.u16(packet, 40)
                val dstPort = Tun2Socks.u16(packet, 42)
                val seq = Tun2Socks.i32(packet, 44)
                val flags = packet[53].toInt() and 0xFF
                if (flags and 0x04 != 0) return
                val dataOffset =
                    ((packet[52].toInt() shr 4) and 0xF) * 4
                val payloadLen =
                    (total - 40 - dataOffset).coerceAtLeast(0)
                val ack = seq + payloadLen +
                    if (flags and 0x02 != 0) 1 else 0
                writeTun(buildIpv6TcpRst(packet, dstPort, srcPort, ack))
            }
            17 -> { // UDP -> ICMPv6 port unreachable
                if (total < 40 + 8) return
                writeTun(buildIpv6Unreachable(packet, total))
            }
            else -> Unit
        }
    }

    private fun ipv6Header(
        packet: ByteArray, total: Int, nextHeader: Int,
    ): ByteArray {
        val out = ByteArray(total)
        out[0] = 0x60
        Tun2Socks.put16(out, 4, total - 40)
        out[6] = nextHeader.toByte()
        out[7] = 64
        packet.copyInto(out, 8, 24, 40)
        packet.copyInto(out, 24, 8, 24)
        return out
    }

    private fun ipv6Checksum(
        packet: ByteArray, nextHeader: Int, offset: Int, length: Int,
    ): Int {
        var sum = 0L
        var i = 8
        while (i < 40) {
            sum += Tun2Socks.u16(packet, i)
            i += 2
        }
        sum += length
        sum += nextHeader
        i = offset
        while (i + 1 < offset + length) {
            sum += Tun2Socks.u16(packet, i)
            i += 2
        }
        if (i < offset + length) {
            sum += (packet[i].toInt() and 0xFF) shl 8
        }
        while (sum shr 16 != 0L) {
            sum = (sum and 0xFFFF) + (sum shr 16)
        }
        return (sum.inv() and 0xFFFF).toInt()
    }

    private fun buildIpv6TcpRst(
        orig: ByteArray, srcPort: Int, dstPort: Int, ack: Int,
    ): ByteArray {
        val packet = ipv6Header(orig, 40 + 20, 6)
        val t = 40
        Tun2Socks.put16(packet, t, srcPort)
        Tun2Socks.put16(packet, t + 2, dstPort)
        Tun2Socks.put32(packet, t + 4, 0)
        Tun2Socks.put32(packet, t + 8, ack)
        packet[t + 12] = (5 shl 4).toByte()
        packet[t + 13] = (0x04 or 0x10).toByte() // RST+ACK
        Tun2Socks.put16(
            packet, t + 16, ipv6Checksum(packet, 6, t, 20),
        )
        return packet
    }

    private fun buildIpv6Unreachable(
        orig: ByteArray, origTotal: Int,
    ): ByteArray {
        val quoteLen = minOf(origTotal, 1280 - 40 - 8)
        val total = 40 + 8 + quoteLen
        val packet = ipv6Header(orig, total, 58) // ICMPv6
        val t = 40
        packet[t] = 1 // dest unreachable
        packet[t + 1] = 4 // port unreachable
        orig.copyInto(packet, t + 8, 0, quoteLen)
        Tun2Socks.put16(
            packet, t + 2,
            ipv6Checksum(packet, 58, t, 8 + quoteLen),
        )
        return packet
    }

    private fun buildTcpRst(
        clientIp: Int, clientPort: Int,
        serverIp: Int, serverPort: Int, ack: Int,
    ): ByteArray {
        val total = 20 + 20
        val packet = ByteArray(total)
        packet[0] = 0x45
        Tun2Socks.put16(packet, 2, total)
        Tun2Socks.put16(packet, 4, ipId.incrementAndGet() and 0xFFFF)
        Tun2Socks.put16(packet, 6, 0x4000)
        packet[8] = 64
        packet[9] = 6
        Tun2Socks.put32(packet, 12, serverIp)
        Tun2Socks.put32(packet, 16, clientIp)
        Tun2Socks.put16(packet, 10, ipChecksum(packet))
        val t = 20
        Tun2Socks.put16(packet, t, serverPort)
        Tun2Socks.put16(packet, t + 2, clientPort)
        Tun2Socks.put32(packet, t + 4, 0)
        Tun2Socks.put32(packet, t + 8, ack)
        packet[t + 12] = (5 shl 4).toByte()
        packet[t + 13] = (0x04 or 0x10).toByte() // RST+ACK
        // TCP checksum over pseudo-header + segment.
        var sum = 0L
        sum += (serverIp ushr 16) and 0xFFFF
        sum += serverIp and 0xFFFF
        sum += (clientIp ushr 16) and 0xFFFF
        sum += clientIp and 0xFFFF
        sum += 6
        sum += 20
        var i = t
        while (i + 1 < total) {
            sum += Tun2Socks.u16(packet, i)
            i += 2
        }
        while (sum shr 16 != 0L) {
            sum = (sum and 0xFFFF) + (sum shr 16)
        }
        Tun2Socks.put16(
            packet, t + 16, (sum.inv() and 0xFFFF).toInt(),
        )
        return packet
    }

    private fun buildUdpReply(clientIp: Int, clientPort: Int, serverIp: Int, rawPayload: ByteArray): ByteArray {
        // Fit to the TUN MTU (core audit P1): oversize
        // answers (EDNS/DNSSEC/TXT) written with DF vanished
        // and the client retried identically forever.
        // Truncate with TC so the resolver retries smaller.
        // Proper TC truncation (header+question, counts
        // zeroed), never a mid-record cut (v0.7.13).
        val payload = DnsResponseCheck.fit(
            rawPayload, 1400 - 20 - 8,
        )
        val total = 20 + 8 + payload.size
        val packet = ByteArray(total)
        packet[0] = 0x45
        Tun2Socks.put16(packet, 2, total)
        Tun2Socks.put16(packet, 4, ipId.incrementAndGet() and 0xFFFF)
        Tun2Socks.put16(packet, 6, 0x4000)
        packet[8] = 64
        packet[9] = 17
        Tun2Socks.put32(packet, 12, serverIp)
        Tun2Socks.put32(packet, 16, clientIp)
        Tun2Socks.put16(packet, 10, ipChecksum(packet))
        Tun2Socks.put16(packet, 20, 53)
        Tun2Socks.put16(packet, 22, clientPort)
        Tun2Socks.put16(packet, 24, 8 + payload.size)
        Tun2Socks.put16(packet, 26, 0)
        payload.copyInto(packet, 28)
        return packet
    }

    private fun ipChecksum(packet: ByteArray): Int {
        var sum = 0L
        var i = 0
        while (i < 20) {
            sum += Tun2Socks.u16(packet, i)
            i += 2
        }
        while (sum shr 16 != 0L) sum = (sum and 0xFFFF) + (sum shr 16)
        return (sum.inv() and 0xFFFF).toInt()
    }

    private fun writeTun(packet: ByteArray) {
        tunWriteLock.withLock {
            // Stale-forwarder guard (v0.7.7): a DNS answer
            // resolving after stop() must not write into
            // the next session's TUN via fd reuse.
            if (!running.get()) return
            try {
                tunOut.write(packet)
            } catch (e: Exception) {
                if (running.get()) Log.w(TAG, "TUN write failed", e)
            }
        }
    }

    companion object {
        private const val TAG = "DnsOnlyForwarder"
    }
}
