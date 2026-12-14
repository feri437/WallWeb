package app.wallweb.vpn.vpn

import android.os.ParcelFileDescriptor
import android.util.Log
import app.wallweb.vpn.DiagLog
import app.wallweb.vpn.HttpBody
import app.wallweb.vpn.dns.DnsResponseCheck
import app.wallweb.vpn.routing.IranRoutes
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.Socket
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.SynchronousQueue
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock
import kotlin.random.Random

/**
 * TUN -> SOCKS5 forwarder (IPv4 TCP + UDP).
 *
 * Reads IP packets from the VpnService TUN fd and relays them through the
 * local Aether core's SOCKS5 listener (127.0.0.1:1819): TCP via SOCKS5
 * CONNECT, UDP via UDP ASSOCIATE, DNS (port 53) via DNS-over-TCP through
 * SOCKS5 for reliability. IPv6 is not routed into the TUN (apps fall back
 * to IPv4); ICMP is dropped.
 *
 * Thread-per-flow with blocking sockets, capped — simple and robust enough
 * for a phone. All upstream sockets belong to our own process, which is
 * excluded from the VPN via addDisallowedApplication, so no routing loop.
 */
class Tun2Socks(
    private val tunFd: ParcelFileDescriptor,
    private val proxyHost: String,
    private val proxyPort: Int,
    /** Smart routing: destinations matching this go direct, not via SOCKS. */
    private val directBypass: (InetAddress) -> Boolean = { false },
    /**
     * Tor mode: Tor SOCKS5 is TCP-only. Non-DNS UDP is dropped immediately
     * (QUIC/apps fall back to TCP) instead of attempting UDP ASSOCIATE,
     * and DNS goes to Tor's DNSPort on loopback ([dnsUdpPort]) so queries
     * resolve through Tor, never leaking to a clearnet resolver.
     */
    private val udpDropNonDns: Boolean = false,
    private val dnsUdpPort: Int? = null,
    /**
     * DoH endpoint of the user's chosen DNS service. DNS queries are
     * answered via DoH *through* the SOCKS tunnel (HTTPS 443) first:
     * field report 2026-12-11 «connected but Telegram dead» — DNS over
     * TCP to 1.1.1.1:53 through WARP is unreliable/blocked, and with
     * DNS dead every app looks offline while the tunnel itself works.
     */
    private val dnsDohUrl: String? = null,
    /** IP-literal endpoint for [dnsDohUrl] (no system DNS
     *  lookup of the DoH hostname — core audit P2). */
    private val dnsDohIp: String? = null,
    /** Snapshot of smart-routing at connect (v0.7.13): LAN
     *  DNS may go direct ONLY when on; otherwise LAN/private
     *  resolver queries are answered via the tunnel resolver
     *  like any other DNS (no clearnet leak, no sink query). */
    private val smartRouting: Boolean = false,
    /** Chosen resolver IP for TCP-DNS redirection. */
    private val dnsResolverIp: String? = null,
    /** Kill-switch placeholder (v0.7.13): every packet is
     *  refused fast (TCP RST, DNS SERVFAIL, UDP ICMP
     *  unreachable) and nothing is forwarded anywhere. */
    private val blockingOnly: Boolean = false,
    /** ByeDPI (v0.7.13): plain DNS-over-TCP/UDP through
     *  ciadpi is DPI-visible; DoH-or-fail only. */
    private val dnsDohOnly: Boolean = false,
    /** Iran geo domain rules live gate (smart routing
     *  snapshot + this route allows the Iran bypass):
     *  DNS answers for Iranian domains teach
     *  [IranRoutes] their IPs (memory only, no domain
     *  is logged or stored) so the following flows go
     *  direct even when the site sits on a non-Iranian
     *  IP. Read live: a failover that drops the bypass
     *  stops learning at once. */
    private val iranGeoRules: () -> Boolean = { false },
) {
    val bytesUp = AtomicLong(0)    // client -> internet payload
    val bytesDown = AtomicLong(0)  // internet -> client payload
    // Global queued+pending+unacked byte budget (v0.7.13):
    // per-flow caps x 256 flows could retain >128 MiB.
    private val globalBufferedBytes = AtomicLong(0)
    private fun reserveGlobal(n: Int): Boolean {
        while (true) {
            val cur = globalBufferedBytes.get()
            if (cur + n > GLOBAL_BUFFER_BUDGET_BYTES) return false
            if (globalBufferedBytes.compareAndSet(cur, cur + n)) {
                return true
            }
        }
    }
    private fun releaseGlobal(n: Int) {
        if (n > 0) globalBufferedBytes.addAndGet(-n.toLong())
    }

    private val running = AtomicBoolean(false)
    private val tunIn = FileInputStream(tunFd.fileDescriptor)
    private val tunOut = FileOutputStream(tunFd.fileDescriptor)
    private val tunWriteLock = ReentrantLock()
    private val ipId = AtomicInteger(Random.nextInt(0x10000))
    // Separate bounded pools per job type. Field bug: ONE pool with
    // core=8 + a 256-deep queue meant only 8 tasks ever ran (the pool
    // spawns past core only when the queue is FULL) — after TUN-up the
    // DNS/TCP-connect flood queued behind 8 blocked workers and apps
    // starved. SynchronousQueue spawns a thread per concurrent task up
    // to the cap; rejection drops the packet, never crashes.
    private fun pool(name: String, max: Int) = ThreadPoolExecutor(
        4, max, 30, TimeUnit.SECONDS, SynchronousQueue(),
    ) { r -> Thread(r, name).apply { isDaemon = true } }.apply {
        // Idle audit: core threads never timed out, so
        // 12 worker threads (3 pools x core 4) lived
        // for the whole session even with zero traffic.
        // They respawn on demand; SynchronousQueue
        // hand-off is unaffected.
        allowCoreThreadTimeOut(true)
    }

    private val tcpConnectPool = pool("tun2socks-tcp-connect", 96)
    private val dnsPool = pool("tun2socks-dns", 48)
    private val udpPool = pool("tun2socks-udp-open", 32)
    // Hedged DNS race workers: the leader thread (dnsPool)
    // parks polling completions, so racers need their own
    // pool or a flood of leaders could starve the race.
    private val dnsRacePool = pool("tun2socks-dns-race", 64)

    // Last DNS transport that actually answered on this
    // tunnel (doh/tcp/udp). A cold config exit often has
    // one dead/slow transport (field: RU config 208 ms,
    // first TUN DNS failed, then fine): starting the
    // known winner first avoids re-burning the hedge
    // delay on every query. Re-probed after 10 min so a
    // recovered DoH (preferred, encrypted) wins back.
    @Volatile private var dnsPreferred: String? = null
    @Volatile private var dnsPreferredSinceMs: Long = 0

    private fun safeExecute(
        executor: ThreadPoolExecutor = tcpConnectPool,
        task: () -> Unit,
    ): Boolean {
        return try {
            executor.execute {
                try {
                    task()
                } catch (t: Throwable) {
                    Log.w(TAG, "worker task failed", t)
                }
            }
            true
        } catch (t: Throwable) {
            Log.w(TAG, "worker pool rejected task", t)
            false
        }
    }

    // First-flow evidence for the diagnostic log (connected-but-dead
    // reports need to show whether TUN traffic ever flowed).
    private val loggedFirstDns = AtomicBoolean(false)
    private val loggedFirstTcp = AtomicBoolean(false)
    private val dnsOkCount = AtomicInteger(0)
    private val dnsFailCount = AtomicInteger(0)
    private val tcpOkCount = AtomicInteger(0)
    private val tcpFailCount = AtomicInteger(0)

    fun statsLine(): String =
        "up=${bytesUp.get()} down=${bytesDown.get()} " +
            "tcpOk=${tcpOkCount.get()} tcpFail=${tcpFailCount.get()} " +
            "dnsOk=${dnsOkCount.get()} dnsFail=${dnsFailCount.get()} " +
            "tcpFlows=${tcpFlows.size} udpFlows=${udpFlows.size}"

    private data class FlowKey(val clientIp: Int, val clientPort: Int, val dstIp: Int, val dstPort: Int)

    private val tcpFlows = ConcurrentHashMap<FlowKey, TcpFlow>()
    private val udpFlows = ConcurrentHashMap<FlowKey, UdpFlow>()

    @Volatile private var readerThread: Thread? = null
    @Volatile private var sweepThread: Thread? = null
    @Volatile private var stoppedOnce = false

    /** True while the TUN reader is actually alive. The
     *  kill-switch placeholder uses this to detect that a
     *  probe TUN replaced its interface (reader dies on
     *  the stale fd) so it can re-arm a fresh placeholder
     *  instead of believing a dead one (cores audit
     *  PART A). */
    fun isReaderAlive(): Boolean =
        running.get() && readerThread?.isAlive == true

    fun start() {
        // Single-use instance (cores audit PART A): stop()
        // shuts the pools and closes the TUN streams, so a
        // restart would run with dead pools/streams and
        // blackhole traffic while looking alive. Callers
        // create a fresh instance per TUN.
        if (stoppedOnce) {
            Log.w(TAG, "Tun2Socks restart after stop ignored")
            return
        }
        if (!running.compareAndSet(false, true)) return
        readerThread = Thread({
            try { tunReaderLoop() } catch (t: Throwable) { Log.w(TAG, "TUN reader died", t) }
        }, "tun2socks-tun").apply { isDaemon = true; start() }
        sweepThread = Thread({
            try { sweepLoop() } catch (t: Throwable) { Log.w(TAG, "sweep died", t) }
        }, "tun2socks-sweep").apply { isDaemon = true; start() }
        // Prewarm DNS at TUN-up: the first app query used
        // to pay the whole cold path alone (SOCKS + TCP +
        // TLS through a just-started core, one transport
        // possibly dead) and could SERVFAIL while the
        // tunnel ping already looked fine. Warming here
        // pools the DoH TLS connection, establishes the
        // core outbound, learns the winning transport and
        // seeds the cache before apps ask.
        if (!blockingOnly && dnsUdpPort == null &&
            (dnsDohUrl != null || dnsResolverIp != null)
        ) {
            safeExecute(dnsPool) { prewarmDns() }
        }
    }

    private fun prewarmDns() {
        val startedAt = System.currentTimeMillis()
        // cloudflare.com (the DnsPing name), deliberately
        // not the self-test's example.com: warm the
        // transport, never share/cache the proof answer.
        val query = buildDnsQuery("cloudflare.com")
        val response = dnsResolveUpstream(
            FlowKey(0, 0, 0, 53), query, startedAt + 6_000,
        )
        if (response != null) {
            val cacheKey = dnsCacheKey(query)
            if (cacheKey != null && dnsCacheable(response) &&
                response.size <= 8_192
            ) {
                val ttlSec = dnsTtlSeconds(response)
                if (ttlSec > 0) {
                    val now = System.currentTimeMillis()
                    dnsCache[cacheKey] = DnsCacheEntry(
                        response.copyOf(),
                        now + ttlSec * 1000, now,
                    )
                }
            }
        }
        DiagLog.log(
            "TUN DNS prewarm ${if (response != null) "ok" else "failed"}",
            "transport=${dnsPreferred ?: "none"} " +
                "ms=${System.currentTimeMillis() - startedAt}",
        )
    }

    private fun buildDnsQuery(host: String): ByteArray {
        val out = java.io.ByteArrayOutputStream(32)
        val id = Random.nextInt(0x10000)
        out.write(id shr 8); out.write(id and 0xFF)
        out.write(0x01); out.write(0x00) // RD
        out.write(0); out.write(1) // QDCOUNT
        out.write(0); out.write(0)
        out.write(0); out.write(0)
        out.write(0); out.write(0)
        host.split(".").forEach { label ->
            val bytes = label.toByteArray(Charsets.US_ASCII)
            out.write(bytes.size)
            out.write(bytes, 0, bytes.size)
        }
        out.write(0)
        out.write(0); out.write(1) // A
        out.write(0); out.write(1) // IN
        return out.toByteArray()
    }

    fun stop() {
        stoppedOnce = true
        if (!running.compareAndSet(true, false)) return
        // Write barrier (v0.7.7): wait (bounded) for a
        // writeTun already past its running check, so the
        // service closing the TUN fd after stop() cannot
        // have the fd number reused by the next session
        // while this forwarder still writes into it. A
        // writer blocked inside the write syscall itself
        // holds the old file description — fd reuse cannot
        // redirect it — so a short tryLock is enough and
        // stop() can never hang on a full TUN queue.
        try {
            if (tunWriteLock.tryLock(300, TimeUnit.MILLISECONDS)) {
                tunWriteLock.unlock()
            }
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
        }
        tcpFlows.values.forEach { it.close() }
        udpFlows.values.forEach { it.close() }
        tcpFlows.clear()
        udpFlows.clear()
        DiagLog.log("TUN forwarder stopped", statsLine())
        tcpConnectPool.shutdownNow()
        dnsPool.shutdownNow()
        dnsRacePool.shutdownNow()
        udpPool.shutdownNow()
        // Close our dup'd streams (v0.7.13): unblocks the
        // reader without waiting for the service to close
        // the TUN fd; bounded join so stop never hangs.
        try { tunIn.close() } catch (_: Throwable) {}
        try { tunOut.close() } catch (_: Throwable) {}
        try { sweepThread?.interrupt() } catch (_: Throwable) {}
        val self = Thread.currentThread()
        listOf(readerThread, sweepThread).forEach { t ->
            if (t != null && t !== self) {
                try { t.join(500) } catch (_: InterruptedException) {
                    Thread.currentThread().interrupt()
                }
            }
        }
        // TUN fd itself is closed by the service.
    }

    // ------------------------------------------------------------------ TUN

    private fun tunReaderLoop() {
        val buffer = ByteArray(65535)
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
                handlePacket(buffer, length)
            } catch (t: Throwable) {
                Log.w(TAG, "packet handling failed", t)
            }
        }
    }

    private fun handlePacket(packet: ByteArray, length: Int) {
        if (length < 20) return
        val version = (packet[0].toInt() shr 4) and 0xF
        if (version == 6) {
            handleIpv6(packet, length)
            return
        }
        if (version != 4) return
        val ihl = (packet[0].toInt() and 0xF) * 4
        if (ihl < 20 || length < ihl) return
        val totalLength = u16(packet, 2).coerceAtMost(length)
        val protocol = packet[9].toInt() and 0xFF
        val srcIp = i32(packet, 12)
        val dstIp = i32(packet, 16)
        // Fragments (v0.7.13): we cannot reassemble; drop +
        // ICMP frag-needed (MTU 1400) so the sender retries
        // unfragmented instead of blackholing.
        val fragField = u16(packet, 6)
        if (fragField and 0x2000 != 0 || fragField and 0x1FFF != 0) {
            writeTun(buildIcmpFragNeeded(packet, ihl, totalLength, srcIp, dstIp))
            return
        }
        when (protocol) {
            PROTO_TCP -> handleTcp(packet, ihl, totalLength, srcIp, dstIp)
            PROTO_UDP -> handleUdp(packet, ihl, totalLength, srcIp, dstIp)
            else -> Unit // ICMP etc.: drop
        }
    }

    private fun writeTun(packet: ByteArray) {
        tunWriteLock.withLock {
            // Stale-forwarder guard (v0.7.7): checked inside
            // the lock stop() barriers on, so a packet from
            // a dead session never lands in the next
            // session's TUN via fd reuse.
            if (!running.get()) return
            try {
                tunOut.write(packet)
            } catch (e: Exception) {
                if (running.get()) Log.w(TAG, "TUN write failed", e)
            }
        }
    }


    private fun buildIcmpFragNeeded(
        orig: ByteArray, ihl: Int, totalLength: Int,
        srcIp: Int, dstIp: Int,
    ): ByteArray {
        val quote = minOf(totalLength, ihl + 8)
        val total = 20 + 8 + quote
        val packet = ByteArray(total)
        writeIpHeader(packet, total, 1, dstIp, srcIp)
        packet[20] = 3 // dest unreachable
        packet[21] = 4 // fragmentation needed
        put16(packet, 26, 1400) // next-hop MTU
        orig.copyInto(packet, 28, 0, quote)
        put16(packet, 22, checksum(packet, 20, 8 + quote))
        return packet
    }

    /** ICMP port-unreachable (blocking placeholder UDP). */
    private fun buildIcmpUnreachable(
        orig: ByteArray, ihl: Int, totalLength: Int,
        srcIp: Int, dstIp: Int,
    ): ByteArray {
        val quote = minOf(totalLength, ihl + 8)
        val total = 20 + 8 + quote
        val packet = ByteArray(total)
        writeIpHeader(packet, total, 1, dstIp, srcIp)
        packet[20] = 3
        packet[21] = 3 // port unreachable
        orig.copyInto(packet, 28, 0, quote)
        put16(packet, 22, checksum(packet, 20, 8 + quote))
        return packet
    }

    // ------------------------------------------------------------------ IPv6
    // IPv6 is routed into the TUN (Builder adds ::/0) only to REJECT it
    // fast: without the route, apps on IPv6 mobile networks try IPv6
    // first outside the VPN and hang/leak; silent drops make Happy
    // Eyeballs wait. TCP gets RST, UDP gets ICMPv6 port-unreachable,
    // so apps fall back to IPv4 through the tunnel immediately.

    private fun handleIpv6(packet: ByteArray, length: Int) {
        if (length < 40) return
        val payloadLength = u16(packet, 4)
        val nextHeader = packet[6].toInt() and 0xFF
        val total = minOf(length, 40 + payloadLength)
        // Extension headers are rare for app traffic; only handle the
        // plain TCP/UDP case, drop the rest (fallback still happens).
        when (nextHeader) {
            PROTO_TCP -> {
                if (total < 40 + 20) return
                val srcPort = u16(packet, 40)
                val dstPort = u16(packet, 42)
                val seq = i32(packet, 44)
                val flags = packet[53].toInt() and 0xFF
                if (flags and FLAG_RST != 0) return
                val dataOffset = ((packet[52].toInt() shr 4) and 0xF) * 4
                val payloadLen = (total - 40 - dataOffset).coerceAtLeast(0)
                val ack = seq + payloadLen + if (flags and FLAG_SYN != 0) 1 else 0
                writeTun(
                    buildIpv6TcpRst(packet, dstPort, srcPort, ack)
                )
            }
            PROTO_UDP -> {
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
        put16(out, 4, total - 40)
        out[6] = nextHeader.toByte()
        out[7] = 64 // hop limit
        // src = original dst, dst = original src
        packet.copyInto(out, 8, 24, 40)
        packet.copyInto(out, 24, 8, 24)
        return out
    }

    private fun ipv6Checksum(
        packet: ByteArray, nextHeader: Int, offset: Int, length: Int,
    ): Int {
        var sum = 0L
        // pseudo-header: src + dst (32 bytes at offset 8), length, next header
        var i = 8
        while (i < 40) {
            sum += u16(packet, i)
            i += 2
        }
        sum += length
        sum += nextHeader
        i = offset
        while (i + 1 < offset + length) {
            sum += u16(packet, i)
            i += 2
        }
        if (i < offset + length) sum += (packet[i].toInt() and 0xFF) shl 8
        while (sum shr 16 != 0L) sum = (sum and 0xFFFF) + (sum shr 16)
        return (sum.inv() and 0xFFFF).toInt()
    }

    private fun buildIpv6TcpRst(
        orig: ByteArray, srcPort: Int, dstPort: Int, ack: Int,
    ): ByteArray {
        val packet = ipv6Header(orig, 40 + 20, PROTO_TCP)
        val t = 40
        put16(packet, t, srcPort)
        put16(packet, t + 2, dstPort)
        put32(packet, t + 4, 0)
        put32(packet, t + 8, ack)
        packet[t + 12] = (5 shl 4).toByte()
        packet[t + 13] = (FLAG_RST or FLAG_ACK).toByte()
        put16(packet, t + 16, ipv6Checksum(packet, PROTO_TCP, t, 20))
        return packet
    }

    private fun buildIpv6Unreachable(orig: ByteArray, origTotal: Int): ByteArray {
        // ICMPv6 type 1 (dest unreachable) code 4 (port unreachable),
        // quoting as much of the original packet as fits in 1280 MTU.
        val quoteLen = minOf(origTotal, 1280 - 40 - 8)
        val total = 40 + 8 + quoteLen
        val packet = ipv6Header(orig, total, 58) // ICMPv6
        val t = 40
        packet[t] = 1
        packet[t + 1] = 4
        orig.copyInto(packet, t + 8, 0, quoteLen)
        put16(packet, t + 2, ipv6Checksum(packet, 58, t, 8 + quoteLen))
        return packet
    }

    // ------------------------------------------------------------------ TCP

    private inner class TcpFlow(val key: FlowKey) {
        @Volatile var socket: Socket? = null
        @Volatile var established = false
        @Volatile var closed = false
        var clientSeqNext: Int = 0       // next byte expected from client
        var serverSeqNext: Int = 0       // next byte we will send
        var finFromClient = false
        var finSent = false
        var lastActivityMs = System.currentTimeMillis()
        val writeQueue = LinkedBlockingQueue<ByteArray>()
        // Bytes currently in writeQueue, guarded by synchronized(this).
        // The queue was unbounded: a fast client + slow SOCKS writer
        // grew the heap without limit (audit).
        var queuedBytes = 0
        val pendingWhileConnecting = mutableListOf<ByteArray>()
        var pendingBytes = 0
        // Bytes drained by the writer since the last window
        // update ACK (uplink backpressure, core audit P1).
        var drainedSinceWindowUpdate = 0
        // Flow control / retransmission (audit C4): without these, a
        // burst blasted into the TUN could be dropped by the kernel
        // and never resent — flow stalls forever, app looks dead.
        @Volatile var clientWindow: Int = 65535
        var clientWindowScale: Int = 0
        var offeredWindowScale: Boolean = false
        // Sent-but-unacked segments for dup-ACK + RTO retransmission.
        val unacked = ArrayDeque<UnackedSegment>()
        var unackedBytes: Int = 0
        var lastAckSeen: Int = 0
        var dupAckCount: Int = 0

        fun close() {
            val sock: Socket?
            synchronized(this) {
                if (closed) return
                closed = true
                sock = socket
                socket = null
                releaseGlobal(queuedBytes + pendingBytes)
                queuedBytes = 0
                pendingBytes = 0
                pendingWhileConnecting.clear()
            }
            synchronized(unacked) {
                releaseGlobal(unackedBytes)
                unackedBytes = 0
                unacked.clear()
                (unacked as Object).notifyAll()
            }
            tcpFlows.remove(key, this)
            try { sock?.close() } catch (_: Exception) {}
            writeQueue.offer(POISON)
        }
    }

    /** One sent segment awaiting ACK, with RTO bookkeeping. */
    private class UnackedSegment(
        val seq: Int,
        val data: ByteArray,
        var sentAtMs: Long,
        var retries: Int = 0,
    )

    private fun handleTcp(packet: ByteArray, ihl: Int, totalLength: Int, srcIp: Int, dstIp: Int) {
        if (totalLength < ihl + 20) return
        val srcPort = u16(packet, ihl)
        val dstPort = u16(packet, ihl + 2)
        val seq = i32(packet, ihl + 4)
        val ack = i32(packet, ihl + 8)
        val dataOffset = ((packet[ihl + 12].toInt() shr 4) and 0xF) * 4
        if (dataOffset < 20) return
        val flags = packet[ihl + 13].toInt() and 0xFF
        val payloadStart = ihl + dataOffset
        // Header must fit inside the packet (cores audit
        // PART A): a dataOffset past totalLength made the
        // SYN option walk read stale reader-buffer bytes.
        if (payloadStart > totalLength) return
        val payloadLength = totalLength - payloadStart
        val key = FlowKey(srcIp, srcPort, dstIp, dstPort)

        if (flags and FLAG_RST != 0) {
            tcpFlows[key]?.close()
            return
        }
        if (blockingOnly) {
            // Kill-switch placeholder: refuse fast, forward
            // nothing (v0.7.13).
            sendRst(srcIp, srcPort, dstIp, dstPort,
                seq + payloadLength + if (flags and FLAG_SYN != 0) 1 else 0)
            return
        }

        val isSyn = flags and FLAG_SYN != 0
        val isAck = flags and FLAG_ACK != 0
        var flow = tcpFlows[key]

        if (isSyn && !isAck) {
            if (dnsUdpPort != null && dstPort == 53) {
                // Tor mode: DNS is UDP via Tor DNSPort; TCP DNS to the
                // placeholder resolver cannot work through Tor SOCKS.
                sendRst(srcIp, srcPort, dstIp, dstPort, seq + 1)
                return
            }
            if (flow != null) {
                // Retransmitted SYN: resend SYN-ACK if already established.
                if (flow.established) sendTcp(flow, FLAG_SYN or FLAG_ACK, null, withMss = true, withWindowScale = flow.offeredWindowScale, seqOverride = flow.serverSeqNext - 1)
                return
            }
            if (tcpFlows.size >= MAX_TCP_FLOWS) {
                sendRst(srcIp, srcPort, dstIp, dstPort, seq + 1)
                return
            }
            flow = TcpFlow(key)
            flow.clientSeqNext = seq + 1
            flow.serverSeqNext = Random.nextInt()
            flow.lastAckSeen = flow.serverSeqNext
            // Parse TCP options for Window Scale (SYN window is unscaled).
            flow.clientWindow = u16(packet, ihl + 14)
            var opt = ihl + 20
            while (opt < payloadStart) {
                val kind = packet[opt].toInt() and 0xFF
                if (kind == 0) break
                if (kind == 1) { opt++; continue }
                if (opt + 1 >= payloadStart) break
                val len = packet[opt + 1].toInt() and 0xFF
                if (len < 2) break
                if (kind == 3 && len == 3 && opt + 2 < payloadStart) {
                    flow.clientWindowScale =
                        (packet[opt + 2].toInt() and 0xFF).coerceAtMost(14)
                    flow.offeredWindowScale = true
                }
                opt += len
            }
            tcpFlows[key] = flow
            val newFlow = flow
            if (!safeExecute { connectTcpFlow(newFlow) }) {
                // Rejected: remove + RST so the app retries cleanly
                // instead of hanging on a flow that will never connect.
                tcpFlows.remove(key, newFlow)
                sendRst(srcIp, srcPort, dstIp, dstPort, seq + 1)
            }
            return
        }

        if (flow == null) {
            // Stray packet for unknown flow: reset so the app retries cleanly.
            if (!isSyn) sendRst(srcIp, srcPort, dstIp, dstPort, seq + payloadLength)
            return
        }
        flow.lastActivityMs = System.currentTimeMillis()

        if (isAck) {
            flow.clientWindow = u16(packet, ihl + 14) shl flow.clientWindowScale
            synchronized(flow.unacked) {
                while (flow.unacked.isNotEmpty()) {
                    val seg = flow.unacked.first()
                    if (ack - (seg.seq + seg.data.size) >= 0) {
                        flow.unacked.removeFirst()
                        flow.unackedBytes -= seg.data.size
                        releaseGlobal(seg.data.size)
                    } else break
                }
            }
            synchronized(flow.unacked) {
                (flow.unacked as Object).notifyAll()
            }
            if (payloadLength == 0 && ack == flow.lastAckSeen &&
                synchronized(flow.unacked) { flow.unacked.isNotEmpty() } &&
                flags and FLAG_FIN == 0
            ) {
                flow.dupAckCount++
                if (flow.dupAckCount >= 3) {
                    flow.dupAckCount = 0
                    val oldest = synchronized(flow.unacked) {
                        flow.unacked.firstOrNull()?.also {
                            it.sentAtMs = System.currentTimeMillis()
                            it.retries++
                        }
                    }
                    if (oldest != null) {
                        sendTcp(
                            flow, FLAG_PSH or FLAG_ACK, oldest.data,
                            seqOverride = oldest.seq,
                        )
                    }
                }
            } else if (ack != flow.lastAckSeen) {
                flow.dupAckCount = 0
                flow.lastAckSeen = ack
            }
        }

        if (isAck && flow.finSent && ack == flow.serverSeqNext && flow.finFromClient) {
            flow.close()
            return
        }

        if (payloadLength > 0) {
            val diff = seq - flow.clientSeqNext
            when {
                diff == 0 -> {
                    val data = packet.copyOfRange(payloadStart, payloadStart + payloadLength)
                    flow.clientSeqNext += payloadLength
                    enqueueToSocket(flow, data)
                    if (flow.established) sendTcp(flow, FLAG_ACK, null)
                }
                diff < 0 -> {
                    // Retransmission with possible new tail bytes.
                    val overlap = -diff
                    if (overlap < payloadLength) {
                        val data = packet.copyOfRange(payloadStart + overlap, payloadStart + payloadLength)
                        flow.clientSeqNext += data.size
                        enqueueToSocket(flow, data)
                    }
                    if (flow.established) sendTcp(flow, FLAG_ACK, null)
                }
                else -> {
                    // Gap: drop, dup-ACK triggers client retransmit of missing part.
                    if (flow.established) sendTcp(flow, FLAG_ACK, null)
                }
            }
        }

        if (flags and FLAG_FIN != 0) {
            val finSeq = seq + payloadLength
            if (finSeq == flow.clientSeqNext) {
                flow.clientSeqNext += 1
                flow.finFromClient = true
                if (flow.established) {
                    sendTcp(flow, FLAG_ACK, null)
                    try { flow.socket?.shutdownOutput() } catch (_: Exception) {}
                }
            } else if (flow.established) {
                sendTcp(flow, FLAG_ACK, null)
            }
        }
    }

    /**
     * Queue [data] for the socket writer under the per-flow byte cap.
     * Returns false on overflow/closed; caller closes the flow —
     * silently dropping bytes the client already had ACKed would
     * leave a permanent hole in the stream, and an unbounded queue
     * is a heap-exhaustion path (audit).
     */
    private fun queueToSocket(flow: TcpFlow, data: ByteArray): Boolean {
        synchronized(flow) {
            if (flow.closed) return false
            if (flow.queuedBytes + data.size > MAX_WRITE_QUEUE_BYTES) {
                return false
            }
            if (!reserveGlobal(data.size)) return false
            flow.queuedBytes += data.size
            flow.writeQueue.offer(data)
            return true
        }
    }

    private fun enqueueToSocket(flow: TcpFlow, data: ByteArray) {
        bytesUp.addAndGet(data.size.toLong())
        var handled = false
        var overflow = false
        synchronized(flow) {
            if (!flow.established && !flow.closed) {
                handled = true
                if (flow.pendingBytes + data.size <= MAX_PENDING_BYTES &&
                    reserveGlobal(data.size)
                ) {
                    flow.pendingWhileConnecting.add(data)
                    flow.pendingBytes += data.size
                } else {
                    overflow = true
                }
            }
        }
        if (handled && !overflow) return
        if (overflow || !queueToSocket(flow, data)) {
            if (!flow.closed) {
                Log.d(TAG, "TCP flow queue overflow, closing flow")
                sendTcp(flow, FLAG_RST or FLAG_ACK, null)
                flow.close()
            }
        }
    }

    private fun connectTcpFlow(flow: TcpFlow) {
        val dstHost = ipToString(flow.key.dstIp)
        // TCP DNS (v0.7.13): redirect to the chosen resolver
        // through the tunnel instead of the queried IP in
        // the clear / a foreign resolver; LAN resolver only
        // direct under smart routing, sink never.
        val isDns = flow.key.dstPort == 53 && dnsUdpPort == null
        // No LAN-resolver direct (v0.7.23): DNS to a
        // LAN/private resolver leaked queries in clear
        // and could hit the filter sink; every DNS flow
        // goes to the CHOSEN resolver through the tunnel.
        // No chosen resolver = fail closed (RST), never
        // dial the queried IP.
        if (isDns && dnsResolverIp == null) {
            sendRst(
                flow.key.clientIp, flow.key.clientPort,
                flow.key.dstIp, flow.key.dstPort,
                flow.clientSeqNext,
            )
            flow.close()
            return
        }
        val connectHost = if (isDns) {
            dnsResolverIp!!
        } else dstHost
        val socket = try {
            if (!isDns &&
                directBypass(InetAddress.getByName(dstHost))
            ) {
                Socket().apply {
                    connect(java.net.InetSocketAddress(connectHost, flow.key.dstPort), CONNECT_TIMEOUT_MS)
                    tcpNoDelay = true
                }
            } else {
                Socks5.connectTcp(proxyHost, proxyPort, connectHost, flow.key.dstPort, CONNECT_TIMEOUT_MS)
            }
        } catch (e: Exception) {
            tcpFailCount.incrementAndGet()
            Log.d(TAG, "TCP connect via SOCKS failed: ${e.message}")
            sendRst(flow.key.clientIp, flow.key.clientPort, flow.key.dstIp, flow.key.dstPort, flow.clientSeqNext)
            flow.close()
            return
        }
        // Assign-then-check under the flow lock (audit): the old
        // check-then-assign let close() slip in between, see a null
        // socket, and leak this socket + its reader/writer threads
        // on a closed flow. Now either close() runs first (we see
        // closed and drop the socket) or we assign first (close()
        // captures and closes it).
        var overflow = false
        synchronized(flow) {
            if (flow.closed || !running.get()) {
                try { socket.close() } catch (_: Exception) {}
                return
            }
            flow.socket = socket
            flow.established = true
            for (pending in flow.pendingWhileConnecting) {
                if (flow.queuedBytes + pending.size > MAX_WRITE_QUEUE_BYTES) {
                    overflow = true
                    break
                }
                flow.queuedBytes += pending.size
                flow.writeQueue.offer(pending)
            }
            if (overflow) {
                // Untransferred pending bytes: close()
                // releases queued+pending, so keep counts.
            } else {
                flow.pendingWhileConnecting.clear()
                flow.pendingBytes = 0
            }
        }
        if (overflow) {
            sendTcp(flow, FLAG_RST or FLAG_ACK, null)
            flow.close()
            return
        }
        tcpOkCount.incrementAndGet()
        if (loggedFirstTcp.compareAndSet(false, true)) {
            DiagLog.log("TUN first TCP flow connected", "$dstHost:${flow.key.dstPort}")
        }
        // SYN-ACK consumes one sequence number.
        sendTcp(
            flow, FLAG_SYN or FLAG_ACK, null, withMss = true,
            withWindowScale = flow.offeredWindowScale,
        )
        flow.serverSeqNext += 1
        if (flow.finFromClient) {
            try { socket.shutdownOutput() } catch (_: Exception) {}
        }
        Thread({
            try { tcpWriterLoop(flow, socket) } catch (t: Throwable) { Log.w(TAG, "TCP writer died", t) }
        }, "tun2socks-tcp-w").apply { isDaemon = true }.start()
        Thread({
            try { tcpReaderLoop(flow, socket) } catch (t: Throwable) { Log.w(TAG, "TCP reader died", t) }
        }, "tun2socks-tcp-r").apply { isDaemon = true }.start()
    }

    private fun tcpWriterLoop(flow: TcpFlow, socket: Socket) {
        try {
            val out = socket.getOutputStream()
            while (!flow.closed) {
                val first = flow.writeQueue.take()
                if (first === POISON) break
                // Coalesce queued chunks into one flush
                // (v0.7.13 speed): drainTo up to 64 KiB.
                val batch = mutableListOf(first)
                var batchBytes = first.size
                while (batchBytes < 65_536) {
                    val next = flow.writeQueue.poll() ?: break
                    if (next === POISON) {
                        flow.writeQueue.offer(POISON)
                        break
                    }
                    batch.add(next)
                    batchBytes += next.size
                }
                val data = if (batch.size == 1) first else {
                    val joined = ByteArray(batchBytes)
                    var off = 0
                    batch.forEach {
                        it.copyInto(joined, off); off += it.size
                    }
                    joined
                }
                synchronized(flow) {
                    flow.queuedBytes =
                        (flow.queuedBytes - data.size).coerceAtLeast(0)
                }
                releaseGlobal(data.size)
                out.write(data)
                out.flush()
                flow.lastActivityMs = System.currentTimeMillis()
                // Window update as the queue drains (core
                // audit P1): without it the shrunken
                // advertised window would stall the client
                // until its persist timer fires.
                val sendWindowUpdate = synchronized(flow) {
                    flow.drainedSinceWindowUpdate += data.size
                    if (flow.established && !flow.closed &&
                        (flow.drainedSinceWindowUpdate >= 65_536 ||
                            flow.queuedBytes == 0)
                    ) {
                        flow.drainedSinceWindowUpdate = 0
                        true
                    } else {
                        false
                    }
                }
                if (sendWindowUpdate) {
                    sendTcp(flow, FLAG_ACK, null)
                }
            }
        } catch (e: Exception) {
            if (!flow.closed) {
                sendTcp(flow, FLAG_RST or FLAG_ACK, null)
                flow.close()
            }
        }
    }

    private fun tcpReaderLoop(flow: TcpFlow, socket: Socket) {
        val buffer = ByteArray(65_536)
        try {
            val input = socket.getInputStream()
            while (!flow.closed) {
                val read = input.read(buffer)
                if (read < 0) break
                flow.lastActivityMs = System.currentTimeMillis()
                var offset = 0
                var zeroWindowWaitedMs = 0
                while (offset < read) {
                    // Respect the client's advertised window AND
                    // a hard unacked-retention cap (core audit
                    // P1): the old loop waited 30 s then sent a
                    // full chunk into a zero window, and a large
                    // scaled client window retained unbounded
                    // unacked segments in heap. Blocking here
                    // applies backpressure to the SOCKS socket;
                    // a zero window gets a 1-byte persist probe
                    // per second, never a full chunk.
                    val globalRoom = (GLOBAL_BUFFER_BUDGET_BYTES -
                        globalBufferedBytes.get()).coerceAtLeast(0)
                    val usable = minOf(
                        flow.clientWindow.toLong(),
                        MAX_UNACKED_BYTES.toLong(), globalRoom,
                    ).toInt() - synchronized(flow.unacked) {
                        flow.unackedBytes
                    }
                    if (usable <= 0) {
                        if (flow.closed) return
                        // Wait/notify on ACK (v0.7.13), not a
                        // 25 ms poll; 250 ms cap re-checks
                        // the global budget + zero-window probe.
                        synchronized(flow.unacked) {
                            try {
                                (flow.unacked as Object).wait(250)
                            } catch (_: InterruptedException) {
                                Thread.currentThread().interrupt()
                                return
                            }
                        }
                        if (flow.clientWindow <= 0) {
                            zeroWindowWaitedMs += 250
                            if (zeroWindowWaitedMs >= 1_000) {
                                zeroWindowWaitedMs = 0
                                val probe = buffer.copyOfRange(
                                    offset, offset + 1,
                                )
                                val probeSeq = flow.serverSeqNext
                                if (!reserveGlobal(1)) continue
                                synchronized(flow.unacked) {
                                    flow.unacked.addLast(
                                        UnackedSegment(
                                            probeSeq, probe,
                                            System.currentTimeMillis(),
                                        )
                                    )
                                    flow.unackedBytes += 1
                                }
                                sendTcp(
                                    flow, FLAG_PSH or FLAG_ACK, probe,
                                )
                                flow.serverSeqNext += 1
                                bytesDown.addAndGet(1)
                                offset += 1
                            }
                        }
                        continue
                    }
                    zeroWindowWaitedMs = 0
                    val chunk = minOf(MSS, read - offset, usable)
                    if (!reserveGlobal(chunk)) {
                        synchronized(flow.unacked) {
                            try {
                                (flow.unacked as Object).wait(100)
                            } catch (_: InterruptedException) {
                                Thread.currentThread().interrupt()
                                return
                            }
                        }
                        continue
                    }
                    val data = buffer.copyOfRange(offset, offset + chunk)
                    val segSeq = flow.serverSeqNext
                    synchronized(flow.unacked) {
                        flow.unacked.addLast(
                            UnackedSegment(
                                segSeq, data, System.currentTimeMillis(),
                            )
                        )
                        flow.unackedBytes += chunk
                    }
                    sendTcp(flow, FLAG_PSH or FLAG_ACK, data)
                    flow.serverSeqNext += chunk
                    bytesDown.addAndGet(chunk.toLong())
                    offset += chunk
                }
            }
        } catch (e: Exception) {
            if (!flow.closed) Log.d(TAG, "TCP read ended: ${e.message}")
        }
        if (!flow.closed) {
            // Server closed its side: FIN to client.
            flow.finSent = true
            sendTcp(flow, FLAG_FIN or FLAG_ACK, null)
            flow.serverSeqNext += 1
            if (flow.finFromClient) {
                // Give the final ACK a moment, then clean up in sweep.
                flow.lastActivityMs = System.currentTimeMillis()
            }
        }
    }

    private fun sendRst(clientIp: Int, clientPort: Int, dstIp: Int, dstPort: Int, ack: Int) {
        val packet = buildTcpPacket(
            srcIp = dstIp, srcPort = dstPort, dstIp = clientIp, dstPort = clientPort,
            seq = 0, ack = ack, flags = FLAG_RST or FLAG_ACK, payload = null, withMss = false,
        )
        writeTun(packet)
    }

    /**
     * Uplink receive window we may honestly advertise: queue
     * capacity minus what is already queued/pending (core
     * audit P1). The old fixed 65535<<3 window with ACK-on-
     * enqueue let the client slide its window as fast as the
     * TUN reader queued; a slow SOCKS writer then filled the
     * 512 KiB queue and a healthy flow was RST instead of
     * slowed. Now ACK + advertised window never exceeds
     * queue capacity, and the writer sends window updates
     * as it drains.
     */
    private fun advertisedWindowBytes(flow: TcpFlow): Int =
        synchronized(flow) {
            (MAX_WRITE_QUEUE_BYTES - flow.queuedBytes -
                flow.pendingBytes).coerceAtLeast(0)
        }

    private fun sendTcp(
        flow: TcpFlow, flags: Int, payload: ByteArray?,
        withMss: Boolean = false, withWindowScale: Boolean = false,
        seqOverride: Int? = null,
    ) {
        val windowBytes = advertisedWindowBytes(flow)
        val windowField = if (flow.offeredWindowScale) {
            (windowBytes shr OUR_WINDOW_SCALE).coerceIn(0, 65535)
        } else {
            windowBytes.coerceIn(0, 65535)
        }
        val packet = buildTcpPacket(
            srcIp = flow.key.dstIp, srcPort = flow.key.dstPort,
            dstIp = flow.key.clientIp, dstPort = flow.key.clientPort,
            seq = seqOverride ?: flow.serverSeqNext,
            ack = flow.clientSeqNext,
            flags = flags, payload = payload, withMss = withMss,
            withWindowScale = withWindowScale,
            windowField = windowField,
        )
        writeTun(packet)
    }

    private fun buildTcpPacket(
        srcIp: Int, srcPort: Int, dstIp: Int, dstPort: Int,
        seq: Int, ack: Int, flags: Int, payload: ByteArray?, withMss: Boolean,
        withWindowScale: Boolean = false,
        windowField: Int = 65535,
    ): ByteArray {
        val tcpHeaderLen = when {
            withMss && withWindowScale -> 28
            withMss -> 24
            else -> 20
        }
        val payloadLen = payload?.size ?: 0
        val total = 20 + tcpHeaderLen + payloadLen
        val packet = ByteArray(total)
        writeIpHeader(packet, total, PROTO_TCP, srcIp, dstIp)
        val t = 20
        put16(packet, t, srcPort)
        put16(packet, t + 2, dstPort)
        put32(packet, t + 4, seq)
        put32(packet, t + 8, ack)
        packet[t + 12] = ((tcpHeaderLen / 4) shl 4).toByte()
        packet[t + 13] = flags.toByte()
        put16(packet, t + 14, windowField.coerceIn(0, 65535))
        if (withMss) {
            packet[t + 20] = 2 // MSS option
            packet[t + 21] = 4
            put16(packet, t + 22, MSS)
            if (withWindowScale) {
                packet[t + 24] = 3 // Window Scale option
                packet[t + 25] = 3
                packet[t + 26] = OUR_WINDOW_SCALE.toByte()
                packet[t + 27] = 1 // NOP padding
            }
        }
        if (payload != null) payload.copyInto(packet, t + tcpHeaderLen)
        put16(packet, t + 16, transportChecksum(packet, srcIp, dstIp, PROTO_TCP, t, tcpHeaderLen + payloadLen))
        return packet
    }

    // ------------------------------------------------------------------ UDP

    private inner class UdpFlow(val key: FlowKey) {
        @Volatile var closed = false
        @Volatile var association: Socks5.UdpAssociation? = null
        @Volatile var direct = false
        @Volatile var datagram: DatagramSocket? = null
        val pending = mutableListOf<ByteArray>()
        var lastActivityMs = System.currentTimeMillis()

        fun close() {
            val dg: DatagramSocket?
            val assoc: Socks5.UdpAssociation?
            synchronized(this) {
                if (closed) return
                closed = true
                dg = datagram
                datagram = null
                assoc = association
                association = null
            }
            udpFlows.remove(key, this)
            try { dg?.close() } catch (_: Exception) {}
            try { assoc?.control?.close() } catch (_: Exception) {}
        }
    }

    private fun handleUdp(packet: ByteArray, ihl: Int, totalLength: Int, srcIp: Int, dstIp: Int) {
        if (totalLength < ihl + 8) return
        val srcPort = u16(packet, ihl)
        val dstPort = u16(packet, ihl + 2)
        val udpLength = u16(packet, ihl + 4)
        val payloadStart = ihl + 8
        val payloadLength = minOf(totalLength, ihl + udpLength) - payloadStart
        if (payloadLength < 0) return
        val payload = packet.copyOfRange(payloadStart, payloadStart + payloadLength)
        bytesUp.addAndGet(payloadLength.toLong())
        val key = FlowKey(srcIp, srcPort, dstIp, dstPort)

        if (dstPort == 53) {
            if (blockingOnly) {
                replyServfail(key, payload)
                return
            }
            // Pool rejection must still answer (SERVFAIL),
            // never blackhole the stub (v0.7.13).
            val accepted = when {
                dnsUdpPort != null ->
                    safeExecute(dnsPool) { dnsViaTor(key, payload) }
                // Every other DNS query (LAN/private/sink
                // destinations included) is answered by
                // the chosen tunnel resolver (v0.7.23).
                else ->
                    safeExecute(dnsPool) { dnsResolve(key, payload) }
            }
            if (!accepted) replyServfail(key, payload)
            return
        }
        if (blockingOnly) {
            writeTun(buildIcmpUnreachable(packet, ihl, totalLength, srcIp, dstIp))
            return
        }
        if (udpDropNonDns) {
            // Tor mode: no UDP ASSOCIATE exists; drop so apps fall back
            // to TCP instead of hanging on a dead relay attempt.
            return
        }

        var flow = udpFlows[key]
        if (flow == null) {
            if (udpFlows.size >= MAX_UDP_FLOWS) return
            flow = UdpFlow(key)
            udpFlows[key] = flow
            val newFlow = flow
            if (!safeExecute(udpPool) { openUdpFlow(newFlow, payload) }) {
                // Pool rejected (same handling as TCP): remove the
                // flow instead of blackholing it in udpFlows forever
                // — the next packet creates a fresh flow (audit).
                udpFlows.remove(key, newFlow)
            }
            return
        }
        flow.lastActivityMs = System.currentTimeMillis()
        sendUdp(flow, payload)
    }

    private fun openUdpFlow(flow: UdpFlow, firstPayload: ByteArray) {
        try {
            val dstHost = ipToString(flow.key.dstIp)
            if (directBypass(InetAddress.getByName(dstHost))) {
                val datagram = DatagramSocket()
                datagram.connect(java.net.InetSocketAddress(dstHost, flow.key.dstPort))
                datagram.soTimeout = UDP_IDLE_TIMEOUT_MS
                // Assign-then-check under the flow lock: close()
                // either ran first (drop the socket) or captures
                // and closes what we assigned — no leaked socket.
                synchronized(flow) {
                    if (flow.closed || !running.get()) {
                        try { datagram.close() } catch (_: Exception) {}
                        return
                    }
                    flow.direct = true
                    flow.datagram = datagram
                }
                sendUdp(flow, firstPayload)
                flushUdpPending(flow)
                Thread({
                    try { udpReaderLoop(flow, datagram) } catch (t: Throwable) { Log.w(TAG, "UDP reader died", t) }
                }, "tun2socks-udp-r").apply { isDaemon = true }.start()
                return
            }
            val association = Socks5.associateUdp(proxyHost, proxyPort)
            val datagram = DatagramSocket()
            datagram.connect(association.relay)
            datagram.soTimeout = UDP_IDLE_TIMEOUT_MS
            synchronized(flow) {
                if (flow.closed || !running.get()) {
                    try { datagram.close() } catch (_: Exception) {}
                    try { association.control.close() } catch (_: Exception) {}
                    return
                }
                flow.association = association
                flow.datagram = datagram
            }
            sendUdp(flow, firstPayload)
            flushUdpPending(flow)
            Thread({
                try { udpReaderLoop(flow, datagram) } catch (t: Throwable) { Log.w(TAG, "UDP reader died", t) }
            }, "tun2socks-udp-r").apply { isDaemon = true }.start()
        } catch (e: Exception) {
            Log.d(TAG, "UDP associate failed: ${e.message}")
            flow.close()
        }
    }

    private fun sendUdp(flow: UdpFlow, payload: ByteArray) {
        // Re-check datagram inside the pending lock
        // (v0.7.7): openUdpFlow assigns datagram, then
        // flushUdpPending drains under the same lock. A
        // send that saw datagram=null, then queued after
        // the flush had already drained, stranded the
        // packet in pending forever. Now queueing and
        // flushing are atomic w.r.t. each other: either
        // this send queues before the flush (and is
        // drained) or it sees the assigned datagram
        // inside the lock and sends directly.
        val datagram = flow.datagram ?: synchronized(flow.pending) {
            val assigned = flow.datagram
            if (assigned == null) {
                // Still associating: queue instead of
                // dropping — QUIC's first flight must not
                // vanish while ASSOCIATE completes.
                if (!flow.closed && flow.pending.size < 32) {
                    flow.pending.add(payload)
                }
                return
            }
            assigned
        }
        if (flow.direct) {
            try {
                datagram.send(DatagramPacket(payload, payload.size))
            } catch (e: Exception) {
                Log.d(TAG, "UDP direct send failed: ${e.message}")
            }
            return
        }
        val header = ByteArray(10) // RSV(2) FRAG(1) ATYP(1) IPv4(4) PORT(2)
        header[3] = 0x01
        put32(header, 4, flow.key.dstIp)
        put16(header, 8, flow.key.dstPort)
        try {
            datagram.send(DatagramPacket(header + payload, header.size + payload.size))
        } catch (e: Exception) {
            Log.d(TAG, "UDP send failed: ${e.message}")
        }
    }

    private fun flushUdpPending(flow: UdpFlow) {
        val queued = synchronized(flow.pending) {
            val copy = flow.pending.toList()
            flow.pending.clear()
            copy
        }
        queued.forEach { sendUdp(flow, it) }
    }

    private fun udpReaderLoop(flow: UdpFlow, datagram: DatagramSocket) {
        val buffer = ByteArray(65535)
        while (!flow.closed && running.get()) {
            val packet = DatagramPacket(buffer, buffer.size)
            try {
                datagram.receive(packet)
            } catch (e: Exception) {
                break // timeout or closed
            }
            flow.lastActivityMs = System.currentTimeMillis()
            val data = packet.data
            val length = packet.length
            if (flow.direct) {
                val payload = data.copyOfRange(0, length)
                bytesDown.addAndGet(payload.size.toLong())
                writeTun(buildUdpPacket(flow.key, payload))
                continue
            }
            if (length < 10) continue
            if (data[2].toInt() != 0) continue // fragmented: unsupported, drop
            val headerLen = when (data[3].toInt() and 0xFF) {
                0x01 -> 10
                0x03 -> 7 + (data[4].toInt() and 0xFF)
                0x04 -> 22
                else -> continue
            }
            if (length < headerLen) continue
            val payload = data.copyOfRange(headerLen, length)
            bytesDown.addAndGet(payload.size.toLong())
            // Oversize datagram (cores audit PART A): the
            // old code dropped >1372-byte UDP payloads
            // outright. Write with DF clear so the kernel
            // may fragment into the TUN; if it refuses,
            // the write fails and only this datagram is
            // lost (phone-verifiable, never a leak).
            writeTun(
                buildUdpPacket(
                    flow.key, payload,
                    fragmentable = payload.size > 1400 - 20 - 8,
                ),
            )
        }
        flow.close()
    }

// DNS answer cache: apps re-ask the same names constantly; without
    // a cache every query paid a fresh SOCKS+TLS/TCP round trip and
    // the flood starved the forwarder.
    private data class DnsCacheEntry(
        val response: ByteArray,
        val expiresAtMs: Long,
        val storedAtMs: Long,
    )
    private val dnsCache = ConcurrentHashMap<String, DnsCacheEntry>()
    // Negative cache (NXDOMAIN/NODATA/SERVFAIL, 15 s) and
    // serve-stale window: a transient upstream failure
    // should not blackhole names we just resolved.
    private val dnsNegativeCache =
        ConcurrentHashMap<String, Long>()
    // In-flight dedupe (core audit P1): identical concurrent
    // queries share one upstream resolution instead of each
    // burning a pool thread + full fallback chain.
    private val dnsInFlight = ConcurrentHashMap<
        String,
        java.util.concurrent.CompletableFuture<ByteArray?>,
        >()

    /** Iran geo domain rules: if [query] asks for an
     *  Iranian domain, learn the A-record IPs in
     *  [response] (TTL-bounded, memory only). The
     *  domain name is parsed, matched and dropped —
     *  never logged, never persisted. */
    private fun learnIranianFromDns(
        query: ByteArray,
        response: ByteArray,
    ) {
        if (!iranGeoRules()) return
        try {
            if (query.size < 17 || response.size < 12) return
            // QNAME labels (no compression in a query).
            val labels = mutableListOf<String>()
            var i = 12
            while (i < query.size) {
                val len = query[i].toInt() and 0xFF
                if (len == 0) break
                if (len and 0xC0 != 0) return
                if (i + 1 + len > query.size) return
                labels += String(
                    query, i + 1, len, Charsets.US_ASCII,
                )
                i += 1 + len
            }
            if (!IranRoutes.isIranianDomain(
                    labels.joinToString("."),
                )
            ) {
                return
            }
            // Answer section A records.
            fun skipName(start: Int): Int {
                var j = start
                while (j < response.size) {
                    val len = response[j].toInt() and 0xFF
                    if (len == 0) return j + 1
                    if (len and 0xC0 == 0xC0) return j + 2
                    j += len + 1
                }
                return j
            }
            var off = 12
            repeat(u16(response, 4)) {
                off = skipName(off) + 4
            }
            repeat(u16(response, 6)) {
                off = skipName(off)
                if (off + 10 > response.size) return
                val type = u16(response, off)
                val ttl = i32(response, off + 4)
                    .toLong() and 0xFFFFFFFFL
                val rdlen = u16(response, off + 8)
                if (type == 1 && rdlen == 4 &&
                    off + 14 <= response.size
                ) {
                    IranRoutes.learnIranianAnswer(
                        InetAddress.getByAddress(
                            response.copyOfRange(
                                off + 10, off + 14,
                            ),
                        ),
                        ttl,
                    )
                }
                off += 10 + rdlen
            }
        } catch (_: Throwable) {
        }
    }

    private fun dnsCacheKey(query: ByteArray): String? {
        if (query.size < 17) return null
        val labels = mutableListOf<String>()
        var i = 12
        while (i < query.size) {
            val len = query[i].toInt() and 0xFF
            if (len == 0) { i++; break }
            if (i + 1 + len > query.size) return null
            // Length-prefixed (cores audit PART A): a
            // label containing '.' must not collide with
            // the same name split into two labels.
            labels += len.toString() + ":" +
                String(query, i + 1, len, Charsets.US_ASCII)
                    .lowercase()
            i += 1 + len
        }
        if (i + 4 > query.size) return null
        val qtype = u16(query, i)
        val qclass = u16(query, i + 2)
        // Header flags (RD/CD/AD...) change the answer's meaning:
        // a CD=1 answer must not serve a CD=0 query and vice versa.
        val flags = u16(query, 2) and 0x7FF0
        // EDNS DO bit (core audit P2): a DNSSEC-stripped answer
        // must not serve a DO=1 query and vice versa. Walk the
        // additional section for the OPT record (type 41); its
        // TTL low half carries the DO flag (0x8000).
        var doBit = 0
        var off = i + 4
        val arCount = if (query.size >= 12) u16(query, 10) else 0
        repeat(arCount) {
            var p = off
            while (p < query.size) {
                val len = query[p].toInt() and 0xFF
                if (len == 0) { p++; break }
                if (len and 0xC0 == 0xC0) { p += 2; break }
                p += len + 1
            }
            if (p + 10 > query.size) return@repeat
            val type = u16(query, p)
            if (type == 41 &&
                (i32(query, p + 4) and 0x8000) != 0
            ) {
                doBit = 1
            }
            off = p + 10 + u16(query, p + 8)
        }
        return labels.joinToString(".") + "/" + qtype + "/" + qclass +
            "/" + flags + "/do" + doBit
    }

    /** Cacheable = NOERROR with answers, not truncated. Negative
     *  (NXDOMAIN/NODATA) and SERVFAIL answers were cached for 30 s,
     *  pinning transient failures (audit). */
    private fun dnsCacheable(response: ByteArray): Boolean {
        if (response.size < 12) return false
        val flags = u16(response, 2)
        if (flags and 0x000F != 0) return false // rcode != NOERROR
        if (flags and 0x0200 != 0) return false // TC
        return u16(response, 6) > 0 // ancount
    }

    private fun dnsTtlSeconds(response: ByteArray): Long {
        // Minimum answer TTL, clamped 0..300 s (core audit:
        // the old 10 s floor cached TTL-0 records); 0 = do
        // not cache. Default 60 s when unparseable.
        return try {
            if (response.size < 12) return 60
            val qd = u16(response, 4)
            val an = u16(response, 6)
            if (an == 0) return 30
            var off = 12
            fun skipName(start: Int): Int {
                var i = start
                while (i < response.size) {
                    val len = response[i].toInt() and 0xFF
                    if (len == 0) return i + 1
                    if (len and 0xC0 == 0xC0) return i + 2
                    i += len + 1
                }
                return i
            }
            repeat(qd) { off = skipName(off) + 4 }
            var minTtl = Long.MAX_VALUE
            repeat(an) {
                off = skipName(off)
                if (off + 10 > response.size) return@repeat
                val ttl = i32(response, off + 4).toLong() and 0xFFFFFFFFL
                if (ttl < minTtl) minTtl = ttl
                off += 10 + u16(response, off + 8)
            }
            if (minTtl == Long.MAX_VALUE) 60 else minTtl.coerceIn(0, 300)
        } catch (_: Throwable) {
            60
        }
    }

    private fun isSink(ip: Int): Boolean =
        (ip ushr 8) == ((10 shl 16) or (10 shl 8) or 34)

    private fun replyServfail(key: FlowKey, query: ByteArray) {
        val fail = DnsResponseCheck.servfail(query) ?: return
        bytesDown.addAndGet(fail.size.toLong())
        writeTun(buildUdpPacket(key, fail))
    }

    private fun isPrivateOrLan(ip: Int): Boolean = try {
        val addr = InetAddress.getByName(ipToString(ip))
        addr.isSiteLocalAddress || addr.isLinkLocalAddress ||
            addr.isLoopbackAddress
    } catch (_: Throwable) {
        false
    }

    /**
     * Answer one DNS query. Order: cache → DoH through the SOCKS tunnel
     * (HTTPS 443, the path proven to work) → DNS-over-TCP through SOCKS
     * → UDP ASSOCIATE query. Any success replies into the TUN.
     *
     * One 8 s total deadline for the whole chain (core audit
     * P1: sequential 8+18+16 s fallbacks head-of-line blocked
     * all DNS for ~40 s and saturated the pool). Identical
     * in-flight queries dedupe onto one upstream resolution.
     */
    private fun dnsResolve(key: FlowKey, query: ByteArray) {
        val cacheKey = dnsCacheKey(query)
        if (cacheKey != null) {
            val hit = dnsCache[cacheKey]
            val now = System.currentTimeMillis()
            if (hit != null && hit.expiresAtMs > now) {
                val response = hit.response.copyOf()
                if (response.size >= 2 && query.size >= 2) {
                    response[0] = query[0]
                    response[1] = query[1]
                }
                // Age TTLs (core audit P2): serving the
                // stored TTL verbatim let the stub resolver
                // re-cache at full TTL on every hit.
                ageDnsTtls(response, (now - hit.storedAtMs) / 1000)
                learnIranianFromDns(query, response)
                val fitted = fitDnsResponse(response)
                bytesDown.addAndGet(fitted.size.toLong())
                writeTun(buildUdpPacket(key, fitted))
                return
            }
        }
        if (cacheKey != null) {
            val negUntil = dnsNegativeCache[cacheKey]
            if (negUntil != null &&
                negUntil > System.currentTimeMillis()
            ) {
                replyServfail(key, query)
                return
            }
        }
        val deadlineMs = System.currentTimeMillis() + DNS_TOTAL_MS
        val response: ByteArray?
        if (cacheKey == null) {
            response = dnsResolveUpstream(key, query, deadlineMs)
        } else {
            val mine =
                java.util.concurrent.CompletableFuture<ByteArray?>()
            val existing = dnsInFlight.putIfAbsent(cacheKey, mine)
            if (existing != null) {
                // Follower: wait for the leader, bounded by
                // our own deadline.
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
                    response = dnsResolveUpstream(
                        key, query, deadlineMs,
                    )
                    mine.complete(response)
                } catch (t: Throwable) {
                    mine.complete(null)
                    throw t
                } finally {
                    dnsInFlight.remove(cacheKey, mine)
                }
            }
        }
        if (response == null) {
            dnsFailCount.incrementAndGet()
            if (loggedFirstDns.compareAndSet(false, true)) {
                DiagLog.log("TUN DNS failed", "all DNS paths failed for first query")
            }
            // Serve-stale (<=5 min past expiry, TTLs aged
            // to 0) beats SERVFAIL for a name we resolved
            // moments ago; otherwise SERVFAIL fast.
            val stale = cacheKey?.let { dnsCache[it] }
            val nowMs = System.currentTimeMillis()
            if (stale != null &&
                stale.expiresAtMs + 300_000 > nowMs
            ) {
                val aged = stale.response.copyOf()
                if (aged.size >= 2 && query.size >= 2) {
                    aged[0] = query[0]; aged[1] = query[1]
                }
                ageDnsTtls(aged, (nowMs - stale.storedAtMs) / 1000)
                val fittedStale = fitDnsResponse(aged)
                bytesDown.addAndGet(fittedStale.size.toLong())
                writeTun(buildUdpPacket(key, fittedStale))
            } else {
                if (cacheKey != null) {
                    if (dnsNegativeCache.size > 128) {
                        dnsNegativeCache.clear()
                    }
                    // Transient upstream failure (cold
                    // core, first query) must not pin
                    // SERVFAIL for 15 s while the tunnel
                    // is already fine — the stub's retry
                    // deserves a real attempt almost at
                    // once. 2 s only absorbs the retry
                    // flood; NXDOMAIN (a real answer,
                    // below) keeps 15 s.
                    dnsNegativeCache[cacheKey] =
                        nowMs + 2_000
                }
                replyServfail(key, query)
            }
            return
        }
        dnsOkCount.incrementAndGet()
        learnIranianFromDns(query, response)
        if (loggedFirstDns.compareAndSet(false, true)) {
            DiagLog.log("TUN first DNS answer ok", "cache=${dnsCache.size}")
        }
        if (cacheKey != null && dnsCacheable(response) &&
            response.size <= 8_192
        ) {
            val ttlSec = dnsTtlSeconds(response)
            if (ttlSec > 0) {
                // LRU-ish cap 512: evict oldest-stored
                // entries instead of clearing everything.
                while (dnsCache.size >= 512) {
                    val oldest = dnsCache.entries
                        .minByOrNull { it.value.storedAtMs }
                        ?: break
                    dnsCache.remove(oldest.key, oldest.value)
                }
                val now = System.currentTimeMillis()
                dnsCache[cacheKey] = DnsCacheEntry(
                    response.copyOf(),
                    now + ttlSec * 1000,
                    now,
                )
            }
        }
        if (cacheKey != null && response.size >= 4 &&
            (response[3].toInt() and 0x0F) == 3
        ) {
            if (dnsNegativeCache.size > 128) {
                dnsNegativeCache.clear()
            }
            dnsNegativeCache[cacheKey] =
                System.currentTimeMillis() + 15_000
        }
        // Reply with OUR txid (a deduped leader's answer
        // carries the leader's id).
        val reply = response.copyOf()
        if (reply.size >= 2 && query.size >= 2) {
            reply[0] = query[0]
            reply[1] = query[1]
        }
        val fitted = fitDnsResponse(reply)
        bytesDown.addAndGet(fitted.size.toLong())
        writeTun(buildUdpPacket(key, fitted))
    }

    /** Decrement every RR TTL in [response] by [ageSec]
     *  (floor 0), skipping the EDNS OPT pseudo-record. */
    private fun ageDnsTtls(response: ByteArray, ageSec: Long) {
        if (ageSec <= 0 || response.size < 12) return
        try {
            fun skipName(start: Int): Int {
                var i = start
                while (i < response.size) {
                    val len = response[i].toInt() and 0xFF
                    if (len == 0) return i + 1
                    if (len and 0xC0 == 0xC0) return i + 2
                    i += len + 1
                }
                return i
            }
            var off = 12
            repeat(u16(response, 4)) { off = skipName(off) + 4 }
            val records = u16(response, 6) + u16(response, 8) +
                u16(response, 10)
            repeat(records) {
                off = skipName(off)
                if (off + 10 > response.size) return
                val type = u16(response, off)
                if (type != 41) {
                    val ttl = i32(response, off + 4).toLong() and
                        0xFFFFFFFFL
                    val aged = (ttl - ageSec).coerceAtLeast(0)
                    put32(response, off + 4, aged.toInt())
                }
                off += 10 + u16(response, off + 8)
            }
        } catch (_: Throwable) {
        }
    }

    /**
     * Hedged parallel race inside one shared deadline.
     * The old sequential chain (DoH up to 4 s, then TCP
     * 2.5 s, then UDP) meant a dead/slow first transport
     * on a cold config exit burned most of the budget
     * before a working one even started — first query
     * SERVFAIL/slow while tunnel ping was 208 ms.
     * Now: preferred transport (last winner, else DoH)
     * starts at once; the next starts after a hedge
     * delay if no answer yet (DoH gets a 1.2 s head
     * start over plain DNS so the encrypted path still
     * normally wins alone — cold SOCKS+TCP+TLS through
     * a ~200 ms exit is ~3-4 RTT; a fast failure starts
     * the next transport immediately). First valid
     * answer wins and becomes the preferred transport.
     * Losers are abandoned; their sockets are bounded
     * by the same deadline.
     */
    private fun dnsResolveUpstream(
        key: FlowKey, query: ByteArray, deadlineMs: Long,
    ): ByteArray? {
        fun remainingMs(): Int =
            (deadlineMs - System.currentTimeMillis())
                .coerceIn(1, Int.MAX_VALUE.toLong()).toInt()
        val transports =
            mutableListOf<Pair<String, () -> ByteArray?>>()
        if (dnsDohUrl != null) {
            transports += "doh" to
                { dnsViaDoh(query, remainingMs()) }
        }
        if (!dnsDohOnly && dnsResolverIp != null) {
            transports += "tcp" to
                { dnsOverTcpQuery(key, query, remainingMs()) }
            transports += "udp" to
                { dnsViaUdpAssociate(key, query, remainingMs()) }
        }
        if (transports.isEmpty()) return null
        if (transports.size == 1) {
            val only = transports[0]
            return only.second()?.also {
                noteDnsWinner(only.first, reprobe = false)
            }
        }
        val now = System.currentTimeMillis()
        val preferred = dnsPreferred
        val usePreferred = preferred != null &&
            now - dnsPreferredSinceMs < 600_000 &&
            transports.any { it.first == preferred }
        val ordered = if (usePreferred) {
            transports.sortedBy {
                if (it.first == preferred) 0 else 1
            }
        } else {
            transports // default: DoH first
        }
        var delayMs = 0L
        val tasks = ordered.mapIndexed { index, transport ->
            if (index > 0) {
                delayMs += if (index == 1 &&
                    ordered[0].first == "doh"
                ) {
                    1_200L
                } else {
                    600L
                }
            }
            HedgedDnsRace.Task(
                transport.first, delayMs, transport.second,
            )
        }
        val result = HedgedDnsRace.run(
            dnsRacePool, deadlineMs, tasks,
        ) ?: return null
        noteDnsWinner(result.first, reprobe = !usePreferred)
        return result.second
    }

    private fun noteDnsWinner(name: String, reprobe: Boolean) {
        // A re-probe (preferred expired, default order)
        // that re-confirms the same winner restarts its
        // 10 min window; otherwise every query would pay
        // the DoH head-start forever.
        if (dnsPreferred != name || reprobe) {
            dnsPreferred = name
            dnsPreferredSinceMs = System.currentTimeMillis()
        }
    }

    /**
     * Fit a DNS response into the TUN MTU: oversize UDP packets with DF
     * are silently dropped by the kernel (EDNS answers >1400 vanish,
     * audit C3). Truncate with the TC bit so the resolver retries.
     */
    private fun fitDnsResponse(response: ByteArray): ByteArray =
        // Proper TC: header+question, counts zeroed
        // (v0.7.13) — a mid-record cut is malformed.
        DnsResponseCheck.fit(response, 1400 - 20 - 8)

    /** DoH POST through the SOCKS tunnel to the chosen DNS
     *  service, dialed by IP literal (no system DNS). */
    private fun dnsViaDoh(query: ByteArray, timeoutMs: Int): ByteArray? {
        val url = dnsDohUrl ?: return null
        val host = try {
            java.net.URL(url).host
        } catch (_: Throwable) {
            return null
        }
        val ip = dnsDohIp ?: when (host) {
            "cloudflare-dns.com" -> "1.1.1.1"
            "dns.google" -> "8.8.8.8"
            "dns.adguard-dns.com" -> "94.140.14.14"
            else -> return null
        }
        val proxy = java.net.Proxy(
            java.net.Proxy.Type.SOCKS,
            java.net.InetSocketAddress.createUnresolved(proxyHost, proxyPort),
        )
        val body = app.wallweb.vpn.dns.DohIp.post(
            url, ip, query, timeoutMs, proxy,
        )
        if (body == null ||
            !DnsResponseCheck.isValid(query, body)
        ) {
            Log.d(TAG, "DNS via DoH failed/invalid")
            return null // fall through to next transport
        }
        return body
    }

    private fun dnsOverTcpQuery(
        key: FlowKey, query: ByteArray, timeoutMs: Int,
    ): ByteArray? {
        // Chosen resolver only (v0.7.23): the fallback
        // used to dial the QUERIED IP (sink/foreign/
        // LAN) through the tunnel.
        val resolver = dnsResolverIp ?: return null
        // timeoutMs is the TOTAL budget: connect and the
        // answer reads share one deadline (each used to
        // get a fresh full timeout, overshooting the
        // caller's deadline by up to 3x).
        val deadlineMs = System.currentTimeMillis() +
            timeoutMs.coerceAtLeast(300)
        return try {
            val socket = Socks5.connectTcp(
                proxyHost, proxyPort, resolver, 53,
                timeoutMs.coerceAtLeast(300),
            )
            socket.use {
                val out = it.getOutputStream()
                out.write(byteArrayOf((query.size shr 8).toByte(), query.size.toByte()))
                out.write(query)
                out.flush()
                val input = it.getInputStream()
                val lenBytes = Socks5.readFully(
                    it, input, 2, deadlineMs,
                )
                val responseLength = ((lenBytes[0].toInt() and 0xFF) shl 8) or (lenBytes[1].toInt() and 0xFF)
                if (responseLength <= 0 || responseLength > 65535) null else Socks5.readFully(
                    it, input, responseLength, deadlineMs,
                ).takeIf { DnsResponseCheck.isValid(query, it) }
            }
        } catch (e: Exception) {
            Log.d(TAG, "DNS-over-TCP failed: ${e.message}")
            null
        }
    }

    private fun dnsViaUdpAssociate(
        key: FlowKey, query: ByteArray, timeoutMs: Int,
    ): ByteArray? {
        val resolver = dnsResolverIp ?: return null
        val resolverInt = try {
            val parts = resolver.split(".")
            if (parts.size != 4) return null
            parts.fold(0) { acc, part ->
                (acc shl 8) or (part.toInt() and 0xFF)
            }
        } catch (_: Throwable) {
            return null
        }
        // One total budget: ASSOCIATE is a loopback
        // handshake (cap it, it must not eat the answer
        // wait), then send/wait with resends — the first
        // datagram through a cold core outbound is the
        // one most likely to be dropped while the exit
        // association establishes, and a single send
        // turned that into a full-timeout failure.
        val deadlineMs = System.currentTimeMillis() +
            timeoutMs.coerceAtLeast(300)
        return try {
            val association = Socks5.associateUdp(
                proxyHost, proxyPort,
                timeoutMs = minOf(
                    timeoutMs.coerceAtLeast(300), 1_500,
                ),
            )
            try {
                DatagramSocket().use { datagram ->
                    datagram.connect(association.relay)
                    val header = ByteArray(10)
                    header[3] = 0x01
                    put32(header, 4, resolverInt)
                    put16(header, 8, 53)
                    val framed = header + query
                    val buffer = ByteArray(65535)
                    while (true) {
                        val remaining = deadlineMs -
                            System.currentTimeMillis()
                        if (remaining <= 0) return null
                        datagram.soTimeout =
                            minOf(remaining, 1_200L)
                                .coerceAtLeast(1).toInt()
                        datagram.send(
                            DatagramPacket(
                                framed, framed.size,
                            ),
                        )
                        val packet = DatagramPacket(
                            buffer, buffer.size,
                        )
                        try {
                            datagram.receive(packet)
                        } catch (_: java.net.SocketTimeoutException) {
                            continue // resend until deadline
                        }
                        if (packet.length < 10) continue
                        val headerLen =
                            when (buffer[3].toInt() and 0xFF) {
                                0x01 -> 10
                                0x03 -> 7 +
                                    (buffer[4].toInt() and 0xFF)
                                0x04 -> 22
                                else -> continue
                            }
                        if (packet.length < headerLen) continue
                        val answer = buffer.copyOfRange(
                            headerLen, packet.length,
                        )
                        if (DnsResponseCheck.isValid(
                                query, answer,
                            )
                        ) {
                            return answer
                        }
                        // Invalid/spoofed datagram: keep
                        // waiting for the real answer
                        // instead of failing the query.
                    }
                }
                null
            } finally {
                try { association.control.close() } catch (_: Exception) {}
            }
        } catch (e: Exception) {
            Log.d(TAG, "DNS via UDP associate failed: ${e.message}")
            null
        }
    }

    /** Forward one DNS query to Tor's DNSPort (UDP
     *  loopback): validated, deduped + cached like the
     *  tunnel path, 8 s cap, SERVFAIL on failure
     *  (v0.7.13: was 15 s, unvalidated, uncached). */
    private fun dnsViaTor(key: FlowKey, query: ByteArray) {
        val port = dnsUdpPort ?: return
        val cacheKey = dnsCacheKey(query)
        if (cacheKey != null) {
            val hit = dnsCache[cacheKey]
            val now = System.currentTimeMillis()
            if (hit != null && hit.expiresAtMs > now) {
                val cached = hit.response.copyOf()
                if (cached.size >= 2 && query.size >= 2) {
                    cached[0] = query[0]; cached[1] = query[1]
                }
                ageDnsTtls(cached, (now - hit.storedAtMs) / 1000)
                val fitted = fitDnsResponse(cached)
                bytesDown.addAndGet(fitted.size.toLong())
                writeTun(buildUdpPacket(key, fitted))
                return
            }
        }
        fun upstream(): ByteArray? = try {
            DatagramSocket().use { socket ->
                socket.connect(
                    java.net.InetSocketAddress("127.0.0.1", port),
                )
                // Resend every 2 s inside the 8 s budget:
                // one dropped datagram (cold circuit)
                // used to fail the whole query.
                val deadlineMs =
                    System.currentTimeMillis() + 8_000
                val buffer = ByteArray(65535)
                var answer: ByteArray? = null
                while (answer == null) {
                    val remaining = deadlineMs -
                        System.currentTimeMillis()
                    if (remaining <= 0) break
                    socket.soTimeout =
                        minOf(remaining, 2_000L)
                            .coerceAtLeast(1).toInt()
                    socket.send(
                        DatagramPacket(query, query.size),
                    )
                    val response = DatagramPacket(
                        buffer, buffer.size,
                    )
                    try {
                        socket.receive(response)
                    } catch (
                        _: java.net.SocketTimeoutException
                    ) {
                        continue
                    }
                    answer = buffer.copyOfRange(
                        0, response.length,
                    ).takeIf {
                        DnsResponseCheck.isValid(query, it)
                    }
                }
                answer
            }
        } catch (e: Exception) {
            Log.d(TAG, "DNS via Tor failed: ${e.message}")
            null
        }
        val response: ByteArray?
        if (cacheKey == null) {
            response = upstream()
        } else {
            val mine =
                java.util.concurrent.CompletableFuture<ByteArray?>()
            val existing = dnsInFlight.putIfAbsent(cacheKey, mine)
            if (existing != null) {
                response = try {
                    existing.get(8_000, TimeUnit.MILLISECONDS)
                } catch (_: Throwable) { null }
            } else {
                try {
                    response = upstream()
                    mine.complete(response)
                } finally {
                    dnsInFlight.remove(cacheKey, mine)
                }
            }
        }
        if (response == null) {
            dnsFailCount.incrementAndGet()
            replyServfail(key, query)
            return
        }
        dnsOkCount.incrementAndGet()
        if (cacheKey != null && dnsCacheable(response) &&
            response.size <= 8_192
        ) {
            val ttlSec = dnsTtlSeconds(response)
            if (ttlSec > 0) {
                val now = System.currentTimeMillis()
                dnsCache[cacheKey] = DnsCacheEntry(
                    response.copyOf(), now + ttlSec * 1000, now,
                )
            }
        }
        val reply = response.copyOf()
        if (reply.size >= 2 && query.size >= 2) {
            reply[0] = query[0]; reply[1] = query[1]
        }
        val payload = fitDnsResponse(reply)
        bytesDown.addAndGet(payload.size.toLong())
        writeTun(buildUdpPacket(key, payload))
    }

    private fun buildUdpPacket(
        key: FlowKey, payload: ByteArray,
        fragmentable: Boolean = false,
    ): ByteArray {
        val total = 20 + 8 + payload.size
        val packet = ByteArray(total)
        writeIpHeader(packet, total, PROTO_UDP, key.dstIp, key.clientIp)
        if (fragmentable) {
            // Clear DF, recompute the header checksum.
            put16(packet, 6, 0)
            put16(packet, 10, 0)
            put16(packet, 10, checksum(packet, 0, 20))
        }
        put16(packet, 20, key.dstPort)
        put16(packet, 22, key.clientPort)
        put16(packet, 24, 8 + payload.size)
        put16(packet, 26, 0) // UDP checksum optional for IPv4
        payload.copyInto(packet, 28)
        return packet
    }

    // ---------------------------------------------------------------- misc

    @Volatile private var lastUdpSweepMs = 0L

    private fun sweepLoop() {
        while (running.get()) {
            try {
                // Fast only while a flow can need RTO
                // retransmission or FIN close (v0.7.19:
                // this loop woke 10x/s forever, iterating
                // every flow, even with an idle tunnel).
                // Idle audit: RTO floor is 1.5 s, so
                // 250 ms granularity loses nothing and
                // cuts sweep wakeups during transfers
                // 60%; with no such flow the only work
                // is idle-close (TCP 300 s / UDP 60 s,
                // FIN-pair 5 s), so 5 s cadence delays
                // a close by <=5 s at most.
                val needFast = tcpFlows.values.any { flow ->
                    !flow.closed &&
                        (flow.finSent || flow.finFromClient ||
                            synchronized(flow.unacked) {
                                flow.unacked.isNotEmpty()
                            })
                }
                Thread.sleep(if (needFast) 250 else 5_000)
            } catch (_: InterruptedException) {
                break
            }
            val now = System.currentTimeMillis()
            tcpFlows.values.forEach { flow ->
                val idle = now - flow.lastActivityMs
                if ((flow.finSent && flow.finFromClient && idle > 5_000) || idle > TCP_IDLE_TIMEOUT_MS) {
                    flow.close()
                } else if (flow.established && !flow.closed) {
                    retransmitExpired(flow, now)
                }
            }
            // UDP idle sweep at 1 s cadence is enough.
            if (now - lastUdpSweepMs >= 1_000) {
                lastUdpSweepMs = now
                udpFlows.values.forEach { flow ->
                    if (now - flow.lastActivityMs > UDP_IDLE_TIMEOUT_MS) flow.close()
                }
            }
        }
    }

    /**
     * RTO retransmission (audit): dup-ACK fast retransmit alone
     * never recovers a lost tail segment — no dup ACKs arrive, the
     * flow stalls until idle timeout. Resend the oldest unacked
     * segment when its RTO (exponential backoff per retry) expires.
     */
    /** Retransmit EVERY expired segment (v0.7.13: only
     *  the oldest per 1 s sweep left the rest stalled). */
    private fun retransmitExpired(flow: TcpFlow, now: Long) {
        val due = synchronized(flow.unacked) {
            flow.unacked.filter { seg ->
                val rto = (RTO_MS shl seg.retries.coerceAtMost(3))
                    .coerceAtMost(RTO_MAX_MS)
                now - seg.sentAtMs >= rto
            }.onEach {
                it.sentAtMs = now
                it.retries++
            }
        }
        due.forEach { seg ->
            sendTcp(
                flow, FLAG_PSH or FLAG_ACK, seg.data,
                seqOverride = seg.seq,
            )
        }
    }

    private fun writeIpHeader(packet: ByteArray, total: Int, protocol: Int, srcIp: Int, dstIp: Int) {
        packet[0] = 0x45
        packet[1] = 0
        put16(packet, 2, total)
        put16(packet, 4, ipId.incrementAndGet() and 0xFFFF)
        put16(packet, 6, 0x4000) // DF
        packet[8] = 64 // TTL
        packet[9] = protocol.toByte()
        put32(packet, 12, srcIp)
        put32(packet, 16, dstIp)
        put16(packet, 10, checksum(packet, 0, 20))
    }

    private fun transportChecksum(
        packet: ByteArray, srcIp: Int, dstIp: Int, protocol: Int, offset: Int, length: Int,
    ): Int {
        var sum = 0L
        sum += (srcIp ushr 16) and 0xFFFF
        sum += srcIp and 0xFFFF
        sum += (dstIp ushr 16) and 0xFFFF
        sum += dstIp and 0xFFFF
        sum += protocol
        sum += length
        var i = offset
        while (i + 1 < offset + length) {
            sum += u16(packet, i)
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

    private fun checksum(data: ByteArray, offset: Int, length: Int): Int {
        var sum = 0L
        var i = offset
        while (i + 1 < offset + length) {
            sum += u16(data, i)
            i += 2
        }
        if (i < offset + length) sum += (data[i].toInt() and 0xFF) shl 8
        while (sum shr 16 != 0L) sum = (sum and 0xFFFF) + (sum shr 16)
        return (sum.inv() and 0xFFFF).toInt()
    }

    companion object {
        private const val TAG = "Tun2Socks"
        private const val PROTO_TCP = 6
        private const val PROTO_UDP = 17
        private const val FLAG_FIN = 0x01
        private const val FLAG_SYN = 0x02
        private const val FLAG_RST = 0x04
        private const val FLAG_PSH = 0x08
        private const val FLAG_ACK = 0x10
        private const val MSS = 1360
        private const val OUR_WINDOW_SCALE = 3 // 65535 << 3 = 512 KB
        private const val MAX_TCP_FLOWS = 256
        private const val MAX_UDP_FLOWS = 128
        private const val MAX_PENDING_BYTES = 256 * 1024
        private const val MAX_WRITE_QUEUE_BYTES = 512 * 1024
        // Downlink sent-but-unacked retention cap per flow.
        private const val MAX_UNACKED_BYTES = 512 * 1024
        private const val RTO_MS = 1_500L
        private const val RTO_MAX_MS = 12_000L
        private const val CONNECT_TIMEOUT_MS = 10_000
        // Whole DNS fallback chain budget per query.
        private const val DNS_TOTAL_MS = 8_000L
        private const val GLOBAL_BUFFER_BUDGET_BYTES =
            32L * 1024 * 1024
        private const val TCP_IDLE_TIMEOUT_MS = 300_000L
        private const val UDP_IDLE_TIMEOUT_MS = 60_000
        private val POISON = ByteArray(0)

        fun u16(data: ByteArray, offset: Int): Int =
            ((data[offset].toInt() and 0xFF) shl 8) or (data[offset + 1].toInt() and 0xFF)

        fun i32(data: ByteArray, offset: Int): Int =
            ((data[offset].toInt() and 0xFF) shl 24) or
                ((data[offset + 1].toInt() and 0xFF) shl 16) or
                ((data[offset + 2].toInt() and 0xFF) shl 8) or
                (data[offset + 3].toInt() and 0xFF)

        fun put16(data: ByteArray, offset: Int, value: Int) {
            data[offset] = (value shr 8).toByte()
            data[offset + 1] = value.toByte()
        }

        fun put32(data: ByteArray, offset: Int, value: Int) {
            data[offset] = (value shr 24).toByte()
            data[offset + 1] = (value shr 16).toByte()
            data[offset + 2] = (value shr 8).toByte()
            data[offset + 3] = value.toByte()
        }

        fun ipToString(ip: Int): String =
            "${(ip ushr 24) and 0xFF}.${(ip ushr 16) and 0xFF}.${(ip ushr 8) and 0xFF}.${ip and 0xFF}"
    }
}

/**
 * Hedged race over DNS transports, shared by [Tun2Socks]
 * and [DnsOnlyForwarder]: task 0 starts at once, later
 * tasks start at their [Task.startDelayMs] if no answer
 * yet (a fast failure expedites the next task). First
 * non-null answer wins; losers keep running abandoned
 * until their own socket deadlines — callers pass the
 * shared deadline into each task so nothing outlives it
 * by more than a socket timeout already in flight.
 * Blocking; never throws.
 */
internal object HedgedDnsRace {

    class Task(
        val name: String,
        val startDelayMs: Long,
        val call: () -> ByteArray?,
    )

    fun run(
        executor: java.util.concurrent.ExecutorService,
        deadlineMs: Long,
        tasks: List<Task>,
    ): Pair<String, ByteArray>? {
        if (tasks.isEmpty()) return null
        val startedAt = System.currentTimeMillis()
        val completion =
            java.util.concurrent.ExecutorCompletionService<
                Pair<String, ByteArray?>?,
                >(executor)
        var next = 0
        var running = 0
        var expedite = false
        while (true) {
            val now = System.currentTimeMillis()
            while (next < tasks.size &&
                (expedite ||
                    startedAt + tasks[next].startDelayMs <= now)
            ) {
                val task = tasks[next]
                next++
                expedite = false
                try {
                    completion.submit(
                        java.util.concurrent.Callable<
                            Pair<String, ByteArray?>?,
                            > {
                            try {
                                task.name to task.call()
                            } catch (_: Throwable) {
                                task.name to null
                            }
                        },
                    )
                    running++
                } catch (_: Throwable) {
                    // Race pool full: never lose the only
                    // transport — run it inline; with
                    // others in flight, just skip it.
                    if (running == 0) {
                        val inline = try {
                            task.call()
                        } catch (_: Throwable) {
                            null
                        }
                        if (inline != null) {
                            return task.name to inline
                        }
                        expedite = true
                    }
                }
            }
            if (running == 0) {
                if (next >= tasks.size) return null
                val waitMs = minOf(
                    startedAt + tasks[next].startDelayMs,
                    deadlineMs,
                ) - System.currentTimeMillis()
                if (waitMs <= 0) {
                    if (System.currentTimeMillis() >=
                        deadlineMs
                    ) {
                        return null
                    }
                    continue
                }
                try {
                    Thread.sleep(waitMs)
                } catch (_: InterruptedException) {
                    Thread.currentThread().interrupt()
                    return null
                }
                continue
            }
            val remaining =
                deadlineMs - System.currentTimeMillis()
            if (remaining <= 0) return null
            val nextStartIn = if (next < tasks.size) {
                startedAt + tasks[next].startDelayMs -
                    System.currentTimeMillis()
            } else {
                Long.MAX_VALUE
            }
            val done = try {
                completion.poll(
                    minOf(
                        remaining,
                        nextStartIn.coerceAtLeast(1),
                    ),
                    TimeUnit.MILLISECONDS,
                )
            } catch (_: InterruptedException) {
                Thread.currentThread().interrupt()
                return null
            }
            if (done != null) {
                running--
                val result = try {
                    done.get()
                } catch (_: Throwable) {
                    null
                }
                val answer = result?.second
                if (result != null && answer != null) {
                    return result.first to answer
                }
                // Fast failure: start the next transport
                // now, not after its hedge delay.
                expedite = true
            }
        }
    }
}
