package app.wallweb.vpn.vpn

import android.os.ParcelFileDescriptor
import android.util.Log
import app.wallweb.vpn.DiagLog
import app.wallweb.vpn.HttpBody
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
) {
    val bytesUp = AtomicLong(0)    // client -> internet payload
    val bytesDown = AtomicLong(0)  // internet -> client payload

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
    ) { r -> Thread(r, name).apply { isDaemon = true } }

    private val tcpConnectPool = pool("tun2socks-tcp-connect", 96)
    private val dnsPool = pool("tun2socks-dns", 48)
    private val udpPool = pool("tun2socks-udp-open", 32)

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

    fun start() {
        if (!running.compareAndSet(false, true)) return
        Thread({
            try { tunReaderLoop() } catch (t: Throwable) { Log.w(TAG, "TUN reader died", t) }
        }, "tun2socks-tun").apply { isDaemon = true }.start()
        Thread({
            try { sweepLoop() } catch (t: Throwable) { Log.w(TAG, "sweep died", t) }
        }, "tun2socks-sweep").apply { isDaemon = true }.start()
    }

    fun stop() {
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
        udpPool.shutdownNow()
        // TUN fd itself is closed by the service, which unblocks the reader.
    }

    // ------------------------------------------------------------------ TUN

    private fun tunReaderLoop() {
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
                queuedBytes = 0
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
        val payloadLength = (totalLength - payloadStart).coerceAtLeast(0)
        val key = FlowKey(srcIp, srcPort, dstIp, dstPort)

        if (flags and FLAG_RST != 0) {
            tcpFlows[key]?.close()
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
                    } else break
                }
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
                if (flow.pendingBytes + data.size <= MAX_PENDING_BYTES) {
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
        val socket = try {
            if (directBypass(InetAddress.getByName(dstHost))) {
                Socket().apply {
                    connect(java.net.InetSocketAddress(dstHost, flow.key.dstPort), CONNECT_TIMEOUT_MS)
                    tcpNoDelay = true
                }
            } else {
                Socks5.connectTcp(proxyHost, proxyPort, dstHost, flow.key.dstPort, CONNECT_TIMEOUT_MS)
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
            flow.pendingWhileConnecting.clear()
            flow.pendingBytes = 0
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
                val data = flow.writeQueue.take()
                if (data === POISON) break
                synchronized(flow) {
                    flow.queuedBytes =
                        (flow.queuedBytes - data.size).coerceAtLeast(0)
                }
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
        val buffer = ByteArray(16384)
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
                    val usable = minOf(
                        flow.clientWindow, MAX_UNACKED_BYTES,
                    ) - synchronized(flow.unacked) {
                        flow.unackedBytes
                    }
                    if (usable <= 0) {
                        if (flow.closed) return
                        Thread.sleep(25)
                        if (flow.clientWindow <= 0) {
                            zeroWindowWaitedMs += 25
                            if (zeroWindowWaitedMs >= 1_000) {
                                zeroWindowWaitedMs = 0
                                val probe = buffer.copyOfRange(
                                    offset, offset + 1,
                                )
                                val probeSeq = flow.serverSeqNext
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
            if (dnsUdpPort != null) {
                // Tor mode: DNS via Tor DNSPort (resolves through Tor).
                safeExecute(dnsPool) { dnsViaTor(key, payload) }
            } else if (isPrivateOrLan(dstIp)) {
                // LAN/private resolver (router/NAS DNS): direct, like
                // other LAN traffic. Sending it through the tunnel
                // via DoH/remote resolver breaks local names and
                // leaks LAN queries to the exit (audit).
                safeExecute(dnsPool) { dnsDirect(key, payload) }
            } else {
                // DNS over TCP through SOCKS5: reliable even if UDP relay is weak.
                safeExecute(dnsPool) { dnsResolve(key, payload) }
            }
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
            if (payload.size > 1400 - 20 - 8) continue // cannot fragment; drop
            bytesDown.addAndGet(payload.size.toLong())
            writeTun(buildUdpPacket(flow.key, payload))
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
    // In-flight dedupe (core audit P1): identical concurrent
    // queries share one upstream resolution instead of each
    // burning a pool thread + full fallback chain.
    private val dnsInFlight = ConcurrentHashMap<
        String,
        java.util.concurrent.CompletableFuture<ByteArray?>,
        >()

    private fun dnsCacheKey(query: ByteArray): String? {
        if (query.size < 17) return null
        val labels = mutableListOf<String>()
        var i = 12
        while (i < query.size) {
            val len = query[i].toInt() and 0xFF
            if (len == 0) { i++; break }
            if (i + 1 + len > query.size) return null
            labels += String(query, i + 1, len, Charsets.US_ASCII).lowercase()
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

    private fun isPrivateOrLan(ip: Int): Boolean = try {
        val addr = InetAddress.getByName(ipToString(ip))
        addr.isSiteLocalAddress || addr.isLinkLocalAddress ||
            addr.isLoopbackAddress
    } catch (_: Throwable) {
        false
    }

    /** Direct UDP DNS to a LAN/private resolver, reply into the TUN. */
    private fun dnsDirect(key: FlowKey, query: ByteArray) {
        try {
            DatagramSocket().use { socket ->
                socket.soTimeout = 5_000
                socket.connect(
                    java.net.InetSocketAddress(ipToString(key.dstIp), 53)
                )
                socket.send(DatagramPacket(query, query.size))
                val buffer = ByteArray(65535)
                val packet = DatagramPacket(buffer, buffer.size)
                socket.receive(packet)
                val response = buffer.copyOfRange(0, packet.length)
                if (response.size < 12) return
                dnsOkCount.incrementAndGet()
                val fitted = fitDnsResponse(response)
                bytesDown.addAndGet(fitted.size.toLong())
                writeTun(buildUdpPacket(key, fitted))
            }
        } catch (e: Exception) {
            dnsFailCount.incrementAndGet()
            Log.d(TAG, "DNS direct to LAN resolver failed: ${e.message}")
        }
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
                val fitted = fitDnsResponse(response)
                bytesDown.addAndGet(fitted.size.toLong())
                writeTun(buildUdpPacket(key, fitted))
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
            return
        }
        dnsOkCount.incrementAndGet()
        if (loggedFirstDns.compareAndSet(false, true)) {
            DiagLog.log("TUN first DNS answer ok", "cache=${dnsCache.size}")
        }
        if (cacheKey != null && dnsCacheable(response)) {
            val ttlSec = dnsTtlSeconds(response)
            if (ttlSec > 0) {
                if (dnsCache.size > 512) dnsCache.clear()
                val now = System.currentTimeMillis()
                dnsCache[cacheKey] = DnsCacheEntry(
                    response.copyOf(),
                    now + ttlSec * 1000,
                    now,
                )
            }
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

    /** Sequential fallbacks inside one shared deadline:
     *  DoH ≤4 s, DNS-over-TCP ≤2.5 s, UDP ASSOCIATE the rest. */
    private fun dnsResolveUpstream(
        key: FlowKey, query: ByteArray, deadlineMs: Long,
    ): ByteArray? {
        fun remaining(): Long =
            deadlineMs - System.currentTimeMillis()
        if (remaining() > 300) {
            dnsViaDoh(
                query,
                minOf(4_000L, remaining()).toInt(),
            )?.let { return it }
        }
        if (remaining() > 300) {
            dnsOverTcpQuery(
                key, query,
                minOf(2_500L, remaining()).toInt(),
            )?.let { return it }
        }
        if (remaining() > 300) {
            return dnsViaUdpAssociate(
                key, query, remaining().toInt(),
            )
        }
        return null
    }

    /**
     * Fit a DNS response into the TUN MTU: oversize UDP packets with DF
     * are silently dropped by the kernel (EDNS answers >1400 vanish,
     * audit C3). Truncate with the TC bit so the resolver retries.
     */
    private fun fitDnsResponse(response: ByteArray): ByteArray {
        val maxPayload = 1400 - 20 - 8
        if (response.size <= maxPayload) return response
        val truncated = response.copyOf(maxPayload)
        if (truncated.size >= 4) {
            truncated[2] = (truncated[2].toInt() or 0x02).toByte() // TC
        }
        return truncated
    }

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
        if (body == null) {
            Log.d(TAG, "DNS via DoH failed")
        }
        return body
    }

    private fun dnsOverTcpQuery(
        key: FlowKey, query: ByteArray, timeoutMs: Int,
    ): ByteArray? {
        return try {
            val socket = Socks5.connectTcp(
                proxyHost, proxyPort, ipToString(key.dstIp), 53,
                timeoutMs.coerceAtLeast(300),
            )
            socket.use {
                it.soTimeout = timeoutMs.coerceAtLeast(300)
                val out = it.getOutputStream()
                out.write(byteArrayOf((query.size shr 8).toByte(), query.size.toByte()))
                out.write(query)
                out.flush()
                val input = it.getInputStream()
                val lenBytes = Socks5.readFully(input, 2)
                val responseLength = ((lenBytes[0].toInt() and 0xFF) shl 8) or (lenBytes[1].toInt() and 0xFF)
                if (responseLength <= 0 || responseLength > 65535) return null
                Socks5.readFully(input, responseLength)
            }
        } catch (e: Exception) {
            Log.d(TAG, "DNS-over-TCP failed: ${e.message}")
            null
        }
    }

    private fun dnsViaUdpAssociate(
        key: FlowKey, query: ByteArray, timeoutMs: Int,
    ): ByteArray? {
        return try {
            val association = Socks5.associateUdp(
                proxyHost, proxyPort,
                timeoutMs = timeoutMs.coerceAtLeast(300),
            )
            try {
                DatagramSocket().use { datagram ->
                    datagram.connect(association.relay)
                    datagram.soTimeout = timeoutMs.coerceAtLeast(300)
                    val header = ByteArray(10)
                    header[3] = 0x01
                    put32(header, 4, key.dstIp)
                    put16(header, 8, 53)
                    datagram.send(DatagramPacket(header + query, header.size + query.size))
                    val buffer = ByteArray(65535)
                    val packet = DatagramPacket(buffer, buffer.size)
                    datagram.receive(packet)
                    if (packet.length < 10) return null
                    val headerLen = when (buffer[3].toInt() and 0xFF) {
                        0x01 -> 10
                        0x03 -> 7 + (buffer[4].toInt() and 0xFF)
                        0x04 -> 22
                        else -> return null
                    }
                    if (packet.length < headerLen) return null
                    buffer.copyOfRange(headerLen, packet.length)
                }
            } finally {
                try { association.control.close() } catch (_: Exception) {}
            }
        } catch (e: Exception) {
            Log.d(TAG, "DNS via UDP associate failed: ${e.message}")
            null
        }
    }

    /** Forward one DNS query to Tor's DNSPort (UDP loopback) and reply. */
    private fun dnsViaTor(key: FlowKey, query: ByteArray) {
        val port = dnsUdpPort ?: return
        try {
            DatagramSocket().use { socket ->
                socket.soTimeout = 15_000
                socket.connect(java.net.InetSocketAddress("127.0.0.1", port))
                socket.send(DatagramPacket(query, query.size))
                val buffer = ByteArray(65535)
                val response = DatagramPacket(buffer, buffer.size)
                socket.receive(response)
                val payload = fitDnsResponse(
                    buffer.copyOfRange(0, response.length)
                )
                bytesDown.addAndGet(payload.size.toLong())
                writeTun(buildUdpPacket(key, payload))
            }
        } catch (e: Exception) {
            Log.d(TAG, "DNS via Tor failed: ${e.message}")
        }
    }

    private fun buildUdpPacket(key: FlowKey, payload: ByteArray): ByteArray {
        val total = 20 + 8 + payload.size
        val packet = ByteArray(total)
        writeIpHeader(packet, total, PROTO_UDP, key.dstIp, key.clientIp)
        put16(packet, 20, key.dstPort)
        put16(packet, 22, key.clientPort)
        put16(packet, 24, 8 + payload.size)
        put16(packet, 26, 0) // UDP checksum optional for IPv4
        payload.copyInto(packet, 28)
        return packet
    }

    // ---------------------------------------------------------------- misc

    private fun sweepLoop() {
        while (running.get()) {
            try {
                // 1 s cadence: this loop also drives RTO
                // retransmission (below), which a 15 s sweep
                // could not serve.
                Thread.sleep(1_000)
            } catch (_: InterruptedException) {
                break
            }
            val now = System.currentTimeMillis()
            tcpFlows.values.forEach { flow ->
                val idle = now - flow.lastActivityMs
                if ((flow.finSent && flow.finFromClient && idle > 5_000) || idle > TCP_IDLE_TIMEOUT_MS) {
                    flow.close()
                } else if (flow.established && !flow.closed) {
                    retransmitOldestIfDue(flow, now)
                }
            }
            udpFlows.values.forEach { flow ->
                if (now - flow.lastActivityMs > UDP_IDLE_TIMEOUT_MS) flow.close()
            }
        }
    }

    /**
     * RTO retransmission (audit): dup-ACK fast retransmit alone
     * never recovers a lost tail segment — no dup ACKs arrive, the
     * flow stalls until idle timeout. Resend the oldest unacked
     * segment when its RTO (exponential backoff per retry) expires.
     */
    private fun retransmitOldestIfDue(flow: TcpFlow, now: Long) {
        val oldest = synchronized(flow.unacked) {
            val seg = flow.unacked.firstOrNull() ?: return
            val rto = (RTO_MS shl seg.retries.coerceAtMost(3))
                .coerceAtMost(RTO_MAX_MS)
            if (now - seg.sentAtMs < rto) return
            seg.sentAtMs = now
            seg.retries++
            seg
        }
        sendTcp(
            flow, FLAG_PSH or FLAG_ACK, oldest.data,
            seqOverride = oldest.seq,
        )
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
