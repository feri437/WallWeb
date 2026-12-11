package app.wallweb.vpn.vpn

import android.os.ParcelFileDescriptor
import android.util.Log
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.Socket
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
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
) {
    val bytesUp = AtomicLong(0)    // client -> internet payload
    val bytesDown = AtomicLong(0)  // internet -> client payload

    private val running = AtomicBoolean(false)
    private val tunIn = FileInputStream(tunFd.fileDescriptor)
    private val tunOut = FileOutputStream(tunFd.fileDescriptor)
    private val tunWriteLock = Any()
    private val ipId = AtomicInteger(Random.nextInt(0x10000))
    // Bounded: an unbounded cached pool + DNS/TCP flood after TUN-up can
    // spawn threads until pthread_create fails and the process dies.
    private val executor = ThreadPoolExecutor(
        8, 64, 30, TimeUnit.SECONDS, ArrayBlockingQueue(256),
    ) { r -> Thread(r, "tun2socks-worker").apply { isDaemon = true } }

    /** Run [task] on the pool; rejection/failure drops the packet, never crashes. */
    private fun safeExecute(task: () -> Unit) {
        try {
            executor.execute {
                try {
                    task()
                } catch (t: Throwable) {
                    Log.w(TAG, "worker task failed", t)
                }
            }
        } catch (t: Throwable) {
            Log.w(TAG, "worker pool rejected task", t)
        }
    }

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
        tcpFlows.values.forEach { it.close() }
        udpFlows.values.forEach { it.close() }
        tcpFlows.clear()
        udpFlows.clear()
        executor.shutdownNow()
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
        if (version != 4) return // IPv6 not routed; drop anything else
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
        synchronized(tunWriteLock) {
            try {
                tunOut.write(packet)
            } catch (e: Exception) {
                if (running.get()) Log.w(TAG, "TUN write failed", e)
            }
        }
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
        val pendingWhileConnecting = mutableListOf<ByteArray>()
        var pendingBytes = 0

        fun close() {
            if (closed) return
            closed = true
            tcpFlows.remove(key, this)
            try { socket?.close() } catch (_: Exception) {}
            writeQueue.offer(POISON)
        }
    }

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
                if (flow.established) sendTcp(flow, FLAG_SYN or FLAG_ACK, null, withMss = true, seqOverride = flow.serverSeqNext - 1)
                return
            }
            if (tcpFlows.size >= MAX_TCP_FLOWS) {
                sendRst(srcIp, srcPort, dstIp, dstPort, seq + 1)
                return
            }
            flow = TcpFlow(key)
            flow.clientSeqNext = seq + 1
            flow.serverSeqNext = Random.nextInt()
            tcpFlows[key] = flow
            val newFlow = flow
            safeExecute { connectTcpFlow(newFlow) }
            return
        }

        if (flow == null) {
            // Stray packet for unknown flow: reset so the app retries cleanly.
            if (!isSyn) sendRst(srcIp, srcPort, dstIp, dstPort, seq + payloadLength)
            return
        }
        flow.lastActivityMs = System.currentTimeMillis()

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

    private fun enqueueToSocket(flow: TcpFlow, data: ByteArray) {
        bytesUp.addAndGet(data.size.toLong())
        synchronized(flow) {
            if (!flow.established) {
                if (flow.pendingBytes + data.size <= MAX_PENDING_BYTES) {
                    flow.pendingWhileConnecting.add(data)
                    flow.pendingBytes += data.size
                }
                return
            }
        }
        flow.writeQueue.offer(data)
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
            Log.d(TAG, "TCP connect via SOCKS failed $dstHost:${flow.key.dstPort}: ${e.message}")
            sendRst(flow.key.clientIp, flow.key.clientPort, flow.key.dstIp, flow.key.dstPort, flow.clientSeqNext)
            flow.close()
            return
        }
        if (flow.closed || !running.get()) {
            try { socket.close() } catch (_: Exception) {}
            return
        }
        flow.socket = socket
        synchronized(flow) {
            flow.established = true
            flow.pendingWhileConnecting.forEach { flow.writeQueue.offer(it) }
            flow.pendingWhileConnecting.clear()
            flow.pendingBytes = 0
        }
        // SYN-ACK consumes one sequence number.
        sendTcp(flow, FLAG_SYN or FLAG_ACK, null, withMss = true)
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
                out.write(data)
                out.flush()
                flow.lastActivityMs = System.currentTimeMillis()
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
                while (offset < read) {
                    val chunk = minOf(MSS, read - offset)
                    val data = buffer.copyOfRange(offset, offset + chunk)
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

    private fun sendTcp(
        flow: TcpFlow, flags: Int, payload: ByteArray?,
        withMss: Boolean = false, seqOverride: Int? = null,
    ) {
        val packet = buildTcpPacket(
            srcIp = flow.key.dstIp, srcPort = flow.key.dstPort,
            dstIp = flow.key.clientIp, dstPort = flow.key.clientPort,
            seq = seqOverride ?: flow.serverSeqNext,
            ack = flow.clientSeqNext,
            flags = flags, payload = payload, withMss = withMss,
        )
        writeTun(packet)
    }

    private fun buildTcpPacket(
        srcIp: Int, srcPort: Int, dstIp: Int, dstPort: Int,
        seq: Int, ack: Int, flags: Int, payload: ByteArray?, withMss: Boolean,
    ): ByteArray {
        val tcpHeaderLen = if (withMss) 24 else 20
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
        put16(packet, t + 14, 65535) // window
        if (withMss) {
            packet[t + 20] = 2 // MSS option
            packet[t + 21] = 4
            put16(packet, t + 22, MSS)
        }
        if (payload != null) payload.copyInto(packet, t + tcpHeaderLen)
        put16(packet, t + 16, transportChecksum(packet, srcIp, dstIp, PROTO_TCP, t, tcpHeaderLen + payloadLen))
        return packet
    }

    // ------------------------------------------------------------------ UDP

    private inner class UdpFlow(val key: FlowKey) {
        @Volatile var closed = false
        var association: Socks5.UdpAssociation? = null
        var direct = false
        var datagram: DatagramSocket? = null
        var lastActivityMs = System.currentTimeMillis()

        fun close() {
            if (closed) return
            closed = true
            udpFlows.remove(key, this)
            try { datagram?.close() } catch (_: Exception) {}
            try { association?.control?.close() } catch (_: Exception) {}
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
                safeExecute { dnsViaTor(key, payload) }
            } else {
                // DNS over TCP through SOCKS5: reliable even if UDP relay is weak.
                safeExecute { dnsOverTcp(key, payload) }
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
            safeExecute { openUdpFlow(newFlow, payload) }
            return
        }
        flow.lastActivityMs = System.currentTimeMillis()
        sendUdp(flow, payload)
    }

    private fun openUdpFlow(flow: UdpFlow, firstPayload: ByteArray) {
        try {
            val dstHost = ipToString(flow.key.dstIp)
            if (directBypass(InetAddress.getByName(dstHost))) {
                flow.direct = true
                val datagram = DatagramSocket()
                datagram.connect(java.net.InetSocketAddress(dstHost, flow.key.dstPort))
                datagram.soTimeout = UDP_IDLE_TIMEOUT_MS
                flow.datagram = datagram
                if (flow.closed || !running.get()) {
                    flow.close()
                    return
                }
                sendUdp(flow, firstPayload)
                Thread({
                    try { udpReaderLoop(flow, datagram) } catch (t: Throwable) { Log.w(TAG, "UDP reader died", t) }
                }, "tun2socks-udp-r").apply { isDaemon = true }.start()
                return
            }
            val association = Socks5.associateUdp(proxyHost, proxyPort)
            val datagram = DatagramSocket()
            datagram.connect(association.relay)
            datagram.soTimeout = UDP_IDLE_TIMEOUT_MS
            flow.association = association
            flow.datagram = datagram
            if (flow.closed || !running.get()) {
                flow.close()
                return
            }
            sendUdp(flow, firstPayload)
            Thread({
                try { udpReaderLoop(flow, datagram) } catch (t: Throwable) { Log.w(TAG, "UDP reader died", t) }
            }, "tun2socks-udp-r").apply { isDaemon = true }.start()
        } catch (e: Exception) {
            Log.d(TAG, "UDP associate failed: ${e.message}")
            flow.close()
        }
    }

    private fun sendUdp(flow: UdpFlow, payload: ByteArray) {
        val datagram = flow.datagram ?: return // still associating; drop (UDP semantics)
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
            writeTun(buildUdpPacket(flow.key, payload))
        }
        flow.close()
    }

    private fun dnsOverTcp(key: FlowKey, query: ByteArray) {
        try {
            val socket = Socks5.connectTcp(proxyHost, proxyPort, ipToString(key.dstIp), 53, CONNECT_TIMEOUT_MS)
            socket.use {
                it.soTimeout = 10_000
                val out = it.getOutputStream()
                out.write(byteArrayOf((query.size shr 8).toByte(), query.size.toByte()))
                out.write(query)
                out.flush()
                val input = it.getInputStream()
                val lenBytes = Socks5.readFully(input, 2)
                val responseLength = ((lenBytes[0].toInt() and 0xFF) shl 8) or (lenBytes[1].toInt() and 0xFF)
                if (responseLength <= 0 || responseLength > 65535) return
                val response = Socks5.readFully(input, responseLength)
                bytesDown.addAndGet(response.size.toLong())
                writeTun(buildUdpPacket(key, response))
            }
        } catch (e: Exception) {
            Log.d(TAG, "DNS-over-TCP failed: ${e.message}")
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
                val payload = buffer.copyOfRange(0, response.length)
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
                Thread.sleep(15_000)
            } catch (_: InterruptedException) {
                break
            }
            val now = System.currentTimeMillis()
            tcpFlows.values.forEach { flow ->
                val idle = now - flow.lastActivityMs
                if ((flow.finSent && flow.finFromClient && idle > 5_000) || idle > TCP_IDLE_TIMEOUT_MS) {
                    flow.close()
                }
            }
            udpFlows.values.forEach { flow ->
                if (now - flow.lastActivityMs > UDP_IDLE_TIMEOUT_MS) flow.close()
            }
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
        private const val MAX_TCP_FLOWS = 96
        private const val MAX_UDP_FLOWS = 64
        private const val MAX_PENDING_BYTES = 256 * 1024
        private const val CONNECT_TIMEOUT_MS = 20_000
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
