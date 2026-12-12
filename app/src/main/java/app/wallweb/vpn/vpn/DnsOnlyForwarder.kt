package app.wallweb.vpn.vpn

import android.os.ParcelFileDescriptor
import android.util.Log
import app.wallweb.vpn.HttpBody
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

    fun start() {
        if (!running.compareAndSet(false, true)) return
        Thread({
            try { readerLoop() } catch (t: Throwable) { Log.w(TAG, "DNS reader died", t) }
        }, "dns-only-tun").apply { isDaemon = true }.start()
    }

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
            if (response == null || !validResponse(query, response)) {
                return false
            }
            val rcode = response[3].toInt() and 0x0F
            val answers = ((response[6].toInt() and 0xFF) shl 8) or
                (response[7].toInt() and 0xFF)
            return rcode == 0 && answers > 0
        }
        return valid(queryViaDoh(query)) ||
            valid(queryResolver(resolverPrimary, query)) ||
            valid(queryResolver(resolverSecondary, query))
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
                }
            }
            6 -> {
                // TCP DNS is rare in DNS-only mode; drop (clients retry UDP).
                Log.d(TAG, "dropping TCP packet in DNS-only mode")
            }
            else -> Unit
        }
    }

    private fun forwardUdp(clientIp: Int, clientPort: Int, queriedIp: Int, query: ByteArray) {
        // Answer from the exact IP the client queried (primary or secondary).
        val resolver = Tun2Socks.ipToString(queriedIp)
        val response = queryViaDoh(query) ?: queryResolver(resolver, query)
            ?: queryResolver(
                if (resolver == resolverPrimary) resolverSecondary else resolverPrimary, query
            )
            ?: return
        writeTun(buildUdpReply(clientIp, clientPort, queriedIp, response))
    }

    private fun queryViaDoh(query: ByteArray): ByteArray? {
        val url = dohUrl ?: return null
        return try {
            val conn = java.net.URL(url).openConnection()
                as java.net.HttpURLConnection
            conn.requestMethod = "POST"
            conn.connectTimeout = 4_000
            conn.readTimeout = 4_000
            conn.doOutput = true
            conn.setRequestProperty("Content-Type", "application/dns-message")
            conn.setRequestProperty("Accept", "application/dns-message")
            // One 4 s total deadline (v0.7.6): watchdog
            // covers POST write+headers+body.
            val deadlineMs =
                System.currentTimeMillis() + 4_000
            val body = HttpBody.withDeadline(
                conn, deadlineMs,
            ) {
                conn.outputStream.use { it.write(query) }
                if (conn.responseCode != 200) {
                    null
                } else {
                    HttpBody.read(
                        conn, deadlineMs, 65_536,
                    ).takeIf { it.complete }?.bytes
                }
            }
            conn.disconnect()
            if (body == null) return null
            body.takeIf { validResponse(query, it) }
        } catch (e: Exception) {
            Log.d(TAG, "DoH DNS failed: ${e.message}")
            null
        }
    }

    /** Response must echo txid + question, be a response, and
     *  carry no Iranian filter-sink (10.10.34.0/24) A answer
     *  (v0.7.7: the old txid+QR check accepted sink answers,
     *  so probe() claimed CONNECTED on a hijacked resolver).
     *  Electro/Shecan public proxy IPs are unaffected. */
    private fun validResponse(query: ByteArray, response: ByteArray): Boolean =
        DnsResponseCheck.isValid(query, response)

    private fun queryResolver(resolver: String, query: ByteArray): ByteArray? {
        // UDP first, DNS-over-TCP fallback for truncated/blocked UDP.
        try {
            DatagramSocket().use { socket ->
                socket.soTimeout = 3_000
                val address = InetAddress.getByName(resolver)
                socket.send(DatagramPacket(query, query.size, address, 53))
                val buffer = ByteArray(4096)
                val packet = DatagramPacket(buffer, buffer.size)
                // connect() so only the resolver's replies are accepted.
                socket.connect(address, 53)
                socket.receive(packet)
                val response = buffer.copyOf(packet.length)
                val valid = response.takeIf {
                    validResponse(query, it)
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
        return try {
            Socket().use { socket ->
                socket.connect(java.net.InetSocketAddress(resolver, 53), 3_000)
                socket.soTimeout = 3_000
                val out = socket.getOutputStream()
                out.write(byteArrayOf((query.size shr 8).toByte(), query.size.toByte()))
                out.write(query)
                out.flush()
                val input = socket.getInputStream()
                val lenBytes = Socks5.readFully(input, 2)
                val len = ((lenBytes[0].toInt() and 0xFF) shl 8) or (lenBytes[1].toInt() and 0xFF)
                if (len <= 0 || len > 65535) null
                else Socks5.readFully(input, len).takeIf { validResponse(query, it) }
            }
        } catch (e: Exception) {
            Log.d(TAG, "TCP DNS to $resolver failed: ${e.message}")
            null
        }
    }

    private fun buildUdpReply(clientIp: Int, clientPort: Int, serverIp: Int, payload: ByteArray): ByteArray {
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
