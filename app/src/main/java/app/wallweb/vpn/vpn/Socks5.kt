package app.wallweb.vpn.vpn

import java.io.EOFException
import java.io.InputStream
import java.net.InetSocketAddress
import java.net.Socket
import java.nio.channels.SocketChannel

/**
 * Minimal SOCKS5 client for talking to the local Aether core (127.0.0.1:1819,
 * no auth). TCP CONNECT + UDP ASSOCIATE only — everything the TUN forwarder
 * and the readiness probe need.
 */
object Socks5 {

    /** Open a TCP connection through the SOCKS5 proxy to [host]:[port]. Blocking. */
    fun connectTcp(
        proxyHost: String, proxyPort: Int,
        host: String, port: Int,
        timeoutMs: Int = 15_000,
    ): Socket {
        val socket = Socket()
        socket.tcpNoDelay = true
        // timeoutMs is the TOTAL budget (v0.7.5):
        // connect + every handshake read share one
        // deadline, soTimeout refreshed per read —
        // each phase used to get a fresh full timeout.
        val deadlineMs = System.currentTimeMillis() + timeoutMs
        socket.connect(InetSocketAddress(proxyHost, proxyPort), timeoutMs)
        socket.soTimeout = (deadlineMs - System.currentTimeMillis())
            .coerceAtLeast(1).toInt()
        try {
            handshake(
                socket, CMD_CONNECT, host, port, deadlineMs,
            )
        } catch (e: Exception) {
            try { socket.close() } catch (_: Exception) {}
            throw e
        }
        socket.soTimeout = 0
        return socket
    }

    /** Result of UDP ASSOCIATE: keep [control] open, send datagrams to [relay]. */
    class UdpAssociation(val control: Socket, val relay: InetSocketAddress)

    fun associateUdp(proxyHost: String, proxyPort: Int, timeoutMs: Int = 10_000): UdpAssociation {
        val socket = Socket()
        socket.tcpNoDelay = true
        val deadlineMs = System.currentTimeMillis() + timeoutMs
        socket.connect(InetSocketAddress(proxyHost, proxyPort), timeoutMs)
        socket.soTimeout = (deadlineMs - System.currentTimeMillis())
            .coerceAtLeast(1).toInt()
        try {
            val relay = handshake(
                socket, CMD_UDP_ASSOCIATE, "0.0.0.0", 0,
                deadlineMs,
            ) ?: throw IllegalStateException(
                "SOCKS5 relay bound is not an IP literal",
            )
            socket.soTimeout = 0
            // Relay must be loopback (cores audit PART A):
            // a non-loopback bound address (stale/malicious
            // process holding the SOCKS port, buggy core)
            // would receive raw UDP payloads direct,
            // outside the tunnel. 0.0.0.0 means proxy host.
            val relayAddress = relay.address
                ?: throw IllegalStateException(
                    "SOCKS5 relay unresolved",
                )
            val addr = when {
                relayAddress.isAnyLocalAddress ->
                    InetSocketAddress(proxyHost, relay.port)
                relayAddress.isLoopbackAddress -> relay
                else -> throw IllegalStateException(
                    "SOCKS5 relay not loopback: $relayAddress",
                )
            }
            return UdpAssociation(socket, addr)
        } catch (e: Exception) {
            try { socket.close() } catch (_: Exception) {}
            throw e
        }
    }

    private const val CMD_CONNECT = 0x01
    private const val CMD_UDP_ASSOCIATE = 0x03

    /** Bound address from the reply, or null when the
     *  core answered with a domain bound-address (legal
     *  for CONNECT, where it is ignored; never usable as
     *  a UDP relay). IP literals are built from bytes —
     *  no system-resolver lookup ever happens here. */
    private fun handshake(
        socket: Socket,
        cmd: Int, host: String, port: Int,
        deadlineMs: Long,
    ): InetSocketAddress? {
        val input = socket.getInputStream()
        val output = socket.getOutputStream()
        fun read(count: Int): ByteArray =
            readFully(socket, input, count, deadlineMs)
        // Greeting: version 5, one method: no-auth.
        output.write(byteArrayOf(0x05, 0x01, 0x00))
        output.flush()
        val greeting = read(2)
        if (greeting[0] != 0x05.toByte() || greeting[1] != 0x00.toByte()) {
            throw IllegalStateException("SOCKS5 greeting rejected")
        }

        val request = mutableListOf<Byte>(0x05, cmd.toByte(), 0x00)
        val ipv4 = parseIpv4(host)
        // IPv6 literal (cores audit PART A): was sent as a
        // domain name, so the core resolved "::1"-style
        // strings through tunnel DNS instead of dialing
        // the literal. ':' only appears in literals here.
        val ipv6 = if (ipv4 == null && ':' in host) {
            try {
                java.net.InetAddress.getByName(host).address
                    .takeIf { it.size == 16 }
            } catch (_: Throwable) {
                null
            }
        } else {
            null
        }
        if (ipv4 != null) {
            request.add(0x01)
            ipv4.forEach { request.add(it) }
        } else if (ipv6 != null) {
            request.add(0x04)
            ipv6.forEach { request.add(it) }
        } else {
            val name = host.toByteArray(Charsets.UTF_8)
            require(name.size <= 255) { "hostname too long" }
            request.add(0x03)
            request.add(name.size.toByte())
            name.forEach { request.add(it) }
        }
        request.add((port shr 8).toByte())
        request.add(port.toByte())
        output.write(request.toByteArray())
        output.flush()

        val head = read(4)
        if (head[0] != 0x05.toByte()) throw IllegalStateException("bad SOCKS5 reply version")
        if (head[1] != 0x00.toByte()) {
            throw IllegalStateException("SOCKS5 request failed, code ${head[1].toInt() and 0xFF}")
        }
        val boundAddress: java.net.InetAddress? =
            when (head[3].toInt() and 0xFF) {
                0x01 -> java.net.InetAddress.getByAddress(read(4))
                0x03 -> {
                    val len = read(1)[0].toInt() and 0xFF
                    read(len) // domain bound: discard, never resolve
                    null
                }
                0x04 -> java.net.InetAddress.getByAddress(read(16))
                else -> throw IllegalStateException(
                    "bad SOCKS5 address type",
                )
            }
        val portBytes = read(2)
        val boundPort = ((portBytes[0].toInt() and 0xFF) shl 8) or (portBytes[1].toInt() and 0xFF)
        return boundAddress?.let {
            InetSocketAddress(it, boundPort)
        }
    }

    fun parseIpv4(host: String): ByteArray? {
        val parts = host.split(".")
        if (parts.size != 4) return null
        val bytes = ByteArray(4)
        for (i in 0..3) {
            // Strict octets (v0.7.5): digits only, no
            // sign, no leading zero (octal ambiguity)
            // — "+1.2.3.4" / "01.2.3.4" are hostnames
            // to the proxy, never a literal we invent.
            val part = parts[i]
            if (part.length !in 1..3 ||
                !part.all { it.isDigit() } ||
                (part.length > 1 && part[0] == '0')
            ) {
                return null
            }
            val value = part.toInt()
            if (value !in 0..255) return null
            bytes[i] = value.toByte()
        }
        return bytes
    }

    fun readFully(input: InputStream, count: Int): ByteArray =
        readFully(null, input, count, Long.MAX_VALUE)

    /** [deadlineMs]-bounded read: soTimeout refreshed
     *  per chunk to what remains (v0.7.5). */
    fun readFully(
        socket: Socket?,
        input: InputStream,
        count: Int,
        deadlineMs: Long,
    ): ByteArray {
        val buffer = ByteArray(count)
        var offset = 0
        while (offset < count) {
            if (socket != null && deadlineMs != Long.MAX_VALUE) {
                val remaining = deadlineMs -
                    System.currentTimeMillis()
                if (remaining <= 0) {
                    throw java.net.SocketTimeoutException(
                        "SOCKS5 handshake deadline",
                    )
                }
                socket.soTimeout = remaining
                    .coerceAtMost(Int.MAX_VALUE.toLong())
                    .toInt()
            }
            val read = input.read(buffer, offset, count - offset)
            if (read < 0) throw EOFException("unexpected end of SOCKS5 stream")
            offset += read
        }
        return buffer
    }

    /** Wrap a connected blocking [Socket] as a channel is not possible; helper for callers. */
    fun channelOf(socket: Socket): SocketChannel? = socket.channel
}
