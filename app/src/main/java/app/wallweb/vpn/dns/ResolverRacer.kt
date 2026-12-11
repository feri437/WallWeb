package app.wallweb.vpn.dns

import android.util.Log
import java.io.ByteArrayOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.URL
import java.util.concurrent.Callable
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLParameters
import kotlin.random.Random

/**
 * Resolver racer for bootstrap / DNS-only mode.
 *
 * Order (research: DoQ reportedly uncensored in Iran, DoH3 works, most DoH
 * passes when SNI is dropped): DoQ → DoH3 → DoH without SNI → DoH → plain
 * DNS. DoQ/DoH3 need a QUIC stack and land in phase 3; the racer interface
 * already orders them first so they slot in without API changes. Today the
 * race runs DoH-no-SNI, DoH, and plain DNS in parallel, first valid answer
 * wins.
 */
object ResolverRacer {

    private const val TAG = "ResolverRacer"

    enum class Transport { DOQ, DOH3, DOH_NO_SNI, DOH, PLAIN }

    data class Result(val transport: Transport, val response: ByteArray, val latencyMs: Long)

    /** Well-known encrypted resolvers (public, verified addresses). */
    private data class DohEndpoint(val ip: String, val host: String, val path: String = "/dns-query")

    private val dohEndpoints = listOf(
        DohEndpoint("1.1.1.1", "cloudflare-dns.com"),
        DohEndpoint("8.8.8.8", "dns.google"),
        DohEndpoint("94.140.14.14", "dns.adguard-dns.com"),
    )

    private val plainServers = listOf("1.1.1.1", "8.8.8.8", "9.9.9.9")

    /**
     * Resolve [hostname] A record, racing transports. Returns raw DNS
     * response of the winner, or null if all fail. Blocking — IO dispatcher.
     */
    fun resolve(hostname: String, timeoutMs: Long = 5_000): Result? {
        val query = buildQuery(hostname)
        val tasks = mutableListOf<Callable<Result?>>()
        // Phase 3: DOQ and DOH3 tasks go here, ahead of DoH.
        for (endpoint in dohEndpoints) {
            tasks.add(Callable { dohQuery(endpoint, query, sendSni = false) })
        }
        for (endpoint in dohEndpoints) {
            tasks.add(Callable { dohQuery(endpoint, query, sendSni = true) })
        }
        for (server in plainServers) {
            tasks.add(Callable { plainQuery(server, query) })
        }
        val pool = Executors.newFixedThreadPool(tasks.size)
        return try {
            val futures = tasks.map { pool.submit(it) }
            val deadline = System.currentTimeMillis() + timeoutMs
            var winner: Result? = null
            while (winner == null && System.currentTimeMillis() < deadline) {
                for (future in futures) {
                    if (future.isDone) {
                        val result = runCatching { future.get() }.getOrNull()
                        if (result != null) {
                            winner = result
                            break
                        }
                    }
                }
                if (winner == null) Thread.sleep(20)
            }
            futures.forEach { it.cancel(true) }
            winner?.also {
                Log.i(TAG, "resolver winner ${it.transport} ${it.latencyMs}ms for $hostname")
            }
        } finally {
            pool.shutdownNow()
        }
    }

    /**
     * Resolve A records via the racer (DoH-no-SNI first), bypassing the
     * system resolver. Field log 2026-12-11: Iran DNS answered
     * www.vpngate.net with a filtered 10.x address, killing the VPN
     * Gate feed. Returns public IPv4 addresses only — private/reserved
     * answers (the filtering signature) are dropped. Blocking — IO.
     */
    fun resolveA(hostname: String, timeoutMs: Long = 6_000): List<String> {
        val result = resolve(hostname, timeoutMs) ?: return emptyList()
        return parseARecords(result.response).filter { isPublicIpv4(it) }
    }

    /** Parse A records out of a raw DNS response. */
    fun parseARecords(response: ByteArray): List<String> {
        val out = mutableListOf<String>()
        try {
            if (response.size < 12) return out
            fun u16(off: Int) =
                ((response[off].toInt() and 0xFF) shl 8) or
                    (response[off + 1].toInt() and 0xFF)
            val qd = u16(4)
            val an = u16(6)
            var off = 12
            fun skipName(start: Int): Int {
                var i = start
                while (i < response.size) {
                    val len = response[i].toInt() and 0xFF
                    if (len == 0) return i + 1
                    if (len and 0xC0 == 0xC0) return i + 2 // compression pointer
                    i += len + 1
                }
                return i
            }
            repeat(qd) {
                off = skipName(off) + 4 // QTYPE + QCLASS
            }
            repeat(an) {
                if (off >= response.size) return out
                off = skipName(off)
                if (off + 10 > response.size) return out
                val type = u16(off)
                val rdlen = u16(off + 8)
                val rdata = off + 10
                if (type == 1 && rdlen == 4 && rdata + 4 <= response.size) {
                    out += (0..3).joinToString(".") {
                        (response[rdata + it].toInt() and 0xFF).toString()
                    }
                }
                off = rdata + rdlen
            }
        } catch (_: Throwable) {
        }
        return out
    }

    /** True for routable public IPv4 (not private/reserved/filter sink). */
    fun isPublicIpv4(ip: String): Boolean {
        val parts = ip.split(".").mapNotNull { it.toIntOrNull() }
        if (parts.size != 4 || parts.any { it !in 0..255 }) return false
        val (a, b) = parts[0] to parts[1]
        return when {
            a == 0 || a == 10 || a == 127 -> false
            a == 172 && b in 16..31 -> false
            a == 192 && b == 168 -> false
            a == 169 && b == 254 -> false
            a == 100 && b in 64..127 -> false // CGNAT / filter sink
            a >= 224 -> false
            else -> true
        }
    }

    private fun dohQuery(endpoint: DohEndpoint, query: ByteArray, sendSni: Boolean): Result? {
        val started = System.currentTimeMillis()
        return try {
            // Connect by IP; Host header carries the name. Dropping SNI
            // avoids DPI filtering on the resolver hostname.
            val url = URL("https://${endpoint.ip}${endpoint.path}")
            val conn = url.openConnection() as HttpsURLConnection
            conn.connectTimeout = 4_000
            conn.readTimeout = 4_000
            conn.requestMethod = "POST"
            conn.doOutput = true
            conn.setRequestProperty("Content-Type", "application/dns-message")
            conn.setRequestProperty("Accept", "application/dns-message")
            conn.setRequestProperty("Host", endpoint.host)
            // Android HttpsURLConnection lacks setSSLParameters; wrap the
            // socket factory to control SNI on created sockets.
            val defaultFactory = javax.net.ssl.SSLSocketFactory.getDefault()
                as javax.net.ssl.SSLSocketFactory
            conn.sslSocketFactory = object : javax.net.ssl.SSLSocketFactory() {
                override fun getDefaultCipherSuites() = defaultFactory.defaultCipherSuites
                override fun getSupportedCipherSuites() = defaultFactory.supportedCipherSuites
                override fun createSocket(s: java.net.Socket, host: String, port: Int, autoClose: Boolean): java.net.Socket {
                    val socket = defaultFactory.createSocket(s, host, port, autoClose)
                        as javax.net.ssl.SSLSocket
                    socket.sslParameters = SSLParameters().apply {
                        serverNames = if (sendSni) listOf(SNIHostName(endpoint.host)) else emptyList()
                    }
                    return socket
                }
                override fun createSocket(host: String, port: Int) =
                    defaultFactory.createSocket(host, port)
                override fun createSocket(host: String, port: Int, localHost: java.net.InetAddress, localPort: Int) =
                    defaultFactory.createSocket(host, port, localHost, localPort)
                override fun createSocket(address: java.net.InetAddress, port: Int) =
                    defaultFactory.createSocket(address, port)
                override fun createSocket(address: java.net.InetAddress, port: Int, localAddress: java.net.InetAddress, localPort: Int) =
                    defaultFactory.createSocket(address, port, localAddress, localPort)
            }
            // Certificate is issued for the hostname, not the IP.
            conn.hostnameVerifier = javax.net.ssl.HostnameVerifier { _, session ->
                javax.net.ssl.HttpsURLConnection.getDefaultHostnameVerifier()
                    .verify(endpoint.host, session)
            }
            conn.outputStream.use { it.write(query) }
            if (conn.responseCode != 200) return null
            val response = conn.inputStream.use { it.readBytes() }
            if (response.size < 12) return null
            Result(
                if (sendSni) Transport.DOH else Transport.DOH_NO_SNI,
                response,
                System.currentTimeMillis() - started,
            )
        } catch (e: Exception) {
            Log.d(TAG, "DoH ${endpoint.host} sni=$sendSni failed: ${e.message}")
            null
        }
    }

    private fun plainQuery(serverIp: String, query: ByteArray): Result? {
        val started = System.currentTimeMillis()
        return try {
            DatagramSocket().use { socket ->
                socket.soTimeout = 3_000
                val address = InetAddress.getByName(serverIp)
                socket.send(DatagramPacket(query, query.size, address, 53))
                val buffer = ByteArray(2048)
                val packet = DatagramPacket(buffer, buffer.size)
                socket.receive(packet)
                Result(
                    Transport.PLAIN,
                    buffer.copyOf(packet.length),
                    System.currentTimeMillis() - started,
                )
            }
        } catch (e: Exception) {
            null
        }
    }

    private fun buildQuery(hostname: String): ByteArray {
        val out = ByteArrayOutputStream()
        val id = Random.nextInt(0x10000)
        out.write(id shr 8); out.write(id and 0xFF)
        out.write(0x01); out.write(0x00) // RD
        out.write(0); out.write(1)       // QDCOUNT
        out.write(0); out.write(0)       // ANCOUNT
        out.write(0); out.write(0)       // NSCOUNT
        out.write(0); out.write(0)       // ARCOUNT
        for (label in hostname.split(".")) {
            out.write(label.length)
            out.write(label.toByteArray(Charsets.US_ASCII))
        }
        out.write(0)
        out.write(0); out.write(1) // A
        out.write(0); out.write(1) // IN
        return out.toByteArray()
    }
}
