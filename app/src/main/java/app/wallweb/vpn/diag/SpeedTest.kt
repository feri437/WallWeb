package app.wallweb.vpn.diag

import app.wallweb.vpn.Config
import app.wallweb.vpn.ConnectionState
import app.wallweb.vpn.HttpBody
import app.wallweb.vpn.R
import app.wallweb.vpn.VpnState
import app.wallweb.vpn.vpn.TunnelProber
import java.net.HttpURLConnection
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.URL

/**
 * Which local SOCKS5 port carries the LIVE tunnel, if any.
 *
 * Our own package is excluded from the TUN on the SOCKS
 * routes, so a plain fetch from this process is DIRECT
 * traffic. Anything that claims to measure the tunnel
 * (speed, exit IP) must therefore go through the core's
 * local SOCKS port — never direct-fetch and label it
 * tunnel traffic. Routes that own their TUN
 * (OpenVPN/SSTP/SoftEther/VPNBook-OpenVPN) expose no
 * SOCKS port, and DNS-only mode has no tunnel at all:
 * both report unavailable instead of guessing.
 *
 * The method->port map mirrors the connected-route probe
 * in [Diagnostics], except an unknown/absent method is
 * unavailable here rather than defaulting to the Aether
 * port: a stale core could still hold 1819 and its speed
 * would be some other route's, not the live one's.
 */
object TunnelSocks {

    enum class Unavailable {
        NOT_CONNECTED, DNS_ONLY, OWN_TUN, UNKNOWN_METHOD,
    }

    sealed interface Endpoint {
        data class Socks(val port: Int) : Endpoint
        data class None(val reason: Unavailable) : Endpoint
    }

    /** SOCKS port of the live route, or why there is none. */
    fun liveEndpoint(): Endpoint {
        if (VpnState.state.value !=
            ConnectionState.CONNECTED
        ) {
            return Endpoint.None(Unavailable.NOT_CONNECTED)
        }
        val info = VpnState.info.value
        if (info.dnsOnly) {
            return Endpoint.None(Unavailable.DNS_ONLY)
        }
        val port = when (info.methodNameRes) {
            R.string.method_tor -> Config.TOR_SOCKS_PORT
            R.string.method_byedpi -> Config.BYEDPI_SOCKS_PORT
            R.string.method_xray,
            R.string.method_config_chain,
            R.string.method_config_direct,
            R.string.method_vpnbook_outline ->
                Config.XRAY_SOCKS_PORT
            // Shared WARP SOCKS port 1819: Aether carriers
            // plus the AmneziaWG-core routes (stealth WARP,
            // endpoint scan, WARP-in-WARP, VPNBook WG).
            R.string.method_masque_h3,
            R.string.method_masque_h2,
            R.string.method_masque_foreign,
            R.string.method_wg,
            R.string.method_amneziawg,
            R.string.method_mim,
            R.string.method_gool,
            R.string.method_gool_classic,
            R.string.method_vpnbook_wg,
            R.string.method_warp_scan,
            R.string.method_warp2 -> Config.AETHER_SOCKS_PORT
            R.string.method_openvpn,
            R.string.method_vpnbook,
            R.string.method_sstp,
            R.string.method_softether ->
                return Endpoint.None(Unavailable.OWN_TUN)
            else ->
                return Endpoint.None(
                    Unavailable.UNKNOWN_METHOD,
                )
        }
        return Endpoint.Socks(port)
    }
}

/**
 * Bounded download speed test THROUGH the live tunnel:
 * one HTTPS download from Cloudflare's speed endpoint
 * via the route's local SOCKS port (same endpoint the
 * connect-time throughput sample uses).
 *
 * Bounds (data + battery): at most [MAX_BYTES] and
 * [MAX_MS]; stops early once the sample is big and long
 * enough to be stable ([EARLY_BYTES] over [EARLY_MS]),
 * so a fast tunnel does not burn the full cap. The rate
 * is timed from the first body byte, so connect/TLS
 * setup through a slow tunnel does not drag it down;
 * bytes + seconds are reported alongside so the sample
 * size is never hidden. Cancellable via [cancel], which
 * disconnects the socket under the blocked read.
 * Blocking — call on IO.
 */
class SpeedTestRunner {

    sealed interface Outcome {
        data class Done(
            val mbps: Double,
            val bytes: Long,
            val elapsedMs: Long,
            /** Fresh state ping, or a median measured
             *  through the same SOCKS port; null =
             *  unmeasured, shown as —. */
            val pingMs: Long?,
        ) : Outcome

        /** Endpoint unreachable / non-200 / no bytes:
         *  says nothing reliable about the tunnel. */
        data object Failed : Outcome

        data class Cancelled(val bytes: Long) : Outcome
    }

    @Volatile private var connection: HttpURLConnection? = null
    @Volatile private var cancelled = false

    fun cancel() {
        cancelled = true
        try {
            connection?.disconnect()
        } catch (_: Throwable) {
        }
    }

    fun run(
        port: Int,
        onProgress: (bytes: Long, mbps: Double) -> Unit,
    ): Outcome {
        cancelled = false
        // Ping first while the tunnel is idle: the fresh
        // state value when there is one, else one median
        // measure through the same port (same definition
        // as everywhere else). Never a TCP RTT.
        val pingMs = VpnState.info.value.pingMs
            ?: TunnelProber.measureRealDelayMs(
                port,
                System.currentTimeMillis() + PING_BUDGET_MS,
            )?.ms
        if (cancelled) return Outcome.Cancelled(0)

        val deadlineMs = System.currentTimeMillis() + MAX_MS
        var total = 0L
        var firstByteAtMs = 0L
        var conn: HttpURLConnection? = null
        return try {
            conn = URL(
                "https://speed.cloudflare.com/__down" +
                    "?bytes=$MAX_BYTES",
            ).openConnection(
                Proxy(
                    Proxy.Type.SOCKS,
                    InetSocketAddress("127.0.0.1", port),
                ),
            ) as HttpURLConnection
            connection = conn
            val c = conn
            c.connectTimeout = CONNECT_TIMEOUT_MS
            c.readTimeout = READ_TIMEOUT_MS
            c.setRequestProperty(
                "User-Agent", "WallWeb-Android",
            )
            // Watchdog cuts a trickle at the deadline;
            // partial bytes still measure it honestly.
            HttpBody.arm(c, deadlineMs).use {
                c.connect()
                if (c.responseCode != 200) {
                    return Outcome.Failed
                }
                c.inputStream.use { stream ->
                    val buffer = ByteArray(64 * 1024)
                    var lastProgressAtMs = 0L
                    while (!cancelled) {
                        val read = stream.read(buffer)
                        if (read < 0) break
                        val now = System.currentTimeMillis()
                        if (firstByteAtMs == 0L) {
                            firstByteAtMs = now
                        }
                        total += read
                        val elapsedMs = now - firstByteAtMs
                        if (now - lastProgressAtMs >= 250) {
                            lastProgressAtMs = now
                            onProgress(
                                total,
                                mbps(total, elapsedMs),
                            )
                        }
                        if (shouldStop(total, elapsedMs) ||
                            now >= deadlineMs
                        ) {
                            break
                        }
                    }
                }
            }
            when {
                cancelled -> Outcome.Cancelled(total)
                total == 0L || firstByteAtMs == 0L ->
                    Outcome.Failed
                else -> {
                    val elapsedMs = (
                        System.currentTimeMillis() -
                            firstByteAtMs
                        ).coerceAtLeast(1)
                    Outcome.Done(
                        mbps = mbps(total, elapsedMs),
                        bytes = total,
                        elapsedMs = elapsedMs,
                        pingMs = pingMs,
                    )
                }
            }
        } catch (_: Throwable) {
            if (cancelled) {
                Outcome.Cancelled(total)
            } else if (total > 0 && firstByteAtMs > 0 &&
                System.currentTimeMillis() >= deadlineMs
            ) {
                // Deadline watchdog cut a slow download:
                // the partial sample is the measurement.
                val elapsedMs = (
                    System.currentTimeMillis() - firstByteAtMs
                    ).coerceAtLeast(1)
                Outcome.Done(
                    mbps = mbps(total, elapsedMs),
                    bytes = total,
                    elapsedMs = elapsedMs,
                    pingMs = pingMs,
                )
            } else {
                Outcome.Failed
            }
        } finally {
            connection = null
            // Early stop / cancel must not keep downloading
            // in the background to fill the cap.
            try {
                conn?.disconnect()
            } catch (_: Throwable) {
            }
        }
    }

    companion object {
        const val MAX_BYTES: Long = 10_000_000
        const val MAX_MS: Long = 15_000
        const val EARLY_BYTES: Long = 1_048_576
        const val EARLY_MS: Long = 4_000
        private const val PING_BUDGET_MS: Long = 6_000
        private const val CONNECT_TIMEOUT_MS: Int = 10_000
        private const val READ_TIMEOUT_MS: Int = 10_000

        /** Megabits/sec for [bytes] over [elapsedMs]. */
        fun mbps(bytes: Long, elapsedMs: Long): Double =
            if (bytes <= 0 || elapsedMs <= 0) {
                0.0
            } else {
                bytes * 8.0 / (elapsedMs / 1000.0) / 1_000_000.0
            }

        /** Early-stop once the sample is stable, or at
         *  the hard size/time caps. */
        fun shouldStop(bytes: Long, elapsedMs: Long): Boolean =
            bytes >= MAX_BYTES ||
                elapsedMs >= MAX_MS ||
                (bytes >= EARLY_BYTES && elapsedMs >= EARLY_MS)
    }
}
