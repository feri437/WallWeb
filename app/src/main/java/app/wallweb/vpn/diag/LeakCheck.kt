package app.wallweb.vpn.diag

import android.content.Context
import app.wallweb.vpn.ConnectionState
import app.wallweb.vpn.HttpBody
import app.wallweb.vpn.Prefs
import app.wallweb.vpn.VpnState
import app.wallweb.vpn.dns.DnsServices
import app.wallweb.vpn.vpn.TunnelProber
import java.net.HttpURLConnection
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.URL

/**
 * Leak check with honest labels: every row is either
 * MEASURED (a request just proved it) or UNKNOWN (not
 * measured — never dressed up as a pass).
 *
 * - Exit IP/country: measured through the live route —
 *   the core's local SOCKS port on SOCKS routes, or
 *   [TunnelProber.probeDirect] pinned to the VPN network
 *   on own-TUN routes (OpenVPN/SSTP/SoftEther/VPNBook),
 *   which fails honestly when no VPN network is visible
 *   instead of probing direct. Falls back to the exit
 *   country the connect proof measured (state), labelled
 *   as from-connect; the IP then stays unknown.
 * - Direct IP: measured only on SOCKS routes, where our
 *   package is excluded from the TUN so a plain fetch is
 *   genuinely the direct path; comparing it with the
 *   exit IP is then a factual equality check. On
 *   own-TUN routes a plain fetch may ride the TUN, so
 *   the comparison would lie — unknown there.
 * - DNS: configured service from state/prefs, plus the
 *   diagnostics DNS step result when a run has one.
 *   Neither proves tunnel DNS does not leak, and the UI
 *   says so; no verdict is fabricated.
 * - IPv6: on SOCKS routes, direct IPv6 vs IPv6 through
 *   the tunnel (api6 echo, 4 s cap); equal = leak,
 *   direct-only = blocked/tunneled, no direct IPv6 =
 *   unknown. Own-TUN routes stay unknown.
 *
 * Blocking — call on IO.
 */
object LeakCheck {

    enum class ExitSource {
        /** Trace through SOCKS / pinned VPN network, now. */
        MEASURED_NOW,
        /** Country from the connect proof (state). */
        FROM_CONNECT,
        NONE,
    }

    data class Report(
        val connected: Boolean,
        val dnsOnly: Boolean,
        val methodNameRes: Int?,
        val exitIp: String?,
        val exitCountry: String?,
        val exitSource: ExitSource,
        /** Direct-path IP; only on SOCKS routes. */
        val directIp: String?,
        /** Configured/selected DNS service name. */
        val dnsServiceName: String?,
        /** Diagnostics DNS step detail, if a run has one
         *  (resolver reachability, direct — see UI note). */
        val dnsStepDetail: String?,
        val dnsStepPassed: Boolean?,
        /** Direct-path IPv6 (SOCKS routes only). */
        val ipv6Direct: String? = null,
        /** IPv6 seen through the tunnel (SOCKS only). */
        val ipv6Exit: String? = null,
        /** True when an IPv6 probe actually ran. */
        val ipv6Probed: Boolean = false,
    ) {
        /** True = tunnel shows the direct IPv6 (leak);
         *  false = direct IPv6 exists but the tunnel does
         *  not show it; null = not measurable. */
        val ipv6Leak: Boolean?
            get() = when {
                ipv6Direct == null -> null
                ipv6Exit == ipv6Direct -> true
                ipv6Probed -> false
                else -> null
            }

        /** Factual comparison, only when both measured. */
        val exitEqualsDirect: Boolean?
            get() = if (exitIp != null && directIp != null) {
                exitIp == directIp
            } else {
                null
            }
    }

    private const val TRACE_URL =
        "https://1.1.1.1/cdn-cgi/trace"
    private const val TRACE_TIMEOUT_MS = 8_000

    fun measure(
        context: Context,
        dnsStep: DiagStep?,
    ): Report {
        val info = VpnState.info.value
        val connected = VpnState.state.value ==
            ConnectionState.CONNECTED
        var exitIp: String? = null
        var exitCountry: String? = null
        var exitSource = ExitSource.NONE
        var directIp: String? = null
        var ipv6Direct: String? = null
        var ipv6Exit: String? = null
        var ipv6Probed = false

        if (connected && !info.dnsOnly) {
            when (val endpoint = TunnelSocks.liveEndpoint()) {
                is TunnelSocks.Endpoint.Socks -> {
                    val fields = trace(
                        Proxy(
                            Proxy.Type.SOCKS,
                            InetSocketAddress(
                                "127.0.0.1", endpoint.port,
                            ),
                        ),
                    )
                    exitIp = fields?.get("ip")
                        ?.takeIf { it.isNotBlank() }
                    exitCountry = fields?.get("loc")
                        ?.uppercase()
                        ?.takeIf {
                            it.matches(Regex("[A-Z]{2}")) &&
                                it != "T1"
                        }
                    if (exitIp != null) {
                        exitSource = ExitSource.MEASURED_NOW
                    }
                    // App excluded from TUN on SOCKS
                    // routes: plain fetch = direct path.
                    directIp = trace(null)?.get("ip")
                        ?.takeIf { it.isNotBlank() }
                    // IPv6 leak probe (1.1): direct v6 vs
                    // v6 through the tunnel. Only factual
                    // on SOCKS routes (app excluded from
                    // TUN, so direct is really direct).
                    ipv6Probed = true
                    ipv6Direct = fetchIpv6(null)
                    ipv6Exit = fetchIpv6(
                        Proxy(
                            Proxy.Type.SOCKS,
                            InetSocketAddress(
                                "127.0.0.1", endpoint.port,
                            ),
                        ),
                    )
                }
                is TunnelSocks.Endpoint.None -> {
                    if (endpoint.reason ==
                        TunnelSocks.Unavailable.OWN_TUN
                    ) {
                        // Pinned to the VPN network; fails
                        // honestly with no VPN network.
                        val probe = TunnelProber.probeDirect(
                            timeoutMs = TRACE_TIMEOUT_MS,
                            context = context.applicationContext,
                        )
                        if (probe.success) {
                            exitIp = probe.exitIp
                            exitCountry = probe.exitCountry
                            exitSource =
                                ExitSource.MEASURED_NOW
                        }
                    }
                }
            }
            if (exitSource == ExitSource.NONE &&
                info.exitCountry != null
            ) {
                exitCountry = info.exitCountry
                exitSource = ExitSource.FROM_CONNECT
            }
        }

        val dnsServiceName = info.dnsServiceName
            ?: DnsServices.byId(Prefs.dnsServiceId)?.name
            ?: if (Prefs.dnsServiceId ==
                DnsServices.AUTO_ID
            ) {
                DnsServices.byId(Prefs.dnsAutoPickedId)?.name
            } else {
                null
            }
        val dnsStepUsable = dnsStep?.takeIf {
            it.status == DiagStep.Status.PASS ||
                it.status == DiagStep.Status.FAIL ||
                it.status == DiagStep.Status.SKIP
        }
        return Report(
            connected = connected,
            dnsOnly = info.dnsOnly,
            methodNameRes = info.methodNameRes,
            exitIp = exitIp,
            exitCountry = exitCountry,
            exitSource = exitSource,
            directIp = directIp,
            dnsServiceName = dnsServiceName,
            dnsStepDetail = dnsStepUsable?.detail
                ?.takeIf { it.isNotBlank() },
            dnsStepPassed = dnsStepUsable?.let {
                it.status == DiagStep.Status.PASS
            },
            ipv6Direct = ipv6Direct,
            ipv6Exit = ipv6Exit,
            ipv6Probed = ipv6Probed,
        )
    }

    /** IPv6-only echo; null = no IPv6 on that path. */
    private fun fetchIpv6(proxy: Proxy?): String? {
        val timeoutMs = 4_000
        val deadlineMs =
            System.currentTimeMillis() + timeoutMs
        return try {
            val conn = (
                if (proxy != null) {
                    URL(IPV6_URL).openConnection(proxy)
                } else {
                    URL(IPV6_URL).openConnection()
                }
                ) as HttpURLConnection
            conn.connectTimeout = timeoutMs
            conn.readTimeout = timeoutMs
            conn.setRequestProperty(
                "User-Agent", "WallWeb-Android",
            )
            HttpBody.withDeadline(conn, deadlineMs) {
                if (conn.responseCode != 200) {
                    return@withDeadline null
                }
                HttpBody.readText(
                    conn, deadlineMs, 4_096,
                )?.trim()?.takeIf { it.contains(':') }
            }
        } catch (_: Throwable) {
            null
        }
    }

    private const val IPV6_URL =
        "https://api6.ipify.org"

    /** One trace fetch; [proxy] null = direct path. */
    private fun trace(proxy: Proxy?): Map<String, String>? {
        val deadlineMs =
            System.currentTimeMillis() + TRACE_TIMEOUT_MS
        return try {
            val conn = (
                if (proxy != null) {
                    URL(TRACE_URL).openConnection(proxy)
                } else {
                    URL(TRACE_URL).openConnection()
                }
                ) as HttpURLConnection
            conn.connectTimeout = TRACE_TIMEOUT_MS
            conn.readTimeout = TRACE_TIMEOUT_MS
            conn.setRequestProperty(
                "User-Agent", "WallWeb-Android",
            )
            HttpBody.withDeadline(conn, deadlineMs) {
                if (conn.responseCode != 200) {
                    return@withDeadline null
                }
                val body = HttpBody.readText(
                    conn, deadlineMs, 65_536,
                ) ?: return@withDeadline null
                body.lineSequence()
                    .mapNotNull { line ->
                        val idx = line.indexOf('=')
                        if (idx > 0) {
                            line.substring(0, idx) to
                                line.substring(idx + 1)
                        } else {
                            null
                        }
                    }
                    .toMap()
            }
        } catch (_: Throwable) {
            null
        }
    }
}
