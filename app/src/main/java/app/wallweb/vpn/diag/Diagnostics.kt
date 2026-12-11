package app.wallweb.vpn.diag

import IPtProxy.IPtProxy
import android.content.Context
import android.os.Build
import androidx.annotation.StringRes
import app.wallweb.vpn.Config
import app.wallweb.vpn.ConnectionState
import app.wallweb.vpn.DiagLog
import app.wallweb.vpn.Prefs
import app.wallweb.vpn.R
import app.wallweb.vpn.VpnState
import app.wallweb.vpn.byedpi.ByeDpiProcess
import app.wallweb.vpn.byedpi.ByeDpiStrategies
import app.wallweb.vpn.dns.DnsPing
import app.wallweb.vpn.dns.DnsServices
import app.wallweb.vpn.openvpn.OpenVpnRoute
import app.wallweb.vpn.tor.MoatFetcher
import app.wallweb.vpn.tor.PtController
import app.wallweb.vpn.vpn.AetherProcess
import app.wallweb.vpn.vpn.ForwarderSelfTest
import app.wallweb.vpn.vpn.TunnelProber
import app.wallweb.vpn.vpngate.VpnGateFeed
import app.wallweb.vpn.configs.ConfigChecker
import app.wallweb.vpn.configs.ConfigSources
import app.wallweb.vpn.configs.IpInfoLookup
import app.wallweb.vpn.configs.XrayProcess
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext
import java.io.File
import java.net.HttpURLConnection
import java.net.InetSocketAddress
import java.net.Socket
import java.net.URL

/** One diagnostics step result. Plain title + plain result; tech detail behind a tap. */
data class DiagStep(
    @StringRes val titleRes: Int,
    val status: Status,
    /** Plain-language result (already localized by caller via format args). */
    val detail: String = "",
    /** Technical detail, expandable in UI. */
    val techDetail: String = "",
) {
    enum class Status { RUNNING, PASS, FAIL, SKIP }
}

/**
 * Step-by-step live diagnostics («عیب‌یابی»): internet, DNS per resolver,
 * Aether binary/process/SOCKS5/HTTPS-through-tunnel/exit/ping, ByeDPI
 * binary + quick strategy probe, VPN Gate feed. Every step reports
 * PASS/FAIL/SKIP with a plain reason; nothing here can crash the app.
 */
object Diagnostics {

    private val running = java.util.concurrent.atomic.AtomicBoolean(false)

    suspend fun run(
        context: Context,
        onStep: (DiagStep) -> Unit,
    ) = withContext(Dispatchers.IO) {
        if (!running.compareAndSet(false, true)) {
            DiagLog.log("diagnostics already running, skipped")
            // Surface it instead of silently doing nothing: the UI
            // would otherwise look like the tap was ignored.
            onStep(
                DiagStep(
                    R.string.diag_already_running, DiagStep.Status.SKIP,
                    techDetail = "a diagnostics run is already in progress",
                ),
            )
            return@withContext
        }
        try {
            runLocked(context, onStep)
        } finally {
            running.set(false)
        }
    }

    private suspend fun runLocked(
        context: Context,
        onStepRaw: (DiagStep) -> Unit,
    ) = withContext(Dispatchers.IO) {
        val app = context.applicationContext
        DiagLog.log("diagnostics started")
        // Every finished step lands in the shareable report too.
        val onStep: (DiagStep) -> Unit = { step ->
            if (step.status != DiagStep.Status.RUNNING) {
                DiagLog.log(
                    "diag step ${step.status}",
                    "${app.getString(step.titleRes)} ${step.detail} ${step.techDetail}",
                )
            }
            onStepRaw(step)
        }

        // Fresh-state helpers: a live connect can start/finish while
        // diagnostics runs, so core-starting steps re-check VpnState
        // right before starting anything instead of trusting the
        // snapshot from an earlier step (port 1819 fights).
        fun stateNow() = VpnState.state.value
        fun connectedNow() = stateNow() == ConnectionState.CONNECTED &&
            !VpnState.info.value.dnsOnly
        fun busyNow() = stateNow() != ConnectionState.DISCONNECTED

        // 1) Internet reachable (direct; our app is excluded from the VPN).
        currentCoroutineContext().ensureActive()
        onStep(DiagStep(R.string.diag_internet, DiagStep.Status.RUNNING))
        val internet = try {
            val started = System.currentTimeMillis()
            val conn = URL("https://www.cloudflare.com/cdn-cgi/trace")
                .openConnection() as HttpURLConnection
            conn.connectTimeout = 8_000
            conn.readTimeout = 8_000
            conn.setRequestProperty("User-Agent", "WallWeb-Android")
            val body = conn.inputStream.bufferedReader().use { it.readText() }
            val fields = parseTrace(body)
            val ok = conn.responseCode == 200
            conn.disconnect()
            Triple(ok, System.currentTimeMillis() - started, fields)
        } catch (e: CancellationException) {
            throw e
        } catch (t: Throwable) {
            DiagLog.log("internet check failed", t.toString())
            Triple(false, -1L, emptyMap())
        }
        onStep(
            DiagStep(
                R.string.diag_internet,
                if (internet.first) DiagStep.Status.PASS else DiagStep.Status.FAIL,
                detail = if (internet.first) "${internet.second}ms"
                else app.getString(R.string.diag_fix_internet),
                techDetail = "ip=${internet.third["ip"] ?: "?"} loc=${internet.third["loc"] ?: "?"}",
            )
        )

        // 2) DNS resolution per resolver.
        currentCoroutineContext().ensureActive()
        onStep(DiagStep(R.string.diag_dns, DiagStep.Status.RUNNING))
        val dnsResults = DnsServices.all.map { service ->
            service.name to DnsPing.measureMs(service.primary, samples = 2, timeoutMs = 2_500)
        }
        val dnsOk = dnsResults.count { it.second != null }
        onStep(
            DiagStep(
                R.string.diag_dns,
                when {
                    dnsOk == dnsResults.size -> DiagStep.Status.PASS
                    dnsOk > 0 -> DiagStep.Status.PASS
                    else -> DiagStep.Status.FAIL
                },
                detail = "$dnsOk/${dnsResults.size}",
                techDetail = dnsResults.joinToString("\n") {
                    "${it.first}: ${it.second?.let { ms -> "${ms}ms" } ?: "no answer"}"
                },
            )
        )

        // 3) Aether binary present/executable.
        currentCoroutineContext().ensureActive()
        onStep(DiagStep(R.string.diag_core_binary, DiagStep.Status.RUNNING))
        val aether = AetherProcess(app)
        val binary = aether.binaryFile()
        val binaryOk = binary.exists() && binary.length() > 0
        onStep(
            DiagStep(
                R.string.diag_core_binary,
                if (binaryOk) DiagStep.Status.PASS else DiagStep.Status.FAIL,
                detail = if (binaryOk) "${binary.length() / 1024}KB"
                else app.getString(R.string.error_core_missing),
                techDetail = "path=${binary.absolutePath} exec=${binary.canExecute()} " +
                    "abis=${Build.SUPPORTED_ABIS.joinToString(",")}",
            )
        )

        // 4) Aether process + SOCKS5 + HTTPS through tunnel + exit + ping.
        //    If the VPN is already connected, probe the running core and
        //    never stop it; otherwise start a throwaway core and stop it.
        onStep(DiagStep(R.string.diag_tunnel, DiagStep.Status.RUNNING))
        currentCoroutineContext().ensureActive()
        // Re-read state here, not from an earlier step. Never start a
        // second core on the same ports while the service is
        // mid-connect (audit: diagnostics fighting a live connect).
        var alreadyConnected = connectedNow()
        var connecting = stateNow() == ConnectionState.CONNECTING
        var startedHere = false
        var tunnelStep: DiagStep
        try {
            if (connecting) {
                tunnelStep = DiagStep(
                    R.string.diag_tunnel, DiagStep.Status.SKIP,
                    detail = app.getString(R.string.diag_skip_connected),
                    techDetail = "connect in progress",
                )
            } else if (!binaryOk && !alreadyConnected) {
                tunnelStep = DiagStep(
                    R.string.diag_tunnel, DiagStep.Status.SKIP,
                    detail = app.getString(R.string.error_core_missing),
                )
            } else {
                if (!alreadyConnected) {
                    // Last-moment re-check: a connect may have started
                    // since the snapshot above; starting our throwaway
                    // core now would fight it for port 1819.
                    if (busyNow()) {
                        throw IllegalStateException(
                            "VPN state changed to ${stateNow()} before core start",
                        )
                    }
                    // Same flags as the real routes (audit: the
                    // probe used bare --wg/--masque --h3, which can
                    // fail where the real fragmented route works).
                    val args = when (Prefs.warpMode) {
                        "wg" -> listOf("--wg", "--fragment")
                        else -> listOf(
                            "--masque", "--h3", "--fragment",
                            "--enable-ech-grease",
                        )
                    }
                    startedHere = aether.start(args)
                    if (!startedHere) {
                        throw IllegalStateException(
                            "Aether exec failed; tail=${aether.logTail().takeLast(3)}"
                        )
                    }
                }
                // Probe the actually-connected route: Tor/OpenVPN/ByeDPI
                // have their own ports (OpenVPN: direct, app rides TUN).
                val connectedMethodRes = VpnState.info.value.methodNameRes
                val probePort = when {
                    !alreadyConnected -> Config.AETHER_SOCKS_PORT
                    connectedMethodRes == R.string.method_tor -> Config.TOR_SOCKS_PORT
                    connectedMethodRes == R.string.method_byedpi -> Config.BYEDPI_SOCKS_PORT
                    connectedMethodRes == R.string.method_xray -> Config.XRAY_SOCKS_PORT
                    else -> Config.AETHER_SOCKS_PORT
                }
                // OpenVPN and SSTP own the TUN themselves (no SOCKS
                // port to probe): the app rides the TUN, probe direct.
                val probeDirect = alreadyConnected &&
                    (connectedMethodRes == R.string.method_openvpn ||
                        connectedMethodRes == R.string.method_sstp)
                val socksUp = probeDirect || waitForSocks(probePort, 25_000) {
                    alreadyConnected || aether.isRunning
                }
                if (!socksUp) {
                    tunnelStep = DiagStep(
                        R.string.diag_tunnel, DiagStep.Status.FAIL,
                        detail = app.getString(R.string.diag_fix_tunnel),
                        techDetail = "SOCKS5 127.0.0.1:$probePort not up; " +
                            "core tail=${aether.logTail().takeLast(5)}",
                    )
                } else {
                    // Tunnel proof may lag SOCKS bind; probe a few times.
                    fun probeTunnel() = if (probeDirect) {
                        TunnelProber.probeDirect(timeoutMs = 12_000)
                    } else {
                        TunnelProber.probeOnce(timeoutMs = 12_000, port = probePort)
                    }
                    var probe = probeTunnel()
                    var tries = 0
                    while (!probe.success && tries < 4 &&
                        (alreadyConnected || aether.isRunning)
                    ) {
                        delay(3_000)
                        probe = probeTunnel()
                        tries++
                    }
                    tunnelStep = if (probe.success) {
                        DiagStep(
                            R.string.diag_tunnel, DiagStep.Status.PASS,
                            detail = "${probe.latencyMs}ms • ${probe.exitCountry ?: "?"}",
                            techDetail = "exit=${probe.exitCountry ?: "?"} warp=${probe.warpOn} " +
                                "ping=${probe.latencyMs}ms",
                        )
                    } else {
                        DiagStep(
                            R.string.diag_tunnel, DiagStep.Status.FAIL,
                            detail = app.getString(R.string.diag_fix_tunnel),
                            techDetail = "HTTPS through SOCKS5 failed; " +
                                "core tail=${aether.logTail().takeLast(5)}",
                        )
                    }
                }
            }
        } catch (e: CancellationException) {
            throw e
        } catch (t: Throwable) {
            DiagLog.log("tunnel diagnostics failed", t.toString())
            tunnelStep = if (!startedHere && busyNow()) {
                // State changed under us; skipping is honest, a FAIL
                // would blame the tunnel for our own restraint.
                DiagStep(
                    R.string.diag_tunnel, DiagStep.Status.SKIP,
                    detail = app.getString(R.string.diag_skip_connected),
                    techDetail = t.toString(),
                )
            } else {
                DiagStep(
                    R.string.diag_tunnel, DiagStep.Status.FAIL,
                    detail = app.getString(R.string.diag_fix_tunnel),
                    techDetail = t.toString(),
                )
            }
        } finally {
            if (startedHere) {
                try { aether.stop() } catch (_: Throwable) {}
            }
        }
        onStep(tunnelStep)

        // 5) ByeDPI binary + quick strategy probe (cached + first presets).
        onStep(DiagStep(R.string.diag_byedpi, DiagStep.Status.RUNNING))
        currentCoroutineContext().ensureActive()
        val byeBinary = File(app.applicationInfo.nativeLibraryDir, "libbyedpi.so")
        if (!byeBinary.exists()) {
            onStep(
                DiagStep(
                    R.string.diag_byedpi, DiagStep.Status.FAIL,
                    detail = app.getString(R.string.error_core_missing),
                    techDetail = "path=${byeBinary.absolutePath}",
                )
            )
        } else if (busyNow()) { // fresh re-check before starting ByeDPI
            onStep(
                DiagStep(
                    R.string.diag_byedpi, DiagStep.Status.SKIP,
                    detail = app.getString(R.string.diag_skip_connected),
                    techDetail = "binary=${byeBinary.length()}B",
                )
            )
        } else {
            val strategies = ByeDpiStrategies.cached(app).take(4)
            val probed = try {
                ByeDpiProcess.probe(app, strategies, cachedWinner = null)
            } catch (e: CancellationException) {
                throw e
            } catch (t: Throwable) {
                DiagLog.log("ByeDPI probe failed", t.toString())
                null
            }
            if (probed != null) {
                try { probed.first.stop() } catch (_: Throwable) {}
                onStep(
                    DiagStep(
                        R.string.diag_byedpi, DiagStep.Status.PASS,
                        detail = app.getString(R.string.diag_byedpi_ok),
                        techDetail = "strategy=${probed.second}",
                    )
                )
            } else {
                onStep(
                    DiagStep(
                        R.string.diag_byedpi, DiagStep.Status.FAIL,
                        detail = app.getString(R.string.diag_byedpi_none),
                        techDetail = "tried ${strategies.size} strategies",
                    )
                )
            }
        }

        // 6) VPN Gate feed reachable via the real fetch path (DoH
        //    resolved IPs bypass Iran DNS filtering of vpngate.net).
        //    A successful fetch also refreshes the saved list. Saved
        //    list alone still counts as usable, with a plain note.
        onStep(DiagStep(R.string.diag_vpngate, DiagStep.Status.RUNNING))
        currentCoroutineContext().ensureActive()
        val feedServers = try {
            VpnGateFeed.fetch(app, force = true)
        } catch (e: CancellationException) {
            throw e
        } catch (t: Throwable) {
            DiagLog.log("VPN Gate feed check failed", t.toString())
            emptyList()
        }
        val cachedServers = if (feedServers.isEmpty()) {
            VpnGateFeed.cached(app)
        } else {
            emptyList()
        }
        onStep(
            DiagStep(
                R.string.diag_vpngate,
                when {
                    feedServers.isNotEmpty() -> DiagStep.Status.PASS
                    // Seed/cache only is NOT a live pass (audit):
                    // label it honestly as skipped/live-unverified.
                    cachedServers.isNotEmpty() -> DiagStep.Status.SKIP
                    else -> DiagStep.Status.FAIL
                },
                detail = when {
                    feedServers.isNotEmpty() ->
                        app.getString(R.string.diag_vpngate_ok, feedServers.size)
                    cachedServers.isNotEmpty() ->
                        app.getString(
                            R.string.diag_vpngate_cached, cachedServers.size,
                        )
                    else -> app.getString(R.string.diag_fix_vpngate)
                },
                techDetail = "fresh=${feedServers.size} cached=${cachedServers.size} " +
                    "cacheAgeH=${VpnGateFeed.cacheAgeMs(app) / 3_600_000}",
            )
        )

        // 7) OpenVPN core present (VPN Gate route). A live server test
        //    happens by actually connecting — diagnostics never hijacks
        //    the TUN just to test.
        onStep(DiagStep(R.string.diag_openvpn, DiagStep.Status.RUNNING))
        val ovpnLib = File(app.applicationInfo.nativeLibraryDir, "libwallwebovpn.so")
        val ovpnOk = ovpnLib.exists() && OpenVpnRoute.coreAvailable()
        onStep(
            DiagStep(
                R.string.diag_openvpn,
                if (ovpnOk) DiagStep.Status.PASS else DiagStep.Status.FAIL,
                detail = if (ovpnOk) app.getString(R.string.diag_openvpn_ok)
                else app.getString(R.string.diag_openvpn_missing),
                techDetail = "path=${ovpnLib.absolutePath} size=${ovpnLib.length()} " +
                    "country=${Prefs.vpnGateCountry ?: "any"}",
            )
        )

        // 7b) SSTP route (pure Kotlin, always present). Diagnostics
        //     cannot live-test it without hijacking the TUN, so this
        //     is an honest SKIP — not an unconditional PASS — unless
        //     SSTP is the route connected right now.
        onStep(DiagStep(R.string.diag_sstp, DiagStep.Status.RUNNING))
        val sstpConnected = connectedNow() &&
            VpnState.info.value.methodNameRes == R.string.method_sstp
        onStep(
            if (sstpConnected) {
                DiagStep(
                    R.string.diag_sstp, DiagStep.Status.PASS,
                    detail = app.getString(R.string.diag_sstp_connected),
                    techDetail = "country=${Prefs.vpnGateCountry ?: "any"} port=443",
                )
            } else {
                DiagStep(
                    R.string.diag_sstp, DiagStep.Status.SKIP,
                    detail = app.getString(R.string.diag_sstp_ok),
                    techDetail = "country=${Prefs.vpnGateCountry ?: "any"} port=443 " +
                        "not live-tested by diagnostics",
                )
            },
        )

        // 8) Tor: core present, PT start, bridge fetch, bootstrap/exit.
        onStep(DiagStep(R.string.diag_tor, DiagStep.Status.RUNNING))
        currentCoroutineContext().ensureActive()
        val torLib = File(app.applicationInfo.nativeLibraryDir, "libtor.so")
        val torConnected = connectedNow() &&
            VpnState.info.value.methodNameRes == R.string.method_tor
        when {
            !torLib.exists() -> onStep(
                DiagStep(
                    R.string.diag_tor, DiagStep.Status.FAIL,
                    detail = app.getString(R.string.diag_tor_missing),
                    techDetail = "path=${torLib.absolutePath} " +
                        "abis=${Build.SUPPORTED_ABIS.joinToString(",")}",
                )
            )
            stateNow() == ConnectionState.CONNECTING -> onStep(
                // Re-check before starting the PT core: never fight a
                // live connect (it may be starting Tor itself).
                DiagStep(
                    R.string.diag_tor, DiagStep.Status.SKIP,
                    detail = app.getString(R.string.diag_skip_connected),
                    techDetail = "connect in progress",
                ),
            )
            torConnected -> {
                val probe = TunnelProber.probeOnce(
                    timeoutMs = 15_000, port = Config.TOR_SOCKS_PORT,
                )
                onStep(
                    DiagStep(
                        R.string.diag_tor,
                        if (probe.success) DiagStep.Status.PASS else DiagStep.Status.FAIL,
                        detail = app.getString(
                            R.string.diag_tor_connected,
                            "Tor", 100, probe.exitCountry ?: "?",
                        ),
                        techDetail = "exit=${probe.exitCountry ?: "?"} " +
                            "ping=${probe.latencyMs}ms exitChoice=${Prefs.torExitCountry ?: "auto"}",
                    )
                )
            }
            else -> {
                // PT core loads + starts (meek_lite listener), then a real
                // bounded Moat bridge fetch. Bridge lines never shown.
                val ptPort = try {
                    PtController.start(app, IPtProxy.MeekLite)
                } catch (e: CancellationException) {
                    throw e
                } catch (_: Throwable) {
                    0
                }
                if (ptPort > 0) {
                    try { PtController.stop(app, IPtProxy.MeekLite) } catch (_: Throwable) {}
                }
                val cached = MoatFetcher.cached(app)
                val fetched = if (ptPort > 0) {
                    try {
                        MoatFetcher.fetch(app, budgetMs = 40_000)
                    } catch (e: CancellationException) {
                        throw e
                    } catch (t: Throwable) {
                        DiagLog.log("diag moat fetch failed", t.toString())
                        null
                    }
                } else {
                    null
                }
                when {
                    !fetched.isNullOrEmpty() -> onStep(
                        DiagStep(
                            R.string.diag_tor, DiagStep.Status.PASS,
                            detail = app.getString(
                                R.string.diag_tor_ok,
                                fetched.joinToString(", ") { it.transport },
                            ),
                            techDetail = "ptPort=$ptPort options=" +
                                fetched.map { "${it.transport}/${it.source}x${it.lines.size}" },
                        )
                    )
                    cached != null && ptPort > 0 -> onStep(
                        DiagStep(
                            R.string.diag_tor, DiagStep.Status.PASS,
                            detail = app.getString(
                                R.string.diag_tor_cached,
                                cached.options.joinToString(", ") { it.transport },
                            ),
                            techDetail = "ptPort=$ptPort cacheAgeH=${cached.ageMs / 3_600_000}",
                        )
                    )
                    else -> onStep(
                        DiagStep(
                            R.string.diag_tor, DiagStep.Status.FAIL,
                            detail = app.getString(R.string.diag_tor_fail),
                            techDetail = "ptPort=$ptPort libtor=${torLib.length()}B",
                        )
                    )
                }
            }
        }

        // 8b) Connection methods one by one (Farham: «عیب یابی کامل
        //     بزن برای اتصالات»): MASQUE h2 / WireGuard / MASQUE h3
        //     each get a real bounded connect + HTTPS proof + exit +
        //     ping when disconnected. OpenVPN/SSTP/Tor/ByeDPI have
        //     their own steps above (no TUN hijack in diagnostics).
        onStep(DiagStep(R.string.diag_methods, DiagStep.Status.RUNNING))
        currentCoroutineContext().ensureActive()
        // Fresh snapshot: state may have changed during earlier steps.
        alreadyConnected = connectedNow()
        connecting = stateNow() == ConnectionState.CONNECTING
        if (alreadyConnected || connecting || !binaryOk) {
            onStep(
                DiagStep(
                    R.string.diag_methods, DiagStep.Status.SKIP,
                    detail = app.getString(R.string.diag_skip_connected),
                    techDetail = "connected=$alreadyConnected connecting=$connecting",
                )
            )
        } else {
            // Distinct localized method names, same as the
            // connect ladder (audit/Farham methods list).
            val methodArgs = listOf(
                app.getString(R.string.method_masque_h2) to
                    listOf("--masque", "--h2", "--fragment"),
                app.getString(R.string.method_wg) to
                    listOf("--wg", "--fragment"),
                app.getString(R.string.method_masque_h3) to listOf(
                    "--masque", "--h3", "--fragment", "--enable-ech-grease",
                ),
            )
            val lines = mutableListOf<String>()
            var okCount = 0
            for ((label, args) in methodArgs) {
                currentCoroutineContext().ensureActive()
                if (busyNow()) {
                    // A live connect started mid-diagnostics: do not
                    // start another core on port 1819 against it.
                    lines += app.getString(R.string.diag_method_skip, label)
                    continue
                }
                val methodAether = AetherProcess(app)
                var line: String
                try {
                    if (!methodAether.start(args)) {
                        line = app.getString(
                            R.string.diag_method_fail, label,
                        )
                    } else {
                        val deadline = System.currentTimeMillis() + 45_000
                        var probe: app.wallweb.vpn.vpn.TunnelProbe? = null
                        while (System.currentTimeMillis() < deadline) {
                            val attempt = TunnelProber.probeOnce(
                                timeoutMs = 10_000,
                                port = Config.AETHER_SOCKS_PORT,
                            )
                            if (attempt.success) {
                                probe = attempt
                                break
                            }
                            if (!methodAether.isRunning) break
                            delay(2_000)
                        }
                        line = if (probe != null && probe.success) {
                            okCount++
                            app.getString(
                                R.string.diag_method_ok,
                                label, probe.latencyMs,
                                probe.exitCountry ?: "?",
                            )
                        } else {
                            app.getString(R.string.diag_method_fail, label)
                        }
                    }
                } catch (e: CancellationException) {
                    throw e
                } catch (t: Throwable) {
                    line = app.getString(R.string.diag_method_fail, label) +
                        " ($t)"
                } finally {
                    try { methodAether.stop() } catch (_: Throwable) {}
                }
                lines += line
                DiagLog.log("diag method", line)
            }
            onStep(
                DiagStep(
                    R.string.diag_methods,
                    if (okCount > 0) {
                        DiagStep.Status.PASS
                    } else {
                        DiagStep.Status.FAIL
                    },
                    detail = lines.joinToString("\n"),
                    techDetail = "ok=$okCount/${methodArgs.size}",
                )
            )
        }

        // 8c) Xray core + config sources + every link checked
        //     (Farham: «لینکا رو هم چک کن»).
        onStep(DiagStep(R.string.diag_xray, DiagStep.Status.RUNNING))
        val xray = XrayProcess(app)
        onStep(
            DiagStep(
                R.string.diag_xray,
                if (xray.binaryPresent()) {
                    DiagStep.Status.PASS
                } else {
                    DiagStep.Status.FAIL
                },
                detail = if (xray.binaryPresent()) {
                    app.getString(R.string.diag_xray_ok)
                } else {
                    app.getString(R.string.diag_xray_missing)
                },
                techDetail = "path=${xray.binaryFile().absolutePath} " +
                    "size=${xray.binaryFile().length()}",
            )
        )
        onStep(DiagStep(R.string.diag_configs, DiagStep.Status.RUNNING))
        currentCoroutineContext().ensureActive()
        val configResult = try {
            ConfigSources.fetch(app)
        } catch (e: CancellationException) {
            throw e
        } catch (t: Throwable) {
            DiagLog.log("diag config fetch failed", t.toString())
            null
        }
        if (configResult == null || configResult.configs.isEmpty()) {
            onStep(
                DiagStep(
                    R.string.diag_configs, DiagStep.Status.FAIL,
                    detail = app.getString(R.string.diag_configs_fail),
                    techDetail = "perSource=${configResult?.perSource}",
                )
            )
        } else {
            val checkedLinks = ConfigChecker.checkAll(configResult.configs)
            val aliveLinks = checkedLinks.count { it.alive }
            onStep(
                DiagStep(
                    R.string.diag_configs,
                    if (aliveLinks > 0) {
                        DiagStep.Status.PASS
                    } else {
                        DiagStep.Status.FAIL
                    },
                    detail = app.getString(
                        R.string.diag_configs_ok,
                        configResult.configs.size, aliveLinks,
                    ),
                    techDetail = "perSource=${configResult.perSource} " +
                        "alive=$aliveLinks " +
                        "dead=${checkedLinks.size - aliveLinks} " +
                        "fromCache=${configResult.fromCache}",
                )
            )
        }

        // 8d) IP risk providers (ipin-style card data sources).
        onStep(DiagStep(R.string.diag_ip_risk, DiagStep.Status.RUNNING))
        val riskInfo = try {
            IpInfoLookup.lookup(app, "8.8.8.8")
        } catch (e: CancellationException) {
            throw e
        } catch (_: Throwable) {
            null
        }
        onStep(
            DiagStep(
                R.string.diag_ip_risk,
                if (riskInfo != null) {
                    DiagStep.Status.PASS
                } else {
                    DiagStep.Status.FAIL
                },
                detail = if (riskInfo != null) {
                    app.getString(R.string.diag_ip_risk_ok)
                } else {
                    app.getString(R.string.diag_ip_risk_fail)
                },
                techDetail = "sample=8.8.8.8 type=${riskInfo?.typeBadge} " +
                    "risk=${riskInfo?.riskScore} range=${riskInfo?.networkRange}",
            )
        )

        // 9) App traffic through the TUN forwarder (DNS + TCP as raw IP
        //    packets, exactly what apps send). Only meaningful while
        //    connected on a Tun2Socks route (not OpenVPN/DNS-only).
        onStep(DiagStep(R.string.diag_forwarder, DiagStep.Status.RUNNING))
        currentCoroutineContext().ensureActive()
        val methodRes = VpnState.info.value.methodNameRes
        when {
            !connectedNow() -> onStep(
                DiagStep(
                    R.string.diag_forwarder, DiagStep.Status.SKIP,
                    detail = app.getString(R.string.diag_skip_not_connected),
                )
            )
            methodRes == R.string.method_openvpn ||
                methodRes == R.string.method_sstp -> onStep(
                DiagStep(
                    R.string.diag_forwarder, DiagStep.Status.SKIP,
                    detail = app.getString(R.string.diag_skip_connected),
                    techDetail = "OpenVPN/SSTP owns the TUN; tunnel step covers it",
                )
            )
            else -> {
                val port = when (methodRes) {
                    R.string.method_tor -> Config.TOR_SOCKS_PORT
                    R.string.method_byedpi -> Config.BYEDPI_SOCKS_PORT
                    R.string.method_xray -> Config.XRAY_SOCKS_PORT
                    else -> Config.AETHER_SOCKS_PORT
                }
                val dnsService = DnsServices.byId(Prefs.dnsServiceId)
                val result = ForwarderSelfTest.run(
                    proxyPort = port,
                    dnsDohUrl = if (methodRes == R.string.method_tor) null
                        else dnsService?.dohUrl
                            ?: "https://cloudflare-dns.com/dns-query",
                    dnsUdpPort = if (methodRes == R.string.method_tor) {
                        Config.TOR_DNS_PORT
                    } else {
                        null
                    },
                )
                onStep(
                    DiagStep(
                        R.string.diag_forwarder,
                        if (result.ok) DiagStep.Status.PASS
                        else DiagStep.Status.FAIL,
                        detail = if (result.ok) {
                            app.getString(R.string.diag_forwarder_ok) +
                                " • ${result.latencyMs}ms"
                        } else {
                            app.getString(R.string.diag_forwarder_fail)
                        },
                        techDetail = result.detail,
                    )
                )
            }
        }

        DiagLog.log("diagnostics finished")
    }

    private suspend fun waitForSocks(
        port: Int,
        timeoutMs: Long,
        stillAlive: () -> Boolean,
    ): Boolean {
        val deadline = System.currentTimeMillis() + timeoutMs
        while (System.currentTimeMillis() < deadline) {
            if (!stillAlive()) return false
            try {
                Socket().use { socket ->
                    socket.connect(InetSocketAddress("127.0.0.1", port), 1_500)
                    return true
                }
            } catch (e: CancellationException) {
                throw e
            } catch (_: Throwable) {
                delay(1_000)
            }
        }
        return false
    }

    private fun parseTrace(body: String): Map<String, String> =
        body.lineSequence()
            .mapNotNull { line ->
                val idx = line.indexOf('=')
                if (idx > 0) line.substring(0, idx) to line.substring(idx + 1) else null
            }
            .toMap()
}
