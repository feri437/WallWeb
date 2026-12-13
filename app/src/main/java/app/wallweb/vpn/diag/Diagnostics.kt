package app.wallweb.vpn.diag

import IPtProxy.IPtProxy
import android.content.Context
import android.os.Build
import androidx.annotation.StringRes
import app.wallweb.vpn.Config
import app.wallweb.vpn.ConnectionState
import app.wallweb.vpn.DiagLog
import app.wallweb.vpn.HttpBody
import app.wallweb.vpn.NetworkIdentity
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
import app.wallweb.vpn.amneziawg.AmneziaWgProcess
import app.wallweb.vpn.vpn.AetherProcess
import app.wallweb.vpn.vpn.ForwarderSelfTest
import app.wallweb.vpn.vpn.TunnelProber
import app.wallweb.vpn.vpngate.VpnGateFeed
import app.wallweb.vpn.configs.ConfigChecker
import app.wallweb.vpn.configs.ConfigCatalog
import app.wallweb.vpn.configs.ConfigSources
import app.wallweb.vpn.configs.IpInfoLookup
import app.wallweb.vpn.configs.XrayProcess
import app.wallweb.vpn.dns.ResolverRacer
import app.wallweb.vpn.vpnbook.VpnBookFeed
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withTimeoutOrNull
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
            // Global deadline (core audit P2): worst case
            // summed to many minutes and looked hung.
            // After 6 min remaining steps report SKIP.
            val finished = withTimeoutOrNull(360_000) {
                runLocked(context, onStep)
                true
            }
            if (finished == null) {
                DiagLog.log("diagnostics budget exceeded")
                onStep(
                    DiagStep(
                        R.string.diag_budget_exceeded,
                        DiagStep.Status.SKIP,
                        techDetail = "global 360s budget reached",
                    ),
                )
            }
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
        // Per-step budget (v0.7.23): heavy steps past
        // ~330 s report SKIP instead of running into
        // the global 360 s cut with no line at all.
        val diagStartedAt = System.currentTimeMillis()
        fun overBudget() =
            System.currentTimeMillis() - diagStartedAt > 330_000

        // 1) Internet reachable. Our app is excluded from the
        // TUN on the SOCKS routes, so this is a direct check —
        // except OpenVPN/SSTP, whose TUNs do not exclude the
        // app: connected via those, ip= below is the tunnel
        // EXIT, and the tech detail must say so (v0.7.7).
        currentCoroutineContext().ensureActive()
        onStep(DiagStep(R.string.diag_internet, DiagStep.Status.RUNNING))
        val internet = try {
            val started = System.currentTimeMillis()
            // IP-literal trace (v0.7.13): no system DNS.
            val conn = URL("https://1.1.1.1/cdn-cgi/trace")
                .openConnection() as HttpURLConnection
            conn.connectTimeout = 8_000
            conn.readTimeout = 8_000
            conn.setRequestProperty("User-Agent", "WallWeb-Android")
            // Watchdog at the 8 s deadline (v0.7.6)
            // covers connect+headers+body;
            // responseCode captured inside.
            val (code, body) = HttpBody.withDeadline(
                conn, started + 8_000,
            ) {
                val code = conn.responseCode
                code to HttpBody.readText(
                    conn, started + 8_000, 65_536,
                )
            }
            if (body == null) {
                throw java.io.IOException("trace body cut")
            }
            val fields = parseTrace(body)
            val ok = code == 200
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
                detail = if (internet.first) {
                    app.getString(
                        R.string.diag_https_single_ms,
                        internet.second.toInt(),
                    )
                }
                else app.getString(R.string.diag_fix_internet),
                techDetail = run {
                    val viaTunnel =
                        stateNow() == ConnectionState.CONNECTED &&
                            VpnState.info.value.methodNameRes in
                            setOf(
                                R.string.method_openvpn,
                                R.string.method_sstp,
                                R.string.method_softether,
                                R.string.method_vpnbook,
                            )
                    (if (viaTunnel) "via-tunnel " else "direct ") +
                        "ip=${internet.third["ip"] ?: "?"} " +
                        "loc=${internet.third["loc"] ?: "?"}"
                },
            )
        )

        // 2) DNS resolution per resolver.
        currentCoroutineContext().ensureActive()
        onStep(DiagStep(R.string.diag_dns, DiagStep.Status.RUNNING))
        // Real transport per service (encrypted via the
        // helper, DoH over DoH, else plain) — a plain-UDP
        // answer must not mark an encrypted service healthy.
        val dnsResults = DnsServices.all.map { service ->
            service.name to DnsPing.measureServiceMs(
                service, samples = 2, timeoutMs = 4_000,
            )
        }
        val dnsOk = dnsResults.count { it.second != null }
        onStep(
            DiagStep(
                R.string.diag_dns,
                when {
                    // PASS needs a majority (v0.6.5); a minority
                    // answering is partial, labelled as such.
                    dnsOk * 2 > dnsResults.size ->
                        DiagStep.Status.PASS
                    dnsOk > 0 -> DiagStep.Status.SKIP
                    else -> DiagStep.Status.FAIL
                },
                detail = "$dnsOk/${dnsResults.size}" +
                    if (dnsOk in 1..dnsResults.size / 2) {
                        "\n" + app.getString(R.string.diag_partial_label)
                    } else {
                        ""
                    },
                techDetail = (if (
                    stateNow() == ConnectionState.CONNECTED &&
                    !VpnState.info.value.dnsOnly
                ) {
                    // App excluded from TUN on SOCKS routes:
                    // these pings are DIRECT, not tunnel DNS.
                    "direct (app excluded from TUN)\n"
                } else {
                    "direct\n"
                }) + dnsResults.joinToString("\n") {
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
                // Present != works (v0.7.23): SKIP unless
                // live-tested by the tunnel step below.
                if (binaryOk) DiagStep.Status.SKIP else DiagStep.Status.FAIL,
                detail = if (binaryOk) {
                    app.getString(R.string.diag_binary_present) +
                        " (${binary.length() / 1024}KB)"
                } else app.getString(R.string.error_core_missing),
                techDetail = "path=${binary.absolutePath} exec=${binary.canExecute()} " +
                    "abis=${Build.SUPPORTED_ABIS.joinToString(",")}",
            )
        )

        // 4) Aether process + SOCKS5 + HTTPS through tunnel + exit + ping.
        //    If the VPN is already connected, probe the running core and
        //    never stop it; otherwise start a throwaway core and stop it.
        // Live tunnel proof for later connected-PASS gates
        // (v0.7.11 audit): state alone never PASSes.
        var liveTunnelProof = false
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
                // MASQUE h2 before h3 (v0.7.9): the tunnel
                // probe used to start h3 only, so a network
                // where QUIC/UDP is throttled but h2 passes
                // showed a false tunnel FAIL (the methods
                // step below already orders h2 first).
                // Already-connected probes the live route
                // once; a throwaway core tries h2, then h3.
                // Same flags as the real routes; the
                // "--masque-sni auto" placeholder is pinned
                // per operator inside AetherProcess.start
                // (Irancell/unknown chatgpt.com, MCI
                // grok.com), same as the connect ladder.
                val argSets: List<List<String>?> =
                    if (alreadyConnected) {
                        listOf(null)
                    } else if (Prefs.warpMode == "wg") {
                        listOf(listOf("--wg", "--fragment"))
                    } else {
                        listOf(
                            listOf(
                                "--masque", "--h2", "--fragment",
                                "--masque-sni", "auto",
                            ),
                            listOf(
                                "--masque", "--h3", "--fragment",
                                "--enable-ech-grease",
                                "--opener", "auto",
                                "--masque-sni", "auto",
                            ),
                        )
                    }
                tunnelStep = DiagStep(
                    R.string.diag_tunnel, DiagStep.Status.FAIL,
                    detail = app.getString(R.string.diag_fix_tunnel),
                )
                for ((attemptIndex, args) in argSets.withIndex()) {
                    if (args != null) {
                        // Last-moment re-check: a connect may
                        // have started since the snapshot; a
                        // throwaway core would fight it for
                        // port 1819.
                        if (busyNow()) {
                            throw IllegalStateException(
                                "VPN state changed to " +
                                    "${stateNow()} before core start",
                            )
                        }
                        startedHere = aether.start(args)
                        if (!startedHere) {
                            throw IllegalStateException(
                                "Aether exec failed; tail=" +
                                    "${aether.logTail().takeLast(3)}",
                            )
                        }
                    }
                    // Probe the actually-connected route:
                    // Tor/OpenVPN/ByeDPI have their own ports
                    // (OpenVPN: direct, app rides TUN).
                    val connectedMethodRes =
                        VpnState.info.value.methodNameRes
                    val probePort = when {
                        !alreadyConnected ->
                            Config.AETHER_SOCKS_PORT
                        connectedMethodRes ==
                            R.string.method_tor ->
                            Config.TOR_SOCKS_PORT
                        connectedMethodRes ==
                            R.string.method_byedpi ->
                            Config.BYEDPI_SOCKS_PORT
                        connectedMethodRes ==
                            R.string.method_xray ||
                            connectedMethodRes ==
                            R.string.method_config_chain ||
                            connectedMethodRes ==
                            R.string.method_config_direct ||
                            connectedMethodRes ==
                            R.string.method_vpnbook_outline ->
                            Config.XRAY_SOCKS_PORT
                        else -> Config.AETHER_SOCKS_PORT
                    }
                    val probeDirect = alreadyConnected &&
                        (connectedMethodRes ==
                            R.string.method_openvpn ||
                            connectedMethodRes ==
                            R.string.method_vpnbook ||
                            connectedMethodRes ==
                            R.string.method_sstp ||
                            connectedMethodRes ==
                            R.string.method_softether)
                    val socksUp = probeDirect ||
                        waitForSocks(probePort, 20_000) {
                            // A live connect starting
                            // mid-diagnostics reaps this
                            // throwaway core for the port;
                            // stop waiting on it at once
                            // instead of probing the
                            // service's core as our own.
                            alreadyConnected ||
                                (aether.isRunning &&
                                    !busyNow())
                        }
                    tunnelStep = if (!socksUp) {
                        DiagStep(
                            R.string.diag_tunnel,
                            DiagStep.Status.FAIL,
                            detail = app.getString(
                                R.string.diag_fix_tunnel,
                            ),
                            techDetail = "SOCKS5 " +
                                "127.0.0.1:$probePort not up; " +
                                "args=$args core tail=" +
                                "${aether.logTail().takeLast(5)}",
                        )
                    } else {
                        fun probeTunnel() = if (probeDirect) {
                            // Pinned to the VPN network:
                            // a plain own-UID request can
                            // bypass the route TUN and
                            // report the direct exit.
                            TunnelProber.probeDirect(
                                timeoutMs = 12_000,
                                context = app,
                            )
                        } else {
                            TunnelProber.probeOnce(
                                timeoutMs = 12_000,
                                port = probePort,
                            )
                        }
                        var probe = probeTunnel()
                        var tries = 0
                        // Sane budget with two attempts:
                        // fewer retries per attempt.
                        val maxTries =
                            if (argSets.size > 1) 2 else 4
                        while (!probe.success &&
                            tries < maxTries &&
                            (alreadyConnected ||
                                (aether.isRunning &&
                                    !busyNow()))
                        ) {
                            delay(2_000)
                            probe = probeTunnel()
                            tries++
                        }
                        if (probe.success &&
                            !alreadyConnected && busyNow()
                        ) {
                            // The answering core may be the
                            // live session's, not the
                            // throwaway: honest SKIP.
                            DiagStep(
                                R.string.diag_tunnel,
                                DiagStep.Status.SKIP,
                                detail = app.getString(
                                    R.string.diag_skip_connected,
                                ),
                                techDetail = "connect started " +
                                    "mid-diagnostics",
                            )
                        } else if (probe.success) {
                            DiagStep(
                                R.string.diag_tunnel,
                                DiagStep.Status.PASS,
                                detail = (if (probe.pingMeasured) {
                                    app.getString(
                                        R.string.ping_real_ms,
                                        probe.latencyMs.toInt(),
                                    )
                                } else {
                                    "—"
                                }) + " • ${probe.exitCountry ?: "?"}",
                                techDetail = "args=$args " +
                                    "exit=${probe.exitCountry} " +
                                    "warp=${probe.warpOn} " +
                                    "realPing=" +
                                    "${probe.latencyMs.takeIf { probe.pingMeasured } ?: -1}ms " +
                                    "samples=${probe.samples}",
                            )
                        } else {
                            DiagStep(
                                R.string.diag_tunnel,
                                DiagStep.Status.FAIL,
                                detail = app.getString(
                                    R.string.diag_fix_tunnel,
                                ),
                                techDetail = "HTTPS through " +
                                    "SOCKS5 failed; args=$args " +
                                    "core tail=" +
                                    "${aether.logTail().takeLast(5)}",
                            )
                        }
                    }
                    if (tunnelStep.status ==
                        DiagStep.Status.PASS ||
                        attemptIndex == argSets.lastIndex
                    ) {
                        break
                    }
                    // Stop this attempt's core before the
                    // next transport (h2 -> h3).
                    if (startedHere) {
                        try { aether.stop() } catch (_: Throwable) {}
                        startedHere = false
                    }
                }
            }
        } catch (e: CancellationException) {
            throw e
        } catch (t: Throwable) {
            DiagLog.log("tunnel diagnostics failed", t.toString())
            tunnelStep = if (!alreadyConnected && busyNow()) {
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
        liveTunnelProof = alreadyConnected &&
            tunnelStep.status == DiagStep.Status.PASS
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
            // Refresh + cached winner + more strategies
            // (v0.7.9), like the real connect path: diag
            // used the stale cached list, no winner, and
            // only 4 strategies, so it could FAIL where
            // Connect succeeds. Winner is forced into the
            // tried set even if refresh rotated it out.
            // Budget 45 s keeps the step sane.
            val refreshed = try {
                ByeDpiStrategies.refresh(app)
            } catch (e: CancellationException) {
                throw e
            } catch (_: Throwable) {
                ByeDpiStrategies.cached(app)
            }
            val winner = Prefs.byeDpiBest(
                NetworkIdentity.snapshot(app).key,
            )
            val strategies = (
                listOfNotNull(winner) + refreshed
                ).distinct().take(8)
            // A live connect starting mid-probe must stop
            // the throwaway ByeDPI cores (same SOCKS port
            // fight as Aether): watch state and flip the
            // probe's own cancelled flag.
            val byeCancelled =
                java.util.concurrent.atomic.AtomicBoolean(false)
            val byeWatcher = Thread({
                while (!byeCancelled.get()) {
                    if (busyNow()) {
                        byeCancelled.set(true)
                        break
                    }
                    try {
                        Thread.sleep(500)
                    } catch (_: InterruptedException) {
                        break
                    }
                }
            }, "wallweb-diag-byedpi-watch").apply {
                isDaemon = true
                start()
            }
            val outcome = try {
                ByeDpiProcess.probeDetailed(
                    app, strategies, cachedWinner = winner,
                    budgetMs = 45_000,
                    cancelled = byeCancelled,
                )
            } catch (e: CancellationException) {
                throw e
            } catch (t: Throwable) {
                DiagLog.log("ByeDPI probe failed", t.toString())
                null
            } finally {
                byeWatcher.interrupt()
            }
            if (byeCancelled.get() && busyNow()) {
                // Stopped for the live session: SKIP, and
                // never remember a winner probed against
                // a half-started connect.
                outcome?.process?.let {
                    try { it.stop() } catch (_: Throwable) {}
                }
                onStep(
                    DiagStep(
                        R.string.diag_byedpi,
                        DiagStep.Status.SKIP,
                        detail = app.getString(
                            R.string.diag_skip_connected,
                        ),
                        techDetail = "connect started " +
                            "mid-diagnostics",
                    )
                )
            } else {
            val probedProcess = outcome?.process
            val probedStrategy = outcome?.strategy
            if (probedProcess != null && probedStrategy != null) {
                try { probedProcess.stop() } catch (_: Throwable) {}
                // Remember the winner for Connect too.
                Prefs.rememberByeDpiBest(
                    NetworkIdentity.snapshot(app).key,
                    probedStrategy,
                )
                onStep(
                    DiagStep(
                        R.string.diag_byedpi, DiagStep.Status.PASS,
                        detail = app.getString(R.string.diag_byedpi_ok),
                        techDetail = "strategy=$probedStrategy " +
                            "tried=" +
                            "${outcome?.triedStrategies?.size ?: 0}/" +
                            "${refreshed.size} winner=$winner" +
                            if (outcome?.partial == true) {
                                " partial=YouTube-only" +
                                    " telegramIpBlocked=" +
                                    outcome.telegramIpBlocked
                            } else {
                                ""
                            },
                    )
                )
            } else {
                // Honest partial (v0.7.9, actual attempts
                // v0.7.10): partial when the probe errored,
                // the budget cut it short (between or
                // mid-test), or refreshed strategies were
                // never actually tried — including one a
                // forced cached winner pushed out of the
                // take(8) set, where planned sizes matched
                // and the old size compare said FAIL.
                val refreshedSet = refreshed.distinct().toSet()
                val triedRefreshed = outcome?.triedStrategies
                    ?.count { it in refreshedSet } ?: 0
                val partial = outcome == null ||
                    outcome.budgetExpired ||
                    triedRefreshed < refreshedSet.size
                onStep(
                    DiagStep(
                        R.string.diag_byedpi,
                        if (partial) {
                            DiagStep.Status.SKIP
                        } else {
                            DiagStep.Status.FAIL
                        },
                        detail = app.getString(
                            R.string.diag_byedpi_none,
                        ) + if (partial) {
                            "\n" + app.getString(
                                R.string.diag_partial_label,
                            )
                        } else {
                            ""
                        },
                        techDetail = "tried " +
                            "${outcome?.triedStrategies?.size ?: 0}/" +
                            "${refreshed.size} strategies " +
                            "budgetExpired=" +
                            "${outcome?.budgetExpired} " +
                            "winner=$winner",
                    )
                )
            }
            }
        }

        // 6) VPN Gate feed reachable via the real fetch path (DoH
        //    resolved IPs bypass Iran DNS filtering of vpngate.net).
        //    A successful fetch also refreshes the saved list. Saved
        //    list alone still counts as usable, with a plain note.
        onStep(DiagStep(R.string.diag_vpngate, DiagStep.Status.RUNNING))
        currentCoroutineContext().ensureActive()
        val feedResult = try {
            VpnGateFeed.fetchResult(app, force = true)
        } catch (e: CancellationException) {
            throw e
        } catch (t: Throwable) {
            DiagLog.log("VPN Gate feed check failed", t.toString())
            VpnGateFeed.FetchResult(emptyList())
        }
        val feedServers = feedResult.servers
        val cachedServers = if (feedServers.isEmpty()) {
            VpnGateFeed.cached(app)
        } else {
            emptyList()
        }
        onStep(
            DiagStep(
                R.string.diag_vpngate,
                when {
                    // Salvaged partial is SKIP/partial
                    // (v0.7.5), never a fresh PASS.
                    feedResult.salvagedPartial &&
                        feedServers.isNotEmpty() ->
                        DiagStep.Status.SKIP
                    feedServers.isNotEmpty() -> DiagStep.Status.PASS
                    // Seed/cache only is NOT a live pass (audit):
                    // label it honestly as skipped/live-unverified.
                    cachedServers.isNotEmpty() -> DiagStep.Status.SKIP
                    else -> DiagStep.Status.FAIL
                },
                detail = when {
                    feedResult.salvagedPartial &&
                        feedServers.isNotEmpty() ->
                        app.getString(
                            R.string.diag_vpngate_partial,
                            feedServers.size,
                        )
                    feedServers.isNotEmpty() ->
                        app.getString(R.string.diag_vpngate_ok, feedServers.size)
                    cachedServers.isNotEmpty() ->
                        app.getString(
                            R.string.diag_vpngate_cached, cachedServers.size,
                        )
                    else -> app.getString(R.string.diag_fix_vpngate)
                },
                techDetail = "fresh=${feedServers.size} " +
                    "partial=${feedResult.salvagedPartial} " +
                    "cached=${cachedServers.size} " +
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
                if (ovpnOk) DiagStep.Status.SKIP else DiagStep.Status.FAIL,
                detail = if (ovpnOk) app.getString(R.string.diag_binary_present)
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
            if (sstpConnected && liveTunnelProof) {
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

        // 7c) SoftEther route (pure Kotlin, always present).
        //     Same honest SKIP as SSTP unless it is the route
        //     connected right now with live proof.
        onStep(
            DiagStep(
                R.string.diag_softether,
                DiagStep.Status.RUNNING,
            ),
        )
        val softEtherConnected = connectedNow() &&
            VpnState.info.value.methodNameRes ==
            R.string.method_softether
        onStep(
            if (softEtherConnected && liveTunnelProof) {
                DiagStep(
                    R.string.diag_softether,
                    DiagStep.Status.PASS,
                    detail = app.getString(
                        R.string.diag_softether_connected,
                    ),
                    techDetail = "country=" +
                        "${Prefs.vpnGateCountry ?: "any"} " +
                        "hub=VPNGATE",
                )
            } else {
                DiagStep(
                    R.string.diag_softether,
                    DiagStep.Status.SKIP,
                    detail = app.getString(
                        R.string.diag_softether_ok,
                    ),
                    techDetail = "country=" +
                        "${Prefs.vpnGateCountry ?: "any"} " +
                        "hub=VPNGATE " +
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
                    timeoutMs = 15_000, port = Config.TOR_SOCKS_PORT, allowTorExit = true,
                )
                onStep(
                    DiagStep(
                        R.string.diag_tor,
                        if (probe.success) DiagStep.Status.PASS else DiagStep.Status.FAIL,
                        detail = if (probe.success) {
                            // No invented bootstrap %
                            // (v0.7.23): probe success is
                            // the proof, exit is shown.
                            app.getString(
                                R.string.diag_tor_connected2,
                                "Tor", probe.exitCountry ?: "?",
                            )
                        } else {
                            app.getString(R.string.diag_tor_fail)
                        },
                        techDetail = "exit=${probe.exitCountry ?: "?"} " +
                            "realPing=${if (probe.pingMeasured) probe.latencyMs else -1}ms " +
                            "exitChoice=${Prefs.torExitCountry ?: "auto"}",
                    )
                )
            }
            else -> {
                // PT core loads + starts (meek_lite listener), then a real
                // bounded Moat bridge fetch. Bridge lines never shown.
                // Token-checked PT (v0.7.9): plain
                // start/stop by name could stop a newer
                // session's meek_lite started while diag
                // ran.
                val (ptPort, ptToken) = try {
                    PtController.startWithToken(
                        app, IPtProxy.MeekLite,
                    )
                } catch (e: CancellationException) {
                    throw e
                } catch (_: Throwable) {
                    0 to 0L
                }
                if (ptPort > 0) {
                    try {
                        PtController.stopIfCurrent(
                            app, IPtProxy.MeekLite, ptToken,
                        )
                    } catch (_: Throwable) {}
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
                // PASS only on a FRESH bridge fetch
                // (v0.7.9): DIRECT (no bridges) and builtin
                // (public set) options are not "bridges
                // fetched", and saved bridges are SKIP —
                // stale ones especially must not PASS.
                val freshBridges = fetched.orEmpty().filter {
                    it.lines.isNotEmpty() &&
                        it.source != "builtin" &&
                        it.source != "direct" &&
                        it.transport != "direct"
                }
                when {
                    freshBridges.isNotEmpty() -> onStep(
                        DiagStep(
                            R.string.diag_tor, DiagStep.Status.PASS,
                            detail = app.getString(
                                R.string.diag_tor_ok,
                                freshBridges.take(12)
                                    .joinToString(", ") {
                                        it.transport
                                    },
                            ),
                            techDetail = "ptPort=$ptPort options=" +
                                fetched.orEmpty().map {
                                    "${it.transport}/${it.source}" +
                                        "x${it.lines.size}"
                                },
                        )
                    )
                    !fetched.isNullOrEmpty() -> onStep(
                        DiagStep(
                            R.string.diag_tor, DiagStep.Status.SKIP,
                            detail = app.getString(
                                R.string.diag_tor_builtin,
                                fetched.take(12)
                                    .joinToString(", ") {
                                        it.transport
                                    },
                            ) + "\n" + app.getString(
                                R.string.diag_partial_label,
                            ),
                            techDetail = "ptPort=$ptPort options=" +
                                fetched.map {
                                    "${it.transport}/${it.source}" +
                                        "x${it.lines.size}"
                                },
                        )
                    )
                    cached != null && ptPort > 0 -> onStep(
                        DiagStep(
                            R.string.diag_tor, DiagStep.Status.SKIP,
                            detail = app.getString(
                                R.string.diag_tor_cached,
                                cached.options.take(12)
                                    .joinToString(", ") {
                                        it.transport
                                    },
                            ) + "\n" + app.getString(
                                R.string.diag_partial_label,
                            ),
                            techDetail = "ptPort=$ptPort " +
                                "cacheAgeH=" +
                                "${cached.ageMs / 3_600_000} " +
                                "fresh=${cached.isFresh}",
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
        if (alreadyConnected || connecting || !binaryOk ||
            overBudget()
        ) {
            onStep(
                DiagStep(
                    R.string.diag_methods, DiagStep.Status.SKIP,
                    // Honest reason (v0.7.3): a missing core
                    // or an in-flight connect is not
                    // "skipped while connected".
                    detail = app.getString(
                        when {
                            !binaryOk -> R.string.error_core_missing
                            connecting -> R.string.diag_skip_connecting
                            else -> R.string.diag_skip_connected
                        },
                    ),
                    techDetail = "connected=$alreadyConnected " +
                        "connecting=$connecting binaryOk=$binaryOk",
                )
            )
        } else {
            // Distinct localized method names, same as the
            // connect ladder (audit/Farham methods list).
            // null args = AmneziaWG core (own binary/device,
            // same SOCKS port + proof).
            val methodArgs: List<Pair<String, List<String>?>> = listOf(
                app.getString(R.string.method_masque_h2) to
                    listOf(
                        "--masque", "--h2", "--fragment",
                        "--masque-sni", "auto",
                    ),
                app.getString(R.string.method_wg) to
                    listOf("--wg", "--fragment"),
                app.getString(R.string.method_amneziawg) to null,
                app.getString(R.string.method_masque_h3) to listOf(
                    "--masque", "--h3", "--fragment", "--enable-ech-grease",
                    "--opener", "auto", "--masque-sni", "auto",
                ),
            )
            val lines = mutableListOf<String>()
            var okCount = 0
            var skipCount = 0
            for ((label, args) in methodArgs) {
                currentCoroutineContext().ensureActive()
                if (busyNow()) {
                    // A live connect started mid-diagnostics: do not
                    // start another core on port 1819 against it.
                    skipCount++
                    lines += app.getString(R.string.diag_method_skip, label)
                    continue
                }
                val methodAether = AetherProcess(app)
                val methodAwg =
                    AmneziaWgProcess(app)
                var line: String
                var skippedMidMethod = false
                try {
                    val started = if (args != null) {
                        methodAether.start(args)
                    } else {
                        val device = methodAwg.ensureDevice(20_000)
                        device != null && methodAwg.start(device)
                    }
                    if (!started) {
                        line = app.getString(
                            R.string.diag_method_fail, label,
                        )
                    } else {
                        val deadline = System.currentTimeMillis() + 45_000
                        var probe: app.wallweb.vpn.vpn.TunnelProbe? = null
                        while (true) {
                            if (busyNow()) {
                                // Live connect started:
                                // this core is reaped for
                                // the port; do not probe
                                // the session's core as a
                                // diagnostics result.
                                skippedMidMethod = true
                                break
                            }
                            // Probe capped by what remains
                            // of the 45 s method budget
                            // (v0.7.6): a probe starting at
                            // 44 s used to run its full
                            // 10 s past the deadline (and
                            // the 2 s delay likewise).
                            val remainingMs = deadline -
                                System.currentTimeMillis()
                            if (remainingMs < 300) break
                            val attempt = TunnelProber.probeOnce(
                                timeoutMs = minOf(
                                    10_000L, remainingMs,
                                ).toInt(),
                                port = Config.AETHER_SOCKS_PORT,
                            )
                            if (attempt.success) {
                                probe = attempt
                                break
                            }
                            if (!methodAether.isRunning &&
                                !methodAwg.isRunning
                            ) break
                            val delayMs = minOf(
                                2_000L,
                                deadline -
                                    System.currentTimeMillis(),
                            )
                            if (delayMs <= 0) break
                            delay(delayMs)
                        }
                        line = if (skippedMidMethod ||
                            (probe != null && probe.success &&
                                busyNow())
                        ) {
                            skipCount++
                            app.getString(
                                R.string.diag_method_skip, label,
                            )
                        } else if (probe != null && probe.success) {
                            okCount++
                            if (probe.pingMeasured) {
                                app.getString(
                                    R.string.diag_method_ok,
                                    label, probe.latencyMs,
                                    probe.exitCountry ?: "?",
                                )
                            } else {
                                app.getString(
                                    R.string.diag_method_ok_no_ping,
                                    label,
                                    probe.exitCountry ?: "?",
                                )
                            }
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
                    try { methodAwg.stop() } catch (_: Throwable) {}
                }
                lines += line
                DiagLog.log("diag method", line)
            }
            onStep(
                DiagStep(
                    R.string.diag_methods,
                    when {
                        okCount > 0 -> DiagStep.Status.PASS
                        // Nothing was tested (v0.7.2): all
                        // skipped is SKIP, never FAIL.
                        skipCount == methodArgs.size ->
                            DiagStep.Status.SKIP
                        // Some skipped, the rest failed
                        // (v0.7.2): the skipped ones might
                        // have worked — SKIP partial, not
                        // a proven FAIL.
                        skipCount > 0 -> DiagStep.Status.SKIP
                        else -> DiagStep.Status.FAIL
                    },
                    detail = lines.joinToString("\n") +
                        if (okCount < methodArgs.size &&
                            (okCount > 0 || skipCount > 0)
                        ) {
                            "\n" + app.getString(
                                R.string.diag_partial_label,
                            )
                        } else {
                            ""
                        },
                    techDetail = "ok=$okCount/${methodArgs.size} " +
                        "skipped=$skipCount",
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
                    DiagStep.Status.SKIP
                } else {
                    DiagStep.Status.FAIL
                },
                detail = if (xray.binaryPresent()) {
                    app.getString(R.string.diag_binary_present)
                } else {
                    app.getString(R.string.diag_xray_missing)
                },
                techDetail = "path=${xray.binaryFile().absolutePath} " +
                    "size=${xray.binaryFile().length()}",
            )
        )
        onStep(DiagStep(R.string.diag_configs, DiagStep.Status.RUNNING))
        currentCoroutineContext().ensureActive()
        try {
            // Memory/disk only, short deadline
            // (v0.7.23): no refetch, no source-cache
            // recheck, never blocks diag past 30 s.
            // The deadline is passed INTO loadBlocking:
            // withTimeoutOrNull alone cannot cancel its
            // blocking lock wait, which otherwise ran on
            // for the default 240 s in a zombie thread
            // and landed after diag had moved on.
            withTimeoutOrNull(30_000) {
                ConfigCatalog.loadBlocking(
                    app, forceFetch = false,
                    deadlineMs =
                        System.currentTimeMillis() + 30_000,
                    clearCaches = false,
                    allowFetch = false,
                )
            }
        } catch (e: CancellationException) {
            throw e
        } catch (t: Throwable) {
            DiagLog.log("diag config load failed", t.toString())
        }
        // Fresh atomic snapshot, read AFTER the load
        // returns (v0.7.1): list + counters +
        // loadComplete are one consistent publish under
        // the catalog lock, never a torn pair from two
        // publishes. The verdict reads the snapshot's
        // list, not loadBlocking's return value, which
        // a publish landing in between could differ from.
        val snapshot = ConfigCatalog.snapshot()
        val checkedLinks = snapshot.checked
        val counters = snapshot.counters
        val returnedAlive = checkedLinks.count { it.alive }
        // Partial evidence (v0.7.1): a truncated fetch, a
        // source failure or unchecked rows. The EMPTY
        // verdict is based on this alone, never on
        // !loadComplete — loadComplete requires a
        // non-empty list by construction, so gating the
        // empty case on it made an empty COMPLETE fetch
        // (every source answered, zero usable configs)
        // SKIP forever instead of FAIL. !loadComplete
        // still blocks PASS for a non-empty partial.
        val configsPartial = counters.truncated ||
            counters.unchecked > 0 ||
            counters.sourceFailures.isNotEmpty()
        val configsIncomplete = configsPartial ||
            !snapshot.loadComplete
        val catalogAgeMs = if (counters.savedAtMs > 0) {
            System.currentTimeMillis() - counters.savedAtMs
        } else {
            0L
        }
        val catalogStale = catalogAgeMs > 24L * 3_600_000
        if (checkedLinks.isEmpty()) {
            onStep(
                DiagStep(
                    R.string.diag_configs,
                    // No catalog on disk/memory is SKIP,
                    // not FAIL (v0.7.23): diag does not
                    // fetch, so empty proves nothing.
                    DiagStep.Status.SKIP,
                    detail = app.getString(R.string.diag_configs_fail) +
                        if (configsPartial) {
                            "\n" + app.getString(
                                R.string.diag_partial_label,
                            )
                        } else {
                            ""
                        },
                    techDetail = counters.logLine() +
                        " returned=0 loadComplete=" +
                        snapshot.loadComplete,
                )
            )
        } else {
            onStep(
                DiagStep(
                    R.string.diag_configs,
                    when {
                        checkedLinks.any {
                            it.freshRealDelayMs() != null
                        } &&
                            !configsIncomplete &&
                            !catalogStale ->
                            DiagStep.Status.PASS
                        configsIncomplete || catalogStale ->
                            DiagStep.Status.SKIP
                        else -> DiagStep.Status.FAIL
                    },
                    detail = app.getString(
                        R.string.diag_configs_ok,
                        checkedLinks.size, returnedAlive,
                    ) + if (catalogAgeMs >= 3_600_000) {
                        "\n" + app.getString(
                            R.string.configs_age_label,
                            (catalogAgeMs / 3_600_000).toInt(),
                        )
                    } else {
                        ""
                    } + if (configsIncomplete) {
                        "\n" + app.getString(
                            R.string.diag_partial_label,
                        )
                    } else {
                        ""
                    },
                    techDetail = counters.logLine() +
                        " loadComplete=" +
                        snapshot.loadComplete,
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
        val riskAgeMs = if (riskInfo != null &&
            riskInfo.fetchedAtMs > 0
        ) {
            System.currentTimeMillis() - riskInfo.fetchedAtMs
        } else {
            Long.MAX_VALUE
        }
        val riskFresh = riskAgeMs < 10 * 60_000
        onStep(
            DiagStep(
                R.string.diag_ip_risk,
                when {
                    // PASS only fresh + risk known
                    // (v0.7.23): a cached answer is
                    // labelled cached and reads SKIP.
                    riskInfo != null && riskInfo.riskScore >= 0 &&
                        riskFresh ->
                        DiagStep.Status.PASS
                    riskInfo != null -> DiagStep.Status.SKIP
                    else -> DiagStep.Status.FAIL
                },
                detail = when {
                    riskInfo != null && riskInfo.riskScore >= 0 &&
                        riskFresh ->
                        app.getString(R.string.diag_ip_risk_ok)
                    riskInfo != null ->
                        app.getString(R.string.diag_ip_risk_partial) +
                            if (!riskFresh) {
                                "\n" + app.getString(
                                    R.string.diag_cached_label,
                                )
                            } else {
                                ""
                            }
                    else ->
                        app.getString(R.string.diag_ip_risk_fail)
                },
                techDetail = "sample=8.8.8.8 type=${riskInfo?.typeBadge} " +
                    "risk=${riskInfo?.riskScore} range=${riskInfo?.networkRange}",
            )
        )

        // 8e) Endpoints stage-by-stage: DNS (DoH-IP) / TCP /
        //     TLS handshake for the hosts the app depends on.
        //     No false PASS: a stage that did not run is SKIP.
        onStep(DiagStep(R.string.diag_endpoints, DiagStep.Status.RUNNING))
        currentCoroutineContext().ensureActive()
        val endpointHosts = listOf(
            "raw.githubusercontent.com",
            // jsDelivr config mirror, VPN Gate feed,
            // Tor bridges, GitHub API (update check)
            // (v0.7.9) — real app dependencies that had
            // no endpoint line.
            "cdn.jsdelivr.net",
            "www.vpngate.net",
            "bridges.torproject.org",
            "api.github.com",
            "www.vpnbook.com",
            "ipwho.is",
            "api.ip2location.io",
            "stat.ripe.net",
            "free.freeipapi.com",
            "api.country.is",
            "ipapi.co",
            "wallweb-0721.stackap.com",
            "api.cloudflareclient.com",
            "tns1.bypasscensorship.org",
        )
        val endpointLines = mutableListOf<String>()
        var endpointsOk = 0
        var endpointsBudgetSkipped = 0
        // Sane budget (v0.7.9): 9 hosts x 3 stages must
        // not run unbounded; past the deadline remaining
        // hosts are honest SKIP lines, not silent drops.
        val endpointDeadlineMs =
            System.currentTimeMillis() + 75_000
        for (host in endpointHosts) {
            currentCoroutineContext().ensureActive()
            if (System.currentTimeMillis() >
                endpointDeadlineMs
            ) {
                endpointsBudgetSkipped++
                endpointLines += app.getString(
                    R.string.diag_stage_skip, host, "budget",
                )
                continue
            }
            val stages = endpointStages(host)
            val allOk = stages.all { (_, ms) ->
                ms != null && ms >= 0
            }
            if (allOk) endpointsOk++
            endpointLines += stages.joinToString(" • ") {
                (stage, ms) ->
                when {
                    ms != null && ms >= 0 -> app.getString(
                        R.string.diag_stage_ok,
                        "$host $stage", ms.toInt(),
                    )
                    ms != null -> app.getString(
                        R.string.diag_stage_skip,
                        "$host $stage", "not attempted",
                    )
                    else -> app.getString(
                        R.string.diag_stage_fail, "$host $stage",
                    )
                }
            }
        }
        onStep(
            DiagStep(
                R.string.diag_endpoints,
                when {
                    // Budget-skipped hosts (v0.7.10) force
                    // SKIP/partial: untested hosts are not a
                    // proven FAIL, and a majority of the
                    // TESTED hosts must not PASS the step
                    // while the rest never ran.
                    endpointsBudgetSkipped > 0 ->
                        DiagStep.Status.SKIP
                    // PASS requires a majority (v0.6.5); fewer
                    // is partial, not a pass.
                    endpointsOk * 2 > endpointHosts.size ->
                        DiagStep.Status.PASS
                    endpointsOk > 0 -> DiagStep.Status.SKIP
                    else -> DiagStep.Status.FAIL
                },
                detail = endpointLines.joinToString("\n") +
                    if (endpointsOk < endpointHosts.size &&
                        endpointsOk > 0
                    ) {
                        "\n" + app.getString(R.string.diag_partial_label)
                    } else {
                        ""
                    },
                techDetail = "ok=$endpointsOk/${endpointHosts.size} " +
                    "budgetSkipped=$endpointsBudgetSkipped",
            ),
        )

        // 8f) Chain + config method stages (v0.6.4): catalog
        //     counters, picked country candidates, cores. A
        //     live chain connect is not hijacked into
        //     diagnostics; when already connected via the
        //     method, its real exit/ping is the proof.
        for ((titleRes, chain) in listOf(
            R.string.diag_chain to true,
            R.string.diag_config_method to false,
        )) {
            onStep(DiagStep(titleRes, DiagStep.Status.RUNNING))
            currentCoroutineContext().ensureActive()
            val country = if (chain) {
                Prefs.chainCountry
            } else {
                Prefs.configCountry
            }
            // Fresh atomic snapshot per step (v0.7.1):
            // candidates, counters and loadComplete all
            // describe the SAME publish — never the 8c
            // snapshot reused after the risk/endpoint
            // stages, never a torn counters/list pair.
            val snapshot = ConfigCatalog.snapshot()
            val counters = snapshot.counters
            val candidates = ConfigCatalog.candidatesFor(
                country, snapshot.checked,
                scope = if (chain) "chain" else "direct",
                chainReserve = snapshot.chainReserve,
            )
            // Direct config connect reports method_xray
            // when started from the Configs tab and
            // method_config_direct from the methods list
            // (v0.7.11 P3): accepting only the latter made
            // a live tab connection read SKIP, not PASS.
            val connectedHere = connectedNow() &&
                VpnState.info.value.methodNameRes in if (chain) {
                    setOf(R.string.method_config_chain)
                } else {
                    setOf(
                        R.string.method_config_direct,
                        R.string.method_xray,
                    )
                }
            val loadIncomplete = counters.truncated ||
                counters.unchecked > 0 ||
                counters.sourceFailures.isNotEmpty() ||
                !snapshot.loadComplete
            val detail = buildString {
                appendLine(
                    "country=${country ?: "best"} " +
                        "candidates=${candidates.size} " +
                        "bestThroughputKbps=" +
                        "${candidates.firstOrNull()?.freshThroughputKbps() ?: "—"} " +
                        "bestRealPing=" +
                        "${candidates.firstOrNull()?.freshRealDelayMs() ?: "—"}",
                )
                append(counters.logLine())
                if (connectedHere) {
                    // Same PingState as home; unmeasured/
                    // stale is —, never a fake 0 ms.
                    append(
                        "\nexit=${VpnState.info.value.exitCountry} " +
                            "realPing=" + (VpnState.info.value.pingMs
                                ?.let { ms ->
                                    app.getString(
                                        R.string.ping_real_ms,
                                        ms.toInt(),
                                    )
                                } ?: "—"),
                    )
                }
            }
            onStep(
                DiagStep(
                    titleRes,
                    when {
                        // PASS only when the hop was actually
                        // tested: connected via this method now
                        // (v0.6.5). Candidates + core present is
                        // readiness, not proof — SKIP/partial.
                        connectedHere && liveTunnelProof ->
                            DiagStep.Status.PASS
                        candidates.isNotEmpty() &&
                            xray.binaryPresent() ->
                            DiagStep.Status.SKIP
                        // Pinned country absent from a
                        // truncated/incomplete load
                        // (v0.6.9) proves nothing: SKIP,
                        // not FAIL.
                        candidates.isEmpty() &&
                            loadIncomplete ->
                            DiagStep.Status.SKIP
                        snapshot.checked.isEmpty() ->
                            DiagStep.Status.SKIP
                        else -> DiagStep.Status.FAIL
                    },
                    detail = detail +
                        if (!connectedHere &&
                            candidates.isNotEmpty() &&
                            xray.binaryPresent()
                        ) {
                            "\n" + app.getString(
                                R.string.diag_method_not_live,
                            )
                        } else if (!connectedHere &&
                            candidates.isEmpty() &&
                            loadIncomplete
                        ) {
                            "\n" + app.getString(
                                R.string.diag_partial_label,
                            )
                        } else {
                            ""
                        },
                    techDetail = "chain=$chain country=$country " +
                        "xray=${xray.binaryPresent()} " +
                        "connectedHere=$connectedHere",
                ),
            )
        }

        // 8g) VPNBook: page parse + profile fetch (no TUN
        //     hijack; live connect proof happens on Connect).
        onStep(DiagStep(R.string.diag_vpnbook, DiagStep.Status.RUNNING))
        currentCoroutineContext().ensureActive()
        // ONE shared deadline for page + profile
        // (v0.7.5): each used to get its own 60 s,
        // so this step alone could run 2 minutes.
        val vpnBookDeadlineMs =
            System.currentTimeMillis() + 60_000
        val vpnBookData = try {
            VpnBookFeed.fetch(app, vpnBookDeadlineMs)
        } catch (e: CancellationException) {
            throw e
        } catch (_: Throwable) {
            null
        }
        val vpnBookProfile = vpnBookData?.servers?.firstOrNull()
            ?.let { server ->
                try {
                    VpnBookFeed.profileResult(
                        app, server, "tcp443",
                        deadlineMs = vpnBookDeadlineMs,
                    )
                } catch (e: CancellationException) {
                    throw e
                } catch (_: Throwable) {
                    null
                }
            }
        // PASS only on a FRESH profile (v0.6.6): cached
        // profile + fresh page is partial, not a live pass.
        val vpnBookFreshProfile = vpnBookProfile != null &&
            !vpnBookProfile.fromCache
        onStep(
            DiagStep(
                R.string.diag_vpnbook,
                when {
                    vpnBookData != null &&
                        !vpnBookData.fromCache &&
                        vpnBookFreshProfile ->
                        DiagStep.Status.PASS
                    vpnBookData != null -> DiagStep.Status.SKIP
                    else -> DiagStep.Status.FAIL
                },
                detail = when {
                    // "Profile ready" only when a profile was
                    // actually fetched fresh (v0.6.5).
                    vpnBookData != null &&
                        !vpnBookData.fromCache &&
                        vpnBookFreshProfile ->
                        app.getString(
                            R.string.diag_vpnbook_ok,
                            vpnBookData.servers.size,
                            vpnBookData.servers
                                .map { it.countryCode }
                                .distinct().joinToString(","),
                        )
                    vpnBookData != null -> app.getString(
                        R.string.diag_vpnbook_partial,
                        vpnBookData.servers.size,
                    )
                    else -> app.getString(R.string.diag_vpnbook_fail)
                },
                techDetail = "fromCache=${vpnBookData?.fromCache} " +
                    "profile=${vpnBookProfile != null} " +
                    "profileFromCache=${vpnBookProfile?.fromCache} " +
                    "servers=" +
                        "${vpnBookData?.servers?.size} " +
                        vpnBookData?.servers?.take(12)
                            ?.map { it.hostName },
            ),
        )

        // 8h) Staged lines for routes diagnostics must not
        //     hijack (v0.7.9): foreign-exit routes, DNS-only
        //     and Psiphon had no line at all, so their
        //     absence looked like coverage. PASS only when
        //     that route is connected right now with proof;
        //     otherwise an honest SKIP naming the stages
        //     covered above / on Connect.
        run {
            val info = VpnState.info.value
            val foreignMethods = setOf(
                R.string.method_openvpn, R.string.method_vpnbook,
                R.string.method_sstp, R.string.method_softether,
                R.string.method_tor,
                R.string.method_config_chain,
                R.string.method_config_direct,
                // Direct V2Ray config connect reports
                // method_xray (v0.7.10): without it a live
                // foreign-exit config session read SKIP.
                R.string.method_xray,
                // Aether foreign routes (v0.7.26): a live
                // proven Foreign-via-WARP session read SKIP.
                R.string.method_masque_foreign,
                R.string.method_mim, R.string.method_gool,
                R.string.method_gool_classic,
                R.string.method_vpnbook_wg,
                R.string.method_vpnbook_outline,
            )
            val foreignConnected = connectedNow() &&
                info.methodNameRes in foreignMethods
            val exit = info.exitCountry
            onStep(
                DiagStep(
                    R.string.diag_foreign_routes,
                    when {
                        foreignConnected && liveTunnelProof &&
                            exit != null &&
                            !exit.equals("IR", ignoreCase = true) ->
                            DiagStep.Status.PASS
                        else -> DiagStep.Status.SKIP
                    },
                    detail = if (foreignConnected &&
                        liveTunnelProof && exit != null &&
                        !exit.equals("IR", ignoreCase = true)
                    ) {
                        app.getString(
                            R.string.diag_foreign_connected, exit,
                        )
                    } else {
                        app.getString(R.string.diag_foreign_skip)
                    },
                    techDetail = "connected=$foreignConnected " +
                        "method=${info.methodNameRes} exit=$exit",
                ),
            )
            val dnsOnlyConnected =
                stateNow() == ConnectionState.CONNECTED &&
                    info.dnsOnly
            // DNS-only PASS needs a live answer from
            // the chosen resolver (v0.7.23), not state
            // alone.
            val dnsOnlyProbeMs = if (dnsOnlyConnected) {
                // AUTO resolves via effective() (v0.7.26):
                // byId(AUTO)=null false-FAILed healthy DNS-only.
                DnsServices.effective(
                    Prefs.dnsServiceId, Prefs.dnsAutoPickedId,
                ).let {
                        DnsPing.measureServiceMs(
                            it, samples = 1, timeoutMs = 4_000,
                        )
                    }
            } else {
                null
            }
            onStep(
                DiagStep(
                    R.string.diag_dns_only,
                    when {
                        dnsOnlyConnected &&
                            dnsOnlyProbeMs != null ->
                            DiagStep.Status.PASS
                        dnsOnlyConnected ->
                            DiagStep.Status.FAIL
                        else -> DiagStep.Status.SKIP
                    },
                    detail = if (dnsOnlyConnected) {
                        app.getString(
                            R.string.diag_dns_only_connected,
                            info.dnsServiceName ?: "?",
                        )
                    } else {
                        app.getString(R.string.diag_dns_only_skip)
                    },
                    techDetail = "dnsOnly=$dnsOnlyConnected " +
                        "service=${info.dnsServiceName}",
                ),
            )
            onStep(
                DiagStep(
                    R.string.diag_psiphon,
                    DiagStep.Status.SKIP,
                    detail = app.getString(
                        R.string.loc_psiphon_desc,
                    ),
                    techDetail = "not embedded; sponsor " +
                        "permission pending",
                ),
            )
        }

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
                methodRes == R.string.method_vpnbook ||
                methodRes == R.string.method_sstp ||
                methodRes == R.string.method_softether -> onStep(
                DiagStep(
                    R.string.diag_forwarder, DiagStep.Status.SKIP,
                    detail = app.getString(R.string.diag_skip_connected),
                    techDetail = "OpenVPN/SSTP/SoftEther owns the TUN; tunnel step covers it",
                )
            )
            else -> {
                val port = when (methodRes) {
                    R.string.method_tor -> Config.TOR_SOCKS_PORT
                    R.string.method_byedpi -> Config.BYEDPI_SOCKS_PORT
                    R.string.method_xray,
                    R.string.method_config_chain,
                    R.string.method_config_direct,
                    R.string.method_vpnbook_outline ->
                        Config.XRAY_SOCKS_PORT
                    else -> Config.AETHER_SOCKS_PORT
                }
                val dnsService = DnsServices.effective(
                    Prefs.dnsServiceId, Prefs.dnsAutoPickedId,
                )
                val result = ForwarderSelfTest.run(
                    proxyPort = port,
                    // Chosen service only, no Cloudflare
                    // substitution (v0.7.13).
                    dnsDohUrl = if (methodRes == R.string.method_tor) null
                        else dnsService?.dohUrl,
                    dnsDohIp = if (methodRes == R.string.method_tor) {
                        null
                    } else {
                        dnsService?.dohIp ?: dnsService?.primary
                    },
                    dnsResolverIp = if (
                        methodRes == R.string.method_tor
                    ) null else dnsService?.primary,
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
                                " • " + app.getString(
                                    R.string.diag_https_single_ms,
                                    result.latencyMs.toInt(),
                                )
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

    /**
     * DNS/TCP/TLS stage timings for one host (v0.6.4):
     * DoH-IP resolution, TCP connect to the resolved IP,
     * TLS handshake with real SNI. Null stage = failed;
     * later stages are not attempted after a failure.
     */
    private fun endpointStages(
        host: String,
    ): List<Pair<String, Long?>> {
        var started = System.currentTimeMillis()
        val ip = try {
            ResolverRacer
                .resolveA(host, timeoutMs = 4_000)
                .firstOrNull()
        } catch (_: Throwable) {
            null
        }
        val dnsMs = if (ip != null) {
            System.currentTimeMillis() - started
        } else {
            null
        }
        if (ip == null) {
            // -1 = not attempted (v0.7.11 audit): rendered
            // SKIP, never "failed".
            return listOf("DNS" to null, "TCP" to -1L, "TLS" to -1L)
        }
        val port = 443
        started = System.currentTimeMillis()
        val tcpMs = try {
            Socket().use { socket ->
                socket.connect(InetSocketAddress(ip, port), 4_000)
                System.currentTimeMillis() - started
            }
        } catch (_: Throwable) {
            null
        }
        if (tcpMs == null) {
            return listOf(
                "DNS" to dnsMs, "TCP" to null, "TLS" to -1L,
            )
        }
        started = System.currentTimeMillis()
        val tlsMs = try {
            val factory = javax.net.ssl.SSLSocketFactory
                .getDefault() as javax.net.ssl.SSLSocketFactory
            (factory.createSocket() as javax.net.ssl.SSLSocket)
                .use { socket ->
                    socket.connect(InetSocketAddress(ip, 443), 4_000)
                    socket.soTimeout = 4_000
                    socket.sslParameters =
                        javax.net.ssl.SSLParameters().apply {
                            serverNames = listOf(
                                javax.net.ssl.SNIHostName(host),
                            )
                            // Hostname verification
                            // (v0.7.23): handshake alone
                            // accepted any cert for the IP.
                            endpointIdentificationAlgorithm =
                                "HTTPS"
                        }
                    socket.startHandshake()
                    System.currentTimeMillis() - started
                }
        } catch (_: Throwable) {
            null
        }
        return listOf("DNS" to dnsMs, "TCP" to tcpMs, "TLS" to tlsMs)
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
        body.lineSequence().take(32)
            .mapNotNull { line ->
                val idx = line.indexOf('=')
                if (idx > 0) {
                    line.substring(0, idx).take(64) to
                        line.substring(idx + 1).take(128)
                } else {
                    null
                }
            }
            .toMap()
}
