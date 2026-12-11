package app.wallweb.vpn.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkRequest
import android.net.NetworkCapabilities
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.util.Log
import androidx.core.app.NotificationCompat
import app.wallweb.vpn.Config
import app.wallweb.vpn.CrashLog
import app.wallweb.vpn.DiagLog
import app.wallweb.vpn.ConnectStage
import app.wallweb.vpn.ConnectionInfo
import app.wallweb.vpn.ConnectionState
import app.wallweb.vpn.LocationKind
import app.wallweb.vpn.Locations
import app.wallweb.vpn.MainActivity
import app.wallweb.vpn.NetworkIdentity
import app.wallweb.vpn.Prefs
import app.wallweb.vpn.RouteProbeUi
import app.wallweb.vpn.R
import app.wallweb.vpn.VpnState
import app.wallweb.vpn.engine.AutoBestPolicy
import app.wallweb.vpn.engine.Candidate
import app.wallweb.vpn.engine.Candidates
import app.wallweb.vpn.dns.DnsServices
import app.wallweb.vpn.routing.IranRoutes
import app.wallweb.vpn.byedpi.ByeDpiProcess
import app.wallweb.vpn.byedpi.ByeDpiStrategies
import app.wallweb.vpn.engine.ProbeResult
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineExceptionHandler
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Real tunnel (phase 2):
 *
 *   apps -> VpnService TUN -> Tun2Socks -> SOCKS5 127.0.0.1:1819 -> Aether
 *   core child process (WARP MASQUE / WireGuard / nested foreign exit)
 *
 * Our own package is excluded from the VPN (addDisallowedApplication) so the
 * Aether child's sockets and our probes never loop into the TUN.
 *
 * Connect flow: auto-best picks a candidate (remembered winner first, else
 * probe in order with latency/throughput scoring), TUN is established only
 * after the tunnel proves itself with a real HTTPS request through SOCKS5,
 * then a monitor watches ping and fails over to the next candidate.
 */
class WallWebVpnService : VpnService() {

    private val scope = CoroutineScope(
        SupervisorJob() + Dispatchers.Main + CoroutineExceptionHandler { _, error ->
            if (error is CancellationException) return@CoroutineExceptionHandler
            Log.e(TAG, "connect path failed", error)
            CrashLog.record("WallWebVpnService coroutine", error)
            try {
                VpnState.updateInfo { it.copy(errorRes = R.string.error_connect_failed) }
                stopTunnel(userInitiated = false)
            } catch (_: Throwable) {
            }
        }
    )
    private var connectJob: Job? = null
    private var monitorJob: Job? = null
    private var statsJob: Job? = null
    private val cancelled = AtomicBoolean(false)

    private lateinit var aether: AetherProcess
    private var tunFd: ParcelFileDescriptor? = null
    private var tun2Socks: Tun2Socks? = null
    private var dnsForwarder: DnsOnlyForwarder? = null
    private var byeDpi: ByeDpiProcess? = null
    private var activeCandidate: Candidate? = null
    private var activeNetworkKey: String = "unknown"
    private var activeNetworkLabel: String = "—"
    private var connectGeneration = 0
    private var lastSwitchAtMs = 0L
    private var networkCheckJob: Job? = null
    private var reconnectJob: Job? = null
    private var networkCallback: ConnectivityManager.NetworkCallback? = null
    private var choiceDeferred: CompletableDeferred<String?>? = null

    override fun onCreate() {
        super.onCreate()
        aether = AetherProcess(this)
        registerNetworkWatcher()
    }

    /**
     * Network-change awareness: watch the physical (non-VPN) network. On a
     * Wi-Fi/mobile/SSID switch while connected, reconnect with that
     * network's remembered fastest method and say so plainly.
     */
    private fun registerNetworkWatcher() {
        try {
            val cm = getSystemService(ConnectivityManager::class.java) ?: return
            val request = NetworkRequest.Builder()
                .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                .build()
            val callback = object : ConnectivityManager.NetworkCallback() {
                override fun onAvailable(network: Network) = scheduleNetworkCheck()
                override fun onLost(network: Network) = scheduleNetworkCheck()
                override fun onCapabilitiesChanged(
                    network: Network,
                    caps: NetworkCapabilities,
                ) = scheduleNetworkCheck()
            }
            networkCallback = callback
            cm.registerNetworkCallback(request, callback)
        } catch (t: Throwable) {
            Log.w(TAG, "network watcher registration failed", t)
        }
    }

    private fun scheduleNetworkCheck() {
        if (VpnState.state.value == ConnectionState.DISCONNECTED) return
        networkCheckJob?.cancel()
        networkCheckJob = scope.launch {
            delay(NETWORK_DEBOUNCE_MS)
            try {
                handlePossibleNetworkChange()
            } catch (e: CancellationException) {
                throw e
            } catch (t: Throwable) {
                Log.e(TAG, "network change handling failed", t)
                CrashLog.record("networkChange", t)
            }
        }
    }

    private fun handlePossibleNetworkChange() {
        if (VpnState.state.value == ConnectionState.DISCONNECTED) return
        val snapshot = NetworkIdentity.snapshot(this)
        if (snapshot.key == activeNetworkKey) return
        DiagLog.log(
            "network changed",
            "from=$activeNetworkKey to=${snapshot.key} captive=${snapshot.captivePortal}"
        )
        if (snapshot.key == "none" || !snapshot.hasInternetCapability) {
            // No usable network right now: say so, wait for the next event
            // instead of probing endlessly.
            VpnState.updateInfo { it.copy(noticeRes = R.string.notice_network_waiting) }
            return
        }
        if (snapshot.captivePortal) {
            VpnState.updateInfo { it.copy(errorRes = R.string.error_captive_portal) }
            stopTunnel(userInitiated = false)
            return
        }
        if (VpnState.info.value.dnsOnly) {
            // DNS-only TUN keeps working across underlying network changes.
            activeNetworkKey = snapshot.key
            activeNetworkLabel = snapshot.label
            return
        }
        if (!Prefs.smartNetworkReconnect) {
            activeNetworkKey = snapshot.key
            activeNetworkLabel = snapshot.label
            VpnState.updateInfo { it.copy(noticeRes = R.string.notice_network_changed_manual) }
            return
        }
        reconnectForNetworkChange(snapshot)
    }

    private fun reconnectForNetworkChange(snapshot: NetworkIdentity.Snapshot) {
        if (reconnectJob?.isActive == true) return
        DiagLog.log("auto-reconnecting on new network", "network=${snapshot.key}")
        VpnState.updateInfo { it.copy(noticeRes = R.string.notice_network_reconnecting) }
        reconnectJob = scope.launch {
            try {
                teardownConnection(stopService = false)
                VpnState.set(ConnectionState.CONNECTING)
                VpnState.updateInfo { it.copy(noticeRes = R.string.notice_network_reconnecting) }
                delay(400)
                if (!cancelled.get() || VpnState.state.value == ConnectionState.DISCONNECTED) {
                    startTunnel(noticeRes = R.string.notice_network_reconnected)
                }
            } catch (e: CancellationException) {
                throw e
            } catch (t: Throwable) {
                Log.e(TAG, "network reconnect failed", t)
                CrashLog.record("networkReconnect", t)
                VpnState.updateInfo { it.copy(errorRes = R.string.error_connect_failed) }
                stopTunnel(userInitiated = false)
            }
        }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        try {
            when (intent?.action) {
                ACTION_STOP -> {
                    stopTunnel(userInitiated = true)
                    return START_NOT_STICKY
                }
                ACTION_CHOOSE_ROUTE -> {
                    val chosen = intent.getStringExtra(EXTRA_CANDIDATE_ID)
                    DiagLog.log("user picked tested method", "method=$chosen")
                    choiceDeferred?.complete(chosen)
                    return START_STICKY
                }
                ACTION_START_DNS -> {
                    // Foreground first: startForegroundService gives ~5s to
                    // call startForeground or Android kills the app.
                    startForegroundSafe(connected = false, dnsOnly = true)
                    startDnsOnly()
                }
                else -> {
                    startForegroundSafe(connected = false)
                    startTunnel()
                }
            }
        } catch (t: Throwable) {
            Log.e(TAG, "onStartCommand failed", t)
            CrashLog.record("onStartCommand action=${intent?.action}", t)
            try {
                VpnState.updateInfo { it.copy(errorRes = R.string.error_connect_failed) }
                stopTunnel(userInitiated = false)
            } catch (_: Throwable) {
            }
            return START_NOT_STICKY
        }
        return START_STICKY
    }

    /**
     * startForeground with the runtime type Android 14+ (targetSdk 34+)
     * requires: declaring foregroundServiceType in the manifest alone
     * throws MissingForegroundServiceTypeException on API 34+ — the
     * v0.2.0 crash a few seconds after tapping Connect. Never throws.
     */
    private fun startForegroundSafe(connected: Boolean, dnsOnly: Boolean = false) {
        try {
            val notification = buildNotification(connected = connected, dnsOnly = dnsOnly)
            if (Build.VERSION.SDK_INT >= 34) {
                startForeground(
                    NOTIF_ID, notification,
                    ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE,
                )
            } else {
                startForeground(NOTIF_ID, notification)
            }
        } catch (t: Throwable) {
            Log.e(TAG, "startForeground failed", t)
            CrashLog.record("startForeground connected=$connected dnsOnly=$dnsOnly", t)
            // Last resort: plain 2-arg call so the FGS deadline is met.
            try {
                startForeground(NOTIF_ID, buildNotification(connected = connected, dnsOnly = dnsOnly))
            } catch (_: Throwable) {
            }
        }
    }

    // ------------------------------------------------------------- connect

    private fun startTunnel(noticeRes: Int? = null) {
        if (connectJob?.isActive == true || VpnState.state.value == ConnectionState.CONNECTED) return
        val generation = ++connectGeneration
        cancelled.set(false)
        VpnState.clearError()
        VpnState.set(ConnectionState.CONNECTING)
        DiagLog.log(
            "connect tapped",
            "location=${Prefs.selectedLocationId} mode=${Prefs.warpMode} byedpi=${Prefs.byeDpiEnabled}"
        )
        val snapshot = NetworkIdentity.snapshot(this)
        if (snapshot.key == "none" || !snapshot.hasInternetCapability) {
            DiagLog.log("no active network")
            VpnState.updateInfo { it.copy(errorRes = R.string.error_no_internet) }
            stopTunnel(userInitiated = false)
            return
        }
        if (snapshot.captivePortal) {
            // Hotel/café sign-in page: probing would never succeed. Guide
            // the user to finish the portal sign-in first.
            DiagLog.log("captive portal detected", "network=${snapshot.key}")
            VpnState.updateInfo { it.copy(errorRes = R.string.error_captive_portal) }
            stopTunnel(userInitiated = false)
            return
        }
        if (!Prefs.byeDpiEnabled && !aether.binaryFile().exists()) {
            // No arm64 Aether binary on this device (armv7/x86): say so
            // honestly instead of probing candidates that cannot start.
            CrashLog.note(
                "libaether.so missing: nativeLibraryDir=" +
                    "${applicationInfo.nativeLibraryDir} abis=${Build.SUPPORTED_ABIS.joinToString(",")}"
            )
            VpnState.updateInfo { it.copy(errorRes = R.string.error_core_missing) }
            stopTunnel(userInitiated = false)
            return
        }

        val location = Locations.byId(Prefs.selectedLocationId)
        val mode = Prefs.warpModeEnum
        val candidates = Candidates.forSelection(location.kind, mode)
        val fallbackCandidates = Candidates.fallbackFor(location.kind, mode)
        activeNetworkKey = snapshot.key
        activeNetworkLabel = snapshot.label
        val autoBest = mode == app.wallweb.vpn.WarpMode.AUTO
        VpnState.updateInfo {
            it.copy(
                stage = if (autoBest) ConnectStage.FINDING_BEST else ConnectStage.CONNECTING,
                probeResults = emptyList(),
                awaitingChoice = false,
                noticeRes = noticeRes,
            )
        }

        connectJob = scope.launch {
          try {
            val extraResults = mutableListOf<RouteProbeUi>()
            var byeProbeResult: TunnelProbe? = null
            // ByeDPI light mode first (if enabled): probe strategies on this
            // network; fail through to Aether when none passes. In
            // ask-after-test mode it becomes one tested method among the
            // Aether routes and the user picks.
            if (Prefs.byeDpiEnabled) {
                DiagLog.log("ByeDPI probing strategies")
                VpnState.updateInfo { it.copy(stage = ConnectStage.BYEDPI_PROBING) }
                val probed = withContext(Dispatchers.IO) {
                    val strategies = ByeDpiStrategies.refresh(this@WallWebVpnService)
                    ByeDpiProcess.probe(
                        this@WallWebVpnService, strategies,
                        Prefs.byeDpiBest(activeNetworkKey),
                    )
                }
                if (cancelled.get() || generation != connectGeneration) {
                    probed?.first?.stop()
                    return@launch
                }
                if (probed != null) {
                    byeDpi = probed.first
                    Prefs.rememberByeDpiBest(activeNetworkKey, probed.second)
                    val byeProbe = withContext(Dispatchers.IO) {
                        TunnelProber.probeOnce(timeoutMs = 8_000, port = Config.BYEDPI_SOCKS_PORT)
                    }
                    byeProbeResult = byeProbe
                    extraResults += RouteProbeUi(
                        candidateId = "byedpi",
                        methodNameRes = R.string.method_byedpi,
                        success = byeProbe.success,
                        pingMs = byeProbe.latencyMs.takeIf { byeProbe.success },
                        exitCountry = byeProbe.exitCountry,
                        failureReasonRes = if (byeProbe.success) null
                            else R.string.probe_fail_timeout,
                    )
                    if (!Prefs.askAfterTest && byeProbe.success) {
                        // Auto mode keeps the old light-mode-first behavior.
                        if (!establishTun(Config.BYEDPI_SOCKS_PORT)) {
                            VpnState.updateInfo { it.copy(errorRes = R.string.error_tun_failed) }
                            stopTunnel(userInitiated = false)
                            return@launch
                        }
                        Prefs.recordSuccess(
                            activeNetworkKey, activeNetworkLabel, "byedpi",
                            location.id, byeProbe.latencyMs, 0,
                        )
                        VpnState.setInfo(
                            ConnectionInfo(
                                methodNameRes = R.string.method_byedpi,
                                pingMs = byeProbe.latencyMs,
                                stage = ConnectStage.NONE,
                                exitCountry = byeProbe.exitCountry,
                                noticeRes = noticeRes,
                                probeResults = extraResults.map {
                                    it.copy(winner = it.candidateId == "byedpi")
                                },
                            )
                        )
                        VpnState.set(ConnectionState.CONNECTED)
                        startForegroundSafe(connected = true)
                        startStats()
                        return@launch
                    }
                    if (!byeProbe.success) {
                        Prefs.recordFailure(activeNetworkKey, "byedpi", location.id)
                    }
                } else {
                    extraResults += RouteProbeUi(
                        candidateId = "byedpi",
                        methodNameRes = R.string.method_byedpi,
                        success = false,
                        failureReasonRes = R.string.probe_fail_timeout,
                    )
                    Prefs.recordFailure(activeNetworkKey, "byedpi", location.id)
                }
                DiagLog.log("ByeDPI: no strategy passed, trying Aether")
                Log.i(TAG, "ByeDPI: no strategy passed, falling through to Aether")
                VpnState.updateInfo {
                    it.copy(stage = if (autoBest) ConnectStage.FINDING_BEST else ConnectStage.CONNECTING)
                }
            }
            val outcome = withContext(Dispatchers.IO) {
                pickCandidate(candidates, fallbackCandidates, location.kind, extraResults)
            }
            if (cancelled.get() || generation != connectGeneration) return@launch
            if (outcome.useByeDpi) {
                val byeProbe = byeProbeResult
                if (!establishTun(Config.BYEDPI_SOCKS_PORT)) {
                    VpnState.updateInfo { it.copy(errorRes = R.string.error_tun_failed) }
                    stopTunnel(userInitiated = false)
                    return@launch
                }
                if (byeProbe != null && byeProbe.success) {
                    Prefs.recordSuccess(
                        activeNetworkKey, activeNetworkLabel, "byedpi",
                        location.id, byeProbe.latencyMs, 0,
                    )
                }
                VpnState.updateInfo {
                    it.copy(
                        methodNameRes = R.string.method_byedpi,
                        pingMs = byeProbe?.latencyMs?.takeIf { byeProbe.success },
                        stage = ConnectStage.NONE,
                        exitCountry = byeProbe?.exitCountry,
                        awaitingChoice = false,
                    )
                }
                VpnState.set(ConnectionState.CONNECTED)
                DiagLog.log("connected", "method=byedpi (user pick)")
                startForegroundSafe(connected = true)
                startStats()
                return@launch
            }
            // Aether winner: ByeDPI light process is no longer needed.
            try { byeDpi?.stop() } catch (_: Throwable) {}
            byeDpi = null
            val winner = outcome.winner
            if (winner == null) {
                Log.w(TAG, "no candidate connected")
                DiagLog.log("all routes failed", "core tail=${aether.logTail().takeLast(3)}")
                VpnState.updateInfo { it.copy(errorRes = R.string.error_all_routes_failed) }
                stopTunnel(userInitiated = false)
                return@launch
            }
            activeCandidate = winner.candidate
            Prefs.recordSuccess(
                activeNetworkKey, activeNetworkLabel, winner.candidate.id,
                if (winner.fellBack) "warp" else location.id,
                winner.latencyMs, winner.connectDurationMs,
            )
            if (!establishTun()) {
                VpnState.updateInfo { it.copy(errorRes = R.string.error_tun_failed) }
                stopTunnel(userInitiated = false)
                return@launch
            }
            VpnState.updateInfo {
                it.copy(
                    methodNameRes = winner.candidate.plainNameRes,
                    pingMs = winner.latencyMs,
                    stage = ConnectStage.NONE,
                    exitCountry = winner.exitCountry,
                    noticeRes = when {
                        winner.fellBack -> R.string.notice_fell_back_nearest
                        outcome.choiceTimedOut -> R.string.notice_choice_timeout
                        else -> noticeRes
                    },
                    awaitingChoice = false,
                )
            }
            VpnState.set(ConnectionState.CONNECTED)
            DiagLog.log(
                "connected",
                "method=${winner.candidate.id} ping=${winner.latencyMs}ms fellBack=${winner.fellBack}"
            )
            startForegroundSafe(connected = true)
            startMonitor(candidates + fallbackCandidates)
            startStats()
          } catch (e: CancellationException) {
            throw e
          } catch (t: Throwable) {
            Log.e(TAG, "connect failed", t)
            CrashLog.record("connectJob", t)
            VpnState.updateInfo { it.copy(errorRes = R.string.error_connect_failed) }
            stopTunnel(userInitiated = false)
          }
        }
    }

    /** Outcome of probing: an Aether winner (process running) or ByeDPI. */
    private data class PickOutcome(
        val winner: ProbeResult? = null,
        val useByeDpi: Boolean = false,
        val choiceTimedOut: Boolean = false,
    )

    /**
     * Probe methods/routes and pick one (v0.2.3, Farham's request):
     * every candidate in the ladder is tested (sequentially — parallel
     * Aether instances would share one identity/config, which is not safe),
     * results with pings are published live to Home, then:
     * - ask-after-test ON: a sheet shows connected methods + pings (failed
     *   greyed with a short reason, remembered-fastest marked recommended)
     *   and the user taps one; no tap within [CHOICE_TIMEOUT_MS] connects
     *   the fastest automatically.
     * - auto (default): fastest ping connects by itself at the end; the
     *   tested results stay visible on Home with the winner marked.
     *
     * Bounds: probing + winner restart fit the v0.2.2 overall budget
     * ([AutoBestPolicy.TOTAL_BUDGET_MS]); remembered-fastest is probed
     * first; after the first success, remaining routes get a shorter cap.
     * Outside Iran probes nested routes first and only probes the
     * WARP-nearest fallback if neither proves a foreign exit.
     * Leaves the winner's Aether process running. IO dispatcher.
     */
    private suspend fun pickCandidate(
        candidates: List<Candidate>,
        fallbackCandidates: List<Candidate>,
        locationKind: LocationKind,
        extraResults: List<RouteProbeUi> = emptyList(),
    ): PickOutcome {
        val startedAt = System.currentTimeMillis()
        val hardDeadline = startedAt + AutoBestPolicy.TOTAL_BUDGET_MS
        val probingDeadline = hardDeadline - RESTART_BUDGET_MS
        val primaryDeadline = if (fallbackCandidates.isEmpty()) probingDeadline
            else minOf(probingDeadline, startedAt + 100_000)
        val attemptTotal = candidates.size + fallbackCandidates.size + extraResults.size
        var attempt = extraResults.size
        val results = extraResults.toMutableList()
        val learnedBestId = Prefs.bestForNetwork(activeNetworkKey)?.record?.candidateId
        var lastProbedId: String? = null

        fun publish(winnerId: String? = null, awaiting: Boolean = false) {
            val fastestId = results.filter { it.success }
                .minByOrNull { it.pingMs ?: Long.MAX_VALUE }?.candidateId
            val recommendedId = learnedBestId?.takeIf { id ->
                results.any { it.candidateId == id && it.success }
            } ?: fastestId
            VpnState.updateInfo {
                it.copy(
                    probeResults = results.map { r ->
                        r.copy(
                            recommended = r.candidateId == recommendedId,
                            winner = r.candidateId == winnerId,
                        )
                    },
                    awaitingChoice = awaiting,
                    stage = if (awaiting) ConnectStage.AWAITING_CHOICE else it.stage,
                )
            }
        }
        publish()

        suspend fun probeLadder(
            ladder: List<Candidate>,
            deadline: Long,
            fellBack: Boolean,
        ): List<ProbeResult> {
            val locationId = if (fellBack) "warp" else Prefs.selectedLocationId
            val rankedIds = Prefs.rankCandidates(
                activeNetworkKey, locationId, ladder.map { it.id }
            )
            val ordered = rankedIds.mapNotNull { id -> ladder.firstOrNull { it.id == id } }
            if (ordered != ladder) {
                DiagLog.log(
                    "learned route order",
                    "network=$activeNetworkKey order=${ordered.map { it.id }}"
                )
            }
            val probed = mutableListOf<ProbeResult>()
            var anySuccess = results.any { it.success }
            for ((index, candidate) in ordered.withIndex()) {
                if (cancelled.get()) break
                val remaining = deadline - System.currentTimeMillis()
                if (remaining < MIN_ROUTE_BUDGET_MS) {
                    results += RouteProbeUi(
                        candidateId = candidate.id,
                        methodNameRes = candidate.plainNameRes,
                        success = false,
                        failureReasonRes = R.string.probe_fail_skipped,
                    )
                    publish()
                    continue
                }
                attempt++
                VpnState.updateInfo {
                    it.copy(
                        stage = if (fellBack) ConnectStage.FALLBACK else ConnectStage.TRYING_ROUTE,
                        attemptMethodRes = candidate.plainNameRes,
                        attemptIndex = attempt,
                        attemptTotal = attemptTotal,
                    )
                }
                val left = ordered.size - index
                val fairShare = remaining / left
                var budget = minOf(
                    if (candidate.id == learnedBestId) AutoBestPolicy.REMEMBERED_BUDGET_MS
                    else candidate.budgetMs,
                    maxOf(fairShare, MIN_ROUTE_BUDGET_MS),
                    remaining,
                )
                if (anySuccess) budget = minOf(budget, 30_000)
                val result = tryCandidate(candidate, budget).copy(fellBack = fellBack)
                lastProbedId = candidate.id
                if (cancelled.get()) {
                    aether.stop()
                    break
                }
                probed += result
                results += RouteProbeUi(
                    candidateId = candidate.id,
                    methodNameRes = candidate.plainNameRes,
                    success = result.success,
                    pingMs = result.latencyMs.takeIf { result.success },
                    exitCountry = result.exitCountry,
                    failureReasonRes = result.failureReasonRes,
                )
                publish()
                if (result.success) {
                    anySuccess = true
                    // Keep the process only if this is the last route to
                    // probe; otherwise stop it to test the next method.
                    if (index != ordered.lastIndex) aether.stop()
                } else {
                    aether.stop()
                    Prefs.recordFailure(activeNetworkKey, candidate.id, locationId)
                }
            }
            return probed
        }

        var probed = probeLadder(candidates, primaryDeadline, fellBack = false)
        if (cancelled.get()) return PickOutcome()
        if (probed.none { it.success } && fallbackCandidates.isNotEmpty()) {
            DiagLog.log(
                "primary routes failed, probing fallback",
                "location=$locationKind elapsed=${System.currentTimeMillis() - startedAt}ms"
            )
            probed = probeLadder(fallbackCandidates, probingDeadline, fellBack = true)
            if (cancelled.get()) return PickOutcome()
        }

        val successes = probed.filter { it.success }
            .sortedBy { it.latencyMs }
        val byeSuccess = results.firstOrNull { it.candidateId == "byedpi" && it.success }
        if (successes.isEmpty() && byeSuccess == null) {
            publish()
            return PickOutcome()
        }

        // Decide: user pick (ask mode) or fastest (auto).
        var choiceTimedOut = false
        val chosenId: String = if (Prefs.askAfterTest && results.size > 1) {
            val deferred = CompletableDeferred<String?>()
            choiceDeferred = deferred
            publish(awaiting = true)
            DiagLog.log("awaiting user method pick", "results=${results.map { it.candidateId to it.pingMs }}")
            val picked = withTimeoutOrNull(CHOICE_TIMEOUT_MS) { deferred.await() }
            choiceDeferred = null
            if (cancelled.get()) return PickOutcome()
            if (picked == null || results.none { it.candidateId == picked && it.success }) {
                choiceTimedOut = true
                // Fastest overall (ByeDPI ping is not comparable to a tunnel
                // ping, so auto-pick prefers Aether when it connected).
                successes.firstOrNull()?.candidate?.id ?: "byedpi"
            } else {
                picked
            }
        } else {
            successes.firstOrNull()?.candidate?.id ?: "byedpi"
        }

        if (chosenId == "byedpi") {
            publish(winnerId = "byedpi")
            return PickOutcome(useByeDpi = true, choiceTimedOut = choiceTimedOut)
        }

        // Connect with the chosen method; if restarting it fails, fall to
        // the next-fastest tested method instead of giving up.
        val orderedChoices = successes.sortedWith(
            compareBy<ProbeResult> { if (it.candidate.id == chosenId) 0 else 1 }
                .thenBy { it.latencyMs }
        )
        for (choice in orderedChoices) {
            if (cancelled.get()) return PickOutcome()
            publish(winnerId = choice.candidate.id)
            if (choice.candidate.id == lastProbedId && aether.isRunning) {
                DiagLog.log("connecting with tested method", "method=${choice.candidate.id} ping=${choice.latencyMs}ms")
                return PickOutcome(winner = choice, choiceTimedOut = choiceTimedOut)
            }
            aether.stop()
            VpnState.updateInfo {
                it.copy(
                    stage = ConnectStage.TRYING_ROUTE,
                    attemptMethodRes = choice.candidate.plainNameRes,
                    awaitingChoice = false,
                )
            }
            val restarted = tryCandidate(choice.candidate, RESTART_BUDGET_MS)
                .copy(fellBack = choice.fellBack)
            if (restarted.success) {
                DiagLog.log(
                    "connecting with tested method",
                    "method=${choice.candidate.id} ping=${restarted.latencyMs}ms"
                )
                return PickOutcome(winner = restarted, choiceTimedOut = choiceTimedOut)
            }
            aether.stop()
            Prefs.recordFailure(
                activeNetworkKey, choice.candidate.id,
                if (choice.fellBack) "warp" else Prefs.selectedLocationId,
            )
        }
        publish()
        return PickOutcome(choiceTimedOut = choiceTimedOut)
    }

    /** Start Aether with [candidate], wait for proof, measure. IO thread. */
    private suspend fun tryCandidate(candidate: Candidate, budgetMs: Long): ProbeResult {
        val attemptStartedAt = System.currentTimeMillis()
        DiagLog.log("trying route ${candidate.id}", "budget=${budgetMs}ms")
        Log.i(TAG, "trying candidate ${candidate.id} (budget ${budgetMs}ms)")
        if (!aether.start(candidate.aetherArgs, candidate.exitLoc)) {
            return ProbeResult(
                candidate, success = false,
                failureReasonRes = R.string.probe_fail_core,
                connectDurationMs = System.currentTimeMillis() - attemptStartedAt,
            )
        }
        val probe = TunnelProber.awaitReady(budgetMs, stillAlive = { aether.isRunning }, cancelled)
        if (!probe.success) {
            Log.w(TAG, "candidate ${candidate.id} failed; log tail: ${aether.logTail().takeLast(3)}")
            DiagLog.log("route ${candidate.id} failed", "core tail=${aether.logTail().takeLast(3)}")
            return ProbeResult(
                candidate, success = false,
                failureReasonRes = if (aether.isRunning) R.string.probe_fail_timeout
                    else R.string.probe_fail_core,
                connectDurationMs = System.currentTimeMillis() - attemptStartedAt,
            )
        }
        if (candidate.foreignExit && probe.exitCountry.equals("IR", ignoreCase = true)) {
            // --exit-loc should have prevented this; never claim foreign
            // while the exit is still Iran.
            DiagLog.log("route ${candidate.id} exit still IR, rejecting")
            return ProbeResult(
                candidate, success = false,
                failureReasonRes = R.string.probe_fail_exit_ir,
                connectDurationMs = System.currentTimeMillis() - attemptStartedAt,
            )
        }
        // Accept immediately: extra latency/throughput sampling here only
        // delayed "Connected" (up to ~30s in v0.2.1). Monitor refreshes ping.
        DiagLog.log(
            "route ${candidate.id} connected",
            "ping=${probe.latencyMs}ms exit=${probe.exitCountry}"
        )
        Log.i(TAG, "candidate ${candidate.id} OK ping=${probe.latencyMs}ms loc=${probe.exitCountry}")
        return ProbeResult(
            candidate = candidate,
            success = true,
            latencyMs = probe.latencyMs,
            exitCountry = probe.exitCountry,
            connectDurationMs = System.currentTimeMillis() - attemptStartedAt,
        )
    }

    private fun establishTun(proxyPort: Int = Config.AETHER_SOCKS_PORT): Boolean {
      return try {
        val builder = Builder()
            .setSession(getString(R.string.app_name))
            .setMtu(TUN_MTU)
            .addAddress(TUN_ADDRESS, 32)
            .addRoute("0.0.0.0", 0)
            .addDnsServer(dnsService().primary)
            .addDnsServer(dnsService().secondary)
            .setBlocking(true)
        try {
            // Exclude ourselves: Aether child + probes must not loop into TUN.
            builder.addDisallowedApplication(packageName)
        } catch (e: PackageManager.NameNotFoundException) {
            Log.w(TAG, "addDisallowedApplication failed", e)
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            builder.setMetered(false)
        }
        val fd = builder.establish() ?: return false
        tunFd = fd
        IranRoutes.load(this)
        tun2Socks = Tun2Socks(fd, "127.0.0.1", proxyPort) { address ->
            Prefs.smartRouting && IranRoutes.isIranian(address)
        }.also { it.start() }
        DiagLog.log("TUN established", "proxyPort=$proxyPort")
        true
      } catch (t: Throwable) {
        Log.e(TAG, "establishTun failed", t)
        CrashLog.record("establishTun proxyPort=$proxyPort", t)
        false
      }
    }

    // ------------------------------------------------------------- monitor

    private fun startMonitor(candidates: List<Candidate>) {
        monitorJob?.cancel()
        monitorJob = scope.launch {
            var badSamples = 0
            var failures = 0
            while (isActive && !cancelled.get()) {
              try {
                // Battery-aware: monitor half as often on low battery/saver.
                val constrained = Prefs.batteryAware &&
                    NetworkIdentity.batteryConstrained(this@WallWebVpnService)
                delay(if (constrained) MONITOR_INTERVAL_BATTERY_MS else MONITOR_INTERVAL_MS)
                if (VpnState.state.value != ConnectionState.CONNECTED) continue
                val probe = withContext(Dispatchers.IO) {
                    TunnelProber.probeOnce(timeoutMs = if (constrained) 6_000 else 10_000)
                }
                if (cancelled.get()) break
                if (probe.success) {
                    failures = 0
                    VpnState.updateInfo {
                        it.copy(pingMs = probe.latencyMs, exitCountry = probe.exitCountry ?: it.exitCountry)
                    }
                    // Hysteresis: very bad ping counts double, good ping
                    // resets, middling ping only decays the counter.
                    badSamples = when {
                        probe.latencyMs > 1_200 -> badSamples + 2
                        probe.latencyMs > AutoBestPolicy.FAILOVER_PING_MS -> badSamples + 1
                        probe.latencyMs < 500 -> 0
                        else -> (badSamples - 1).coerceAtLeast(0)
                    }
                } else {
                    failures++
                    badSamples++
                }
                val coreDied = !aether.isRunning
                val tunnelDead = coreDied || failures >= 2
                val degraded = badSamples >= AutoBestPolicy.FAILOVER_SAMPLES
                if (!tunnelDead && !degraded) continue
                if (degraded && !tunnelDead && !Prefs.smartAutoSwitch) {
                    // User turned auto-switch off: warn plainly, stay put.
                    VpnState.updateInfo { it.copy(noticeRes = R.string.notice_quality_weak) }
                    badSamples = 0
                    continue
                }
                val sinceSwitch = System.currentTimeMillis() - lastSwitchAtMs
                if (degraded && !tunnelDead && sinceSwitch < SWITCH_COOLDOWN_MS) {
                    // Anti-flap cooldown: a slow-but-alive tunnel gets time
                    // to recover instead of bouncing between methods.
                    DiagLog.log("quality degraded but in switch cooldown", "sinceSwitch=${sinceSwitch}ms")
                    badSamples = 0
                    continue
                }
                DiagLog.log(
                    "connection degraded, switching route",
                    "coreDied=$coreDied failures=$failures badSamples=$badSamples"
                )
                Log.w(TAG, "failover: coreDied=$coreDied failures=$failures bad=$badSamples")
                VpnState.updateInfo { it.copy(noticeRes = R.string.notice_quality_switching) }
                failover(candidates)
                badSamples = 0
                failures = 0
              } catch (e: CancellationException) {
                throw e
              } catch (t: Throwable) {
                Log.e(TAG, "monitor iteration failed", t)
                CrashLog.record("monitor", t)
              }
            }
        }
    }

    /** Restart Aether with the next candidate; TUN stays up throughout. */
    private suspend fun failover(candidates: List<Candidate>) {
        val current = activeCandidate
        lastSwitchAtMs = System.currentTimeMillis()
        // Next-best by learned score for this network; current method last.
        val others = candidates.filter { it != current }
        val rankedIds = Prefs.rankCandidates(
            activeNetworkKey, Prefs.selectedLocationId, others.map { it.id }
        )
        val rotated = rankedIds.mapNotNull { id -> others.firstOrNull { it.id == id } } +
            listOfNotNull(current)
        VpnState.updateInfo { it.copy(stage = ConnectStage.FINDING_BEST) }
        val winner = withContext(Dispatchers.IO) {
            aether.stop()
            var found: ProbeResult? = null
            for ((index, candidate) in rotated.withIndex()) {
                if (cancelled.get()) break
                VpnState.updateInfo {
                    it.copy(
                        stage = ConnectStage.TRYING_ROUTE,
                        attemptMethodRes = candidate.plainNameRes,
                        attemptIndex = index + 1,
                        attemptTotal = rotated.size,
                    )
                }
                val result = tryCandidate(candidate, candidate.budgetMs)
                if (result.success) {
                    found = result
                    break
                }
                aether.stop()
                Prefs.recordFailure(activeNetworkKey, candidate.id, Prefs.selectedLocationId)
            }
            found
        }
        if (cancelled.get()) return
        if (winner == null) {
            DiagLog.log("failover: no route reconnected")
            VpnState.updateInfo { it.copy(errorRes = R.string.error_all_routes_failed) }
            stopTunnel(userInitiated = false)
            return
        }
        activeCandidate = winner.candidate
        Prefs.recordSuccess(
            activeNetworkKey, activeNetworkLabel, winner.candidate.id,
            if (winner.candidate.foreignExit) "foreign" else Prefs.selectedLocationId,
            winner.latencyMs, winner.connectDurationMs,
        )
        DiagLog.log("switched route", "method=${winner.candidate.id} ping=${winner.latencyMs}ms")
        VpnState.updateInfo {
            it.copy(
                methodNameRes = winner.candidate.plainNameRes,
                pingMs = winner.latencyMs,
                stage = ConnectStage.NONE,
                attemptMethodRes = null,
                exitCountry = winner.exitCountry ?: it.exitCountry,
                noticeRes = R.string.notice_quality_switched,
            )
        }
    }

    private fun startStats() {
        statsJob?.cancel()
        statsJob = scope.launch {
            var lastUp = 0L
            var lastDown = 0L
            var lastAt = System.currentTimeMillis()
            while (isActive && !cancelled.get()) {
                val constrained = Prefs.batteryAware &&
                    NetworkIdentity.batteryConstrained(this@WallWebVpnService)
                delay(if (constrained) 3_000 else 1_000)
                try {
                    val forwarder = tun2Socks ?: continue
                    val up = forwarder.bytesUp.get()
                    val down = forwarder.bytesDown.get()
                    val now = System.currentTimeMillis()
                    val elapsedSec = ((now - lastAt) / 1000.0).coerceAtLeast(0.1)
                    VpnState.updateInfo {
                        it.copy(
                            bytesUp = up,
                            bytesDown = down,
                            upBps = ((up - lastUp).coerceAtLeast(0) / elapsedSec).toLong(),
                            downBps = ((down - lastDown).coerceAtLeast(0) / elapsedSec).toLong(),
                        )
                    }
                    lastUp = up
                    lastDown = down
                    lastAt = now
                } catch (e: CancellationException) {
                    throw e
                } catch (_: Throwable) {
                }
            }
        }
    }

    // ------------------------------------------------------------- stop

    private fun stopTunnel(userInitiated: Boolean) {
        if (VpnState.state.value != ConnectionState.DISCONNECTED) {
            DiagLog.log(if (userInitiated) "disconnect tapped" else "connection stopped")
        }
        if (userInitiated) {
            try { networkCheckJob?.cancel() } catch (_: Throwable) {}
            try { reconnectJob?.cancel() } catch (_: Throwable) {}
        }
        teardownConnection(stopService = true)
    }

    /**
     * Tear the tunnel down. With stopService=false the foreground service
     * stays alive so a network-change reconnect can start immediately.
     */
    private fun teardownConnection(stopService: Boolean) {
        connectGeneration++
        cancelled.set(true)
        try { choiceDeferred?.cancel() } catch (_: Throwable) {}
        choiceDeferred = null
        try { connectJob?.cancel() } catch (_: Throwable) {}
        connectJob = null
        try { monitorJob?.cancel() } catch (_: Throwable) {}
        try { statsJob?.cancel() } catch (_: Throwable) {}
        try { tun2Socks?.stop() } catch (_: Throwable) {}
        tun2Socks = null
        try { dnsForwarder?.stop() } catch (_: Throwable) {}
        dnsForwarder = null
        try { tunFd?.close() } catch (_: Throwable) {}
        tunFd = null
        try { if (::aether.isInitialized) aether.stop() } catch (_: Throwable) {}
        try { byeDpi?.stop() } catch (_: Throwable) {}
        byeDpi = null
        activeCandidate = null
        VpnState.set(ConnectionState.DISCONNECTED)
        if (stopService) {
            try { stopForeground(STOP_FOREGROUND_REMOVE) } catch (_: Throwable) {}
            try { stopSelf() } catch (_: Throwable) {}
        }
    }

    // ------------------------------------------------------------- DNS only

    private fun dnsService() = DnsServices.effective(Prefs.dnsServiceId, Prefs.dnsAutoPickedId)

    /**
     * Lightweight DNS-only mode: TUN routes only the resolver IPs, queries
     * are forwarded directly. No Aether, no full tunnel — for gaming and
     * sanction-blocked services that only need a different resolver.
     */
    private fun startDnsOnly() {
        if (VpnState.state.value != ConnectionState.DISCONNECTED) {
            // Already running: foreground was (re)asserted in onStartCommand.
            return
        }
        val snapshot = NetworkIdentity.snapshot(this)
        if (snapshot.key == "none" || !snapshot.hasInternetCapability) {
            VpnState.updateInfo { it.copy(errorRes = R.string.error_no_internet) }
            stopTunnel(userInitiated = false)
            return
        }
        if (snapshot.captivePortal) {
            VpnState.updateInfo { it.copy(errorRes = R.string.error_captive_portal) }
            stopTunnel(userInitiated = false)
            return
        }
        activeNetworkKey = snapshot.key
        activeNetworkLabel = snapshot.label
        cancelled.set(false)
        VpnState.clearError()
        VpnState.set(ConnectionState.CONNECTING)
        val service = dnsService()
        val builder = Builder()
            .setSession(getString(R.string.app_name))
            .setMtu(TUN_MTU)
            .addAddress(TUN_ADDRESS, 32)
            .addRoute(service.primary, 32)
            .addRoute(service.secondary, 32)
            .addDnsServer(service.primary)
            .addDnsServer(service.secondary)
            .setBlocking(true)
        try {
            builder.addDisallowedApplication(packageName)
        } catch (e: PackageManager.NameNotFoundException) {
            Log.w(TAG, "addDisallowedApplication failed", e)
        }
        val fd = try {
            builder.establish()
        } catch (t: Throwable) {
            Log.e(TAG, "DNS-only establish failed", t)
            CrashLog.record("startDnsOnly establish", t)
            null
        }
        if (fd == null) {
            VpnState.updateInfo { it.copy(errorRes = R.string.error_tun_failed) }
            VpnState.set(ConnectionState.DISCONNECTED)
            stopSelf()
            return
        }
        tunFd = fd
        try {
            dnsForwarder = DnsOnlyForwarder(fd, service.primary, service.secondary).also { it.start() }
        } catch (t: Throwable) {
            Log.e(TAG, "DNS-only forwarder failed", t)
            CrashLog.record("startDnsOnly forwarder", t)
            VpnState.updateInfo { it.copy(errorRes = R.string.error_tun_failed) }
            stopTunnel(userInitiated = false)
            return
        }
        VpnState.setInfo(
            ConnectionInfo(
                methodNameRes = R.string.method_dns,
                dnsOnly = true,
                dnsServiceName = service.name,
            )
        )
        VpnState.set(ConnectionState.CONNECTED)
        DiagLog.log("DNS-only on", "service=${service.name}")
        startForegroundSafe(connected = true, dnsOnly = true)
    }

    override fun onRevoke() {
        stopTunnel(userInitiated = false)
        super.onRevoke()
    }

    override fun onDestroy() {
        cancelled.set(true)
        try {
            val cm = getSystemService(ConnectivityManager::class.java)
            networkCallback?.let { cm?.unregisterNetworkCallback(it) }
        } catch (_: Throwable) {}
        networkCallback = null
        try { networkCheckJob?.cancel() } catch (_: Throwable) {}
        try { reconnectJob?.cancel() } catch (_: Throwable) {}
        try { tun2Socks?.stop() } catch (_: Throwable) {}
        try { dnsForwarder?.stop() } catch (_: Throwable) {}
        try { tunFd?.close() } catch (_: Throwable) {}
        try { if (::aether.isInitialized) aether.stop() } catch (_: Throwable) {}
        try { byeDpi?.stop() } catch (_: Throwable) {}
        byeDpi = null
        if (VpnState.state.value != ConnectionState.DISCONNECTED) {
            VpnState.set(ConnectionState.DISCONNECTED)
        }
        super.onDestroy()
    }

    // ------------------------------------------------------------- helpers

    private fun buildNotification(connected: Boolean, dnsOnly: Boolean = false): Notification {
        val manager = getSystemService(NotificationManager::class.java)
        if (manager != null && Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val channel = NotificationChannel(
                CHANNEL_ID,
                getString(R.string.notif_channel_name),
                NotificationManager.IMPORTANCE_LOW,
            )
            try { manager.createNotificationChannel(channel) } catch (_: Throwable) {}
        }
        val openIntent = PendingIntent.getActivity(
            this, 0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE,
        )
        val stopIntent = PendingIntent.getService(
            this, 1,
            Intent(this, WallWebVpnService::class.java).setAction(ACTION_STOP),
            PendingIntent.FLAG_IMMUTABLE,
        )
        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setContentTitle(getString(R.string.app_name))
            .setContentText(
                getString(
                    when {
                        connected && dnsOnly -> R.string.notif_dns_connected
                        connected -> R.string.notif_connected
                        else -> R.string.notif_connecting
                    }
                )
            )
            .setSmallIcon(R.drawable.ic_power)
            .setContentIntent(openIntent)
            .addAction(0, getString(R.string.disconnect), stopIntent)
            .setOngoing(true)
            .build()
    }

    companion object {
        const val ACTION_START = "app.wallweb.vpn.START"
        const val ACTION_STOP = "app.wallweb.vpn.STOP"
        const val ACTION_START_DNS = "app.wallweb.vpn.START_DNS"
        const val ACTION_CHOOSE_ROUTE = "app.wallweb.vpn.CHOOSE_ROUTE"
        const val EXTRA_CANDIDATE_ID = "candidate_id"
        private const val TAG = "WallWebVpnService"
        private const val CHANNEL_ID = "vpn_status"
        private const val NOTIF_ID = 1
        private const val TUN_ADDRESS = "10.10.10.2"
        private const val TUN_MTU = 1400
        private const val MONITOR_INTERVAL_MS = 20_000L
        private const val MONITOR_INTERVAL_BATTERY_MS = 60_000L
        private const val NETWORK_DEBOUNCE_MS = 2_500L
        private const val SWITCH_COOLDOWN_MS = 180_000L
        private const val CHOICE_TIMEOUT_MS = 90_000L
        private const val RESTART_BUDGET_MS = 30_000L
        private const val MIN_ROUTE_BUDGET_MS = 8_000L
    }
}
