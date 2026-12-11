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
import android.net.NetworkCapabilities
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.telephony.TelephonyManager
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
import app.wallweb.vpn.Prefs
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
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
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

    override fun onCreate() {
        super.onCreate()
        aether = AetherProcess(this)
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        try {
            when (intent?.action) {
                ACTION_STOP -> {
                    stopTunnel(userInitiated = true)
                    return START_NOT_STICKY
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

    private fun startTunnel() {
        if (connectJob?.isActive == true || VpnState.state.value == ConnectionState.CONNECTED) return
        cancelled.set(false)
        VpnState.clearError()
        VpnState.set(ConnectionState.CONNECTING)
        DiagLog.log(
            "connect tapped",
            "location=${Prefs.selectedLocationId} mode=${Prefs.warpMode} byedpi=${Prefs.byeDpiEnabled}"
        )
        if (networkKey() == "none") {
            DiagLog.log("no active network")
            VpnState.updateInfo { it.copy(errorRes = R.string.error_no_internet) }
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
        activeNetworkKey = networkKey()
        val autoBest = mode == app.wallweb.vpn.WarpMode.AUTO
        VpnState.updateInfo {
            it.copy(stage = if (autoBest) ConnectStage.FINDING_BEST else ConnectStage.CONNECTING)
        }

        connectJob = scope.launch {
          try {
            // ByeDPI light mode first (if enabled): probe strategies on this
            // network; fail through to Aether when none passes.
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
                if (cancelled.get()) {
                    probed?.first?.stop()
                    return@launch
                }
                if (probed != null) {
                    byeDpi = probed.first
                    Prefs.rememberByeDpiBest(activeNetworkKey, probed.second)
                    if (!establishTun(Config.BYEDPI_SOCKS_PORT)) {
                        VpnState.updateInfo { it.copy(errorRes = R.string.error_tun_failed) }
                        stopTunnel(userInitiated = false)
                        return@launch
                    }
                    val byeProbe = withContext(Dispatchers.IO) {
                        TunnelProber.probeOnce(timeoutMs = 8_000, port = Config.BYEDPI_SOCKS_PORT)
                    }
                    VpnState.setInfo(
                        ConnectionInfo(
                            methodNameRes = R.string.method_byedpi,
                            pingMs = byeProbe.latencyMs.takeIf { byeProbe.success },
                            stage = ConnectStage.NONE,
                            exitCountry = byeProbe.exitCountry,
                        )
                    )
                    VpnState.set(ConnectionState.CONNECTED)
                    startForegroundSafe(connected = true)
                    startStats()
                    return@launch
                }
                DiagLog.log("ByeDPI: no strategy passed, trying Aether")
                Log.i(TAG, "ByeDPI: no strategy passed, falling through to Aether")
                VpnState.updateInfo {
                    it.copy(stage = if (autoBest) ConnectStage.FINDING_BEST else ConnectStage.CONNECTING)
                }
            }
            val winner = withContext(Dispatchers.IO) {
                pickCandidate(candidates, fallbackCandidates, location.kind)
            }
            if (cancelled.get()) return@launch
            if (winner == null) {
                Log.w(TAG, "no candidate connected")
                DiagLog.log("all routes failed", "core tail=${aether.logTail().takeLast(3)}")
                VpnState.updateInfo { it.copy(errorRes = R.string.error_all_routes_failed) }
                stopTunnel(userInitiated = false)
                return@launch
            }
            activeCandidate = winner.candidate
            if (!winner.fellBack) {
                Prefs.rememberBest(activeNetworkKey, winner.candidate.id, winner.latencyMs)
            }
            if (!establishTun()) {
                VpnState.updateInfo { it.copy(errorRes = R.string.error_tun_failed) }
                stopTunnel(userInitiated = false)
                return@launch
            }
            VpnState.setInfo(
                ConnectionInfo(
                    methodNameRes = winner.candidate.plainNameRes,
                    pingMs = winner.latencyMs,
                    stage = ConnectStage.NONE,
                    exitCountry = winner.exitCountry,
                    noticeRes = if (winner.fellBack) R.string.notice_fell_back_nearest else null,
                )
            )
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

    /**
     * Auto-best probing with hard bounds (v0.2.2). Runs on IO. Leaves the
     * winning candidate's Aether process running; stops losers. Null if
     * nothing connected within the overall deadline.
     *
     * First success wins — no score-comparison probing afterwards.
     * Outside Iran: nested routes get [AutoBestPolicy.FOREIGN_PRIMARY_BUDGET_MS],
     * then the WARP-nearest fallback ladder runs with the reserved remainder
     * of [AutoBestPolicy.TOTAL_BUDGET_MS] and the winner is marked fellBack.
     */
    private suspend fun pickCandidate(
        candidates: List<Candidate>,
        fallbackCandidates: List<Candidate>,
        locationKind: LocationKind,
    ): ProbeResult? {
        val startedAt = System.currentTimeMillis()
        val totalDeadline = startedAt + AutoBestPolicy.TOTAL_BUDGET_MS
        val primaryDeadline = if (fallbackCandidates.isEmpty()) totalDeadline
            else minOf(totalDeadline, startedAt + AutoBestPolicy.FOREIGN_PRIMARY_BUDGET_MS)
        val attemptTotal = candidates.size + fallbackCandidates.size
        var attempt = 0

        suspend fun runLadder(
            ladder: List<Candidate>,
            deadline: Long,
            fellBack: Boolean,
        ): ProbeResult? {
            // Remembered winner first (fast repeat connects), primary only.
            val remembered = if (fellBack) null else Prefs.rememberedBest(activeNetworkKey)
                ?.let { Candidates.byId(it.candidateId) }
                ?.takeIf { it in ladder }
            val ordered = if (remembered != null) {
                listOf(remembered) + ladder.filter { it != remembered }
            } else ladder
            for (candidate in ordered) {
                if (cancelled.get()) return null
                val remaining = deadline - System.currentTimeMillis()
                if (remaining < MIN_ROUTE_BUDGET_MS) {
                    DiagLog.log("route ${candidate.id} skipped", "deadline reached")
                    break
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
                val budget = minOf(
                    if (candidate == remembered) AutoBestPolicy.REMEMBERED_BUDGET_MS
                    else candidate.budgetMs,
                    remaining,
                )
                val result = tryCandidate(candidate, budget)
                if (cancelled.get()) {
                    aether.stop()
                    return null
                }
                if (result.success) return result.copy(fellBack = fellBack)
                aether.stop()
                if (candidate == remembered) Prefs.forgetBest(activeNetworkKey)
            }
            return null
        }

        runLadder(candidates, primaryDeadline, fellBack = false)?.let { return it }
        if (cancelled.get() || fallbackCandidates.isEmpty()) return null
        DiagLog.log(
            "primary routes failed, falling back",
            "location=$locationKind elapsed=${System.currentTimeMillis() - startedAt}ms"
        )
        return runLadder(fallbackCandidates, totalDeadline, fellBack = true)
    }

    /** Start Aether with [candidate], wait for proof, measure. IO thread. */
    private suspend fun tryCandidate(candidate: Candidate, budgetMs: Long): ProbeResult {
        DiagLog.log("trying route ${candidate.id}", "budget=${budgetMs}ms")
        Log.i(TAG, "trying candidate ${candidate.id} (budget ${budgetMs}ms)")
        if (!aether.start(candidate.aetherArgs, candidate.exitLoc)) {
            return ProbeResult(candidate, success = false)
        }
        val probe = TunnelProber.awaitReady(budgetMs, stillAlive = { aether.isRunning }, cancelled)
        if (!probe.success) {
            Log.w(TAG, "candidate ${candidate.id} failed; log tail: ${aether.logTail().takeLast(3)}")
            DiagLog.log("route ${candidate.id} failed", "core tail=${aether.logTail().takeLast(3)}")
            return ProbeResult(candidate, success = false)
        }
        if (candidate.foreignExit && probe.exitCountry.equals("IR", ignoreCase = true)) {
            // --exit-loc should have prevented this; never claim foreign
            // while the exit is still Iran.
            DiagLog.log("route ${candidate.id} exit still IR, rejecting")
            return ProbeResult(candidate, success = false)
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
                delay(MONITOR_INTERVAL_MS)
                if (VpnState.state.value != ConnectionState.CONNECTED) continue
                val probe = withContext(Dispatchers.IO) { TunnelProber.probeOnce(timeoutMs = 10_000) }
                if (cancelled.get()) break
                if (probe.success) {
                    failures = 0
                    VpnState.updateInfo {
                        it.copy(pingMs = probe.latencyMs, exitCountry = probe.exitCountry ?: it.exitCountry)
                    }
                    if (probe.latencyMs > AutoBestPolicy.FAILOVER_PING_MS) badSamples++ else badSamples = 0
                } else {
                    failures++
                    badSamples++
                }
                val coreDied = !aether.isRunning
                if (coreDied || failures >= 2 || badSamples >= AutoBestPolicy.FAILOVER_SAMPLES) {
                    DiagLog.log(
                        "connection degraded, switching route",
                        "coreDied=$coreDied failures=$failures badSamples=$badSamples"
                    )
                    Log.w(TAG, "failover: coreDied=$coreDied failures=$failures bad=$badSamples")
                    failover(candidates)
                    badSamples = 0
                    failures = 0
                }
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
        val startIndex = candidates.indexOf(current)
        val rotated = if (startIndex >= 0) {
            candidates.drop(startIndex + 1) + candidates.take(startIndex + 1)
        } else candidates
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
        Prefs.rememberBest(activeNetworkKey, winner.candidate.id, winner.latencyMs)
        VpnState.updateInfo {
            it.copy(
                methodNameRes = winner.candidate.plainNameRes,
                pingMs = winner.latencyMs,
                stage = ConnectStage.NONE,
                attemptMethodRes = null,
                exitCountry = winner.exitCountry ?: it.exitCountry,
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
                delay(1_000)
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
        cancelled.set(true)
        try { connectJob?.cancel() } catch (_: Throwable) {}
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
        try { stopForeground(STOP_FOREGROUND_REMOVE) } catch (_: Throwable) {}
        try { stopSelf() } catch (_: Throwable) {}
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

    /** Per-network memory key without needing location permission for SSID. */
    private fun networkKey(): String {
        return try {
            val cm = getSystemService(ConnectivityManager::class.java)
            val network = cm.activeNetwork ?: return "none"
            val caps = cm.getNetworkCapabilities(network) ?: return "unknown"
            when {
                caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> "wifi"
                caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> {
                    val tm = getSystemService(TelephonyManager::class.java)
                    "cell:${tm?.networkOperatorName?.ifEmpty { "?" } ?: "?"}"
                }
                caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> "ethernet"
                else -> "other"
            }
        } catch (e: Exception) {
            "unknown"
        }
    }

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
        private const val TAG = "WallWebVpnService"
        private const val CHANNEL_ID = "vpn_status"
        private const val NOTIF_ID = 1
        private const val TUN_ADDRESS = "10.10.10.2"
        private const val TUN_MTU = 1400
        private const val MONITOR_INTERVAL_MS = 20_000L
        private const val MIN_ROUTE_BUDGET_MS = 8_000L
    }
}
