package app.wallweb.vpn.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.telephony.TelephonyManager
import android.util.Log
import androidx.core.app.NotificationCompat
import app.wallweb.vpn.Config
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

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main)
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
        when (intent?.action) {
            ACTION_STOP -> {
                stopTunnel(userInitiated = true)
                return START_NOT_STICKY
            }
            ACTION_START_DNS -> startDnsOnly()
            else -> startTunnel()
        }
        return START_STICKY
    }

    // ------------------------------------------------------------- connect

    private fun startTunnel() {
        if (connectJob?.isActive == true || VpnState.state.value == ConnectionState.CONNECTED) return
        cancelled.set(false)
        VpnState.clearError()
        VpnState.set(ConnectionState.CONNECTING)
        startForeground(NOTIF_ID, buildNotification(connected = false))

        val location = Locations.byId(Prefs.selectedLocationId)
        val mode = Prefs.warpModeEnum
        val candidates = Candidates.forSelection(location.kind, mode)
        activeNetworkKey = networkKey()
        val autoBest = mode == app.wallweb.vpn.WarpMode.AUTO
        VpnState.updateInfo {
            it.copy(stage = if (autoBest) ConnectStage.FINDING_BEST else ConnectStage.CONNECTING)
        }

        connectJob = scope.launch {
            // ByeDPI light mode first (if enabled): probe strategies on this
            // network; fail through to Aether when none passes.
            if (Prefs.byeDpiEnabled) {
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
                    VpnState.setInfo(
                        ConnectionInfo(
                            methodNameRes = R.string.method_byedpi,
                            stage = ConnectStage.NONE,
                        )
                    )
                    VpnState.set(ConnectionState.CONNECTED)
                    startForeground(NOTIF_ID, buildNotification(connected = true))
                    startStats()
                    return@launch
                }
                Log.i(TAG, "ByeDPI: no strategy passed, falling through to Aether")
                VpnState.updateInfo {
                    it.copy(stage = if (autoBest) ConnectStage.FINDING_BEST else ConnectStage.CONNECTING)
                }
            }
            val winner = withContext(Dispatchers.IO) { pickCandidate(candidates, autoBest) }
            if (cancelled.get()) return@launch
            if (winner == null) {
                Log.w(TAG, "no candidate connected")
                VpnState.updateInfo { it.copy(errorRes = R.string.error_connect_failed) }
                stopTunnel(userInitiated = false)
                return@launch
            }
            activeCandidate = winner.candidate
            Prefs.rememberBest(activeNetworkKey, winner.candidate.id, winner.latencyMs)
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
                )
            )
            VpnState.set(ConnectionState.CONNECTED)
            startForeground(NOTIF_ID, buildNotification(connected = true))
            startMonitor(candidates)
            startStats()
        }
    }

    /**
     * Auto-best probing. Runs on IO. Leaves the winning candidate's Aether
     * process running; stops losers. Null if nothing connected.
     */
    private suspend fun pickCandidate(candidates: List<Candidate>, autoBest: Boolean): ProbeResult? {
        val deadline = System.currentTimeMillis() + AutoBestPolicy.TOTAL_BUDGET_MS

        // Remembered winner first (fast repeat connects).
        val remembered = Prefs.rememberedBest(activeNetworkKey)
            ?.let { Candidates.byId(it.candidateId) }
            ?.takeIf { it in candidates }
        val ordered = if (remembered != null) {
            listOf(remembered) + candidates.filter { it != remembered }
        } else candidates

        var best: ProbeResult? = null
        for ((index, candidate) in ordered.withIndex()) {
            if (cancelled.get() || System.currentTimeMillis() > deadline) break
            val isRemembered = candidate == remembered
            val budget = when {
                isRemembered -> AutoBestPolicy.REMEMBERED_BUDGET_MS
                else -> AutoBestPolicy.CANDIDATE_BUDGET_MS
            }.coerceAtMost((deadline - System.currentTimeMillis()).coerceAtLeast(5_000))

            val result = tryCandidate(candidate, budget)
            if (cancelled.get()) {
                aether.stop()
                return null
            }
            if (!result.success) {
                aether.stop()
                if (isRemembered) Prefs.forgetBest(activeNetworkKey)
                continue
            }

            // Success: Aether is running with this candidate.
            val acceptImmediately = !autoBest || isRemembered ||
                result.latencyMs <= AutoBestPolicy.GOOD_ENOUGH_PING_MS ||
                index == ordered.lastIndex
            if (acceptImmediately) {
                if (best != null && best.score < result.score) {
                    // Earlier success was better; restart it.
                    val restarted = tryCandidate(best.candidate, AutoBestPolicy.CANDIDATE_BUDGET_MS)
                    if (restarted.success) return restarted
                }
                return result
            }
            // Keep as best-so-far and probe the next candidate for comparison.
            if (best == null || result.score < best.score) best = result
            aether.stop()
        }

        // All probed: restart the best success, if any.
        val winner = best ?: return null
        val restarted = tryCandidate(winner.candidate, AutoBestPolicy.CANDIDATE_BUDGET_MS)
        return if (restarted.success) restarted else null
    }

    /** Start Aether with [candidate], wait for proof, measure. IO thread. */
    private suspend fun tryCandidate(candidate: Candidate, budgetMs: Long): ProbeResult {
        Log.i(TAG, "trying candidate ${candidate.id} (budget ${budgetMs}ms)")
        if (!aether.start(candidate.aetherArgs, candidate.exitLoc)) {
            return ProbeResult(candidate, success = false)
        }
        val probe = TunnelProber.awaitReady(budgetMs, stillAlive = { aether.isRunning }, cancelled)
        if (!probe.success) {
            Log.w(TAG, "candidate ${candidate.id} failed; log tail: ${aether.logTail().takeLast(3)}")
            return ProbeResult(candidate, success = false)
        }
        // Second sample for a steadier latency + quick throughput.
        val second = withContext(Dispatchers.IO) { TunnelProber.probeOnce() }
        val latency = listOf(probe.latencyMs, second.latencyMs)
            .filter { it != Long.MAX_VALUE }.minOrNull() ?: probe.latencyMs
        val throughput = withContext(Dispatchers.IO) { TunnelProber.probeThroughputKbps() }
        Log.i(TAG, "candidate ${candidate.id} OK ping=${latency}ms down=${throughput}kbps loc=${probe.exitCountry}")
        return ProbeResult(
            candidate = candidate,
            success = true,
            latencyMs = latency,
            throughputKbps = throughput,
            exitCountry = probe.exitCountry ?: second.exitCountry,
        )
    }

    private fun establishTun(proxyPort: Int = Config.AETHER_SOCKS_PORT): Boolean {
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
        return true
    }

    // ------------------------------------------------------------- monitor

    private fun startMonitor(candidates: List<Candidate>) {
        monitorJob?.cancel()
        monitorJob = scope.launch {
            var badSamples = 0
            var failures = 0
            while (isActive && !cancelled.get()) {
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
                    Log.w(TAG, "failover: coreDied=$coreDied failures=$failures bad=$badSamples")
                    failover(candidates)
                    badSamples = 0
                    failures = 0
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
            for (candidate in rotated) {
                if (cancelled.get()) break
                val result = tryCandidate(candidate, AutoBestPolicy.CANDIDATE_BUDGET_MS)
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
            VpnState.updateInfo { it.copy(errorRes = R.string.error_connect_failed) }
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
                exitCountry = winner.exitCountry ?: it.exitCountry,
            )
        }
    }

    private fun startStats() {
        statsJob?.cancel()
        statsJob = scope.launch {
            while (isActive && !cancelled.get()) {
                delay(1_000)
                val forwarder = tun2Socks ?: continue
                VpnState.updateInfo {
                    it.copy(bytesUp = forwarder.bytesUp.get(), bytesDown = forwarder.bytesDown.get())
                }
            }
        }
    }

    // ------------------------------------------------------------- stop

    private fun stopTunnel(userInitiated: Boolean) {
        cancelled.set(true)
        connectJob?.cancel()
        monitorJob?.cancel()
        statsJob?.cancel()
        tun2Socks?.stop()
        tun2Socks = null
        dnsForwarder?.stop()
        dnsForwarder = null
        try { tunFd?.close() } catch (_: Exception) {}
        tunFd = null
        if (::aether.isInitialized) aether.stop()
        byeDpi?.stop()
        byeDpi = null
        activeCandidate = null
        VpnState.set(ConnectionState.DISCONNECTED)
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    // ------------------------------------------------------------- DNS only

    private fun dnsService() = DnsServices.effective(Prefs.dnsServiceId, Prefs.dnsAutoPickedId)

    /**
     * Lightweight DNS-only mode: TUN routes only the resolver IPs, queries
     * are forwarded directly. No Aether, no full tunnel — for gaming and
     * sanction-blocked services that only need a different resolver.
     */
    private fun startDnsOnly() {
        if (VpnState.state.value != ConnectionState.DISCONNECTED) return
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
        val fd = builder.establish()
        if (fd == null) {
            VpnState.updateInfo { it.copy(errorRes = R.string.error_tun_failed) }
            VpnState.set(ConnectionState.DISCONNECTED)
            stopSelf()
            return
        }
        tunFd = fd
        dnsForwarder = DnsOnlyForwarder(fd, service.primary, service.secondary).also { it.start() }
        VpnState.setInfo(
            ConnectionInfo(
                methodNameRes = R.string.method_dns,
                dnsOnly = true,
                dnsServiceName = service.name,
            )
        )
        VpnState.set(ConnectionState.CONNECTED)
        startForeground(NOTIF_ID, buildNotification(connected = true, dnsOnly = true))
    }

    override fun onRevoke() {
        stopTunnel(userInitiated = false)
        super.onRevoke()
    }

    override fun onDestroy() {
        cancelled.set(true)
        tun2Socks?.stop()
        dnsForwarder?.stop()
        try { tunFd?.close() } catch (_: Exception) {}
        if (::aether.isInitialized) aether.stop()
        byeDpi?.stop()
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
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val channel = NotificationChannel(
                CHANNEL_ID,
                getString(R.string.notif_channel_name),
                NotificationManager.IMPORTANCE_LOW,
            )
            manager.createNotificationChannel(channel)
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
    }
}
