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
import app.wallweb.vpn.ExitPolicy
import app.wallweb.vpn.ConnectStage
import app.wallweb.vpn.ConnectionInfo
import app.wallweb.vpn.ConnectionState
import app.wallweb.vpn.LocationKind
import app.wallweb.vpn.Locations
import app.wallweb.vpn.MainActivity
import app.wallweb.vpn.NetworkIdentity
import app.wallweb.vpn.PingState
import app.wallweb.vpn.Prefs
import app.wallweb.vpn.SplitTunnel
import app.wallweb.vpn.RouteProbeUi
import app.wallweb.vpn.R
import app.wallweb.vpn.VpnState
import app.wallweb.vpn.engine.AutoBestPolicy
import app.wallweb.vpn.engine.Candidate
import app.wallweb.vpn.engine.CandidateKind
import app.wallweb.vpn.engine.Candidates
import app.wallweb.vpn.engine.isAether
import app.wallweb.vpn.engine.isAmneziaCore
import app.wallweb.vpn.engine.isSocksWarp
import app.wallweb.vpn.engine.isWarpExit
import app.wallweb.vpn.engine.isVpnBook
import app.wallweb.vpn.amneziawg.AmneziaWgProcess
import app.wallweb.vpn.engine.isOpenVpn
import app.wallweb.vpn.engine.isRouteTun
import app.wallweb.vpn.engine.isXrayConfig
import app.wallweb.vpn.engine.carrierTier
import app.wallweb.vpn.dns.DnsServices
import app.wallweb.vpn.openvpn.OpenVpnRoute
import app.wallweb.vpn.softether.SoftEtherRoute
import app.wallweb.vpn.sstp.SstpRoute
import app.wallweb.vpn.routing.IranRoutes
import app.wallweb.vpn.byedpi.ByeDpiProcess
import app.wallweb.vpn.byedpi.ByeDpiLearner
import app.wallweb.vpn.byedpi.ByeDpiStrategies
import app.wallweb.vpn.engine.ProbeResult
import app.wallweb.vpn.engine.sortedByLocationBest
import app.wallweb.vpn.configs.IpInfoLookup
import app.wallweb.vpn.tor.TorEngine
import app.wallweb.vpn.vpngate.VpnGateFeed
import app.wallweb.vpn.configs.CheckedConfig
import app.wallweb.vpn.configs.ConfigCatalog
import app.wallweb.vpn.configs.V2RayConfig
import app.wallweb.vpn.vpnbook.VpnBookFeed
import app.wallweb.vpn.vpnbook.VpnBookWireGuard
import app.wallweb.vpn.configs.V2RayConfigParser
import app.wallweb.vpn.configs.XrayConfigBuilder
import app.wallweb.vpn.configs.XrayProcess
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineExceptionHandler
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.Job
import kotlinx.coroutines.async
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.coroutines.sync.withLock
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Real tunnels (phase 2 + 3):
 *
 *   Aether:  apps -> TUN -> Tun2Socks -> SOCKS5 127.0.0.1:1819 -> Aether
 *            core child process (WARP MASQUE / WireGuard / nested foreign)
 *   Tor:     apps -> TUN -> Tun2Socks (Tor mode) -> SOCKS5 127.0.0.1:19050
 *            -> libtor in-process + IPtProxy bridges (Moat-fetched)
 *   OpenVPN: apps -> TUN owned by OpenVPN3 core in-process -> VPN Gate
 *            volunteer server (no Tun2Socks hop; protect() guards the
 *            transport socket, app itself rides the TUN for probing)
 *
 * Our own package is excluded from the VPN on Aether/Tor routes so core
 * sockets and probes never loop into the TUN.
 *
 * Connect flow: auto-best probes candidates (remembered/learned order),
 * TUN is established only after a tunnel proves itself with a real HTTPS
 * request, then a monitor watches ping and fails over / reconnects.
 * OpenVPN/Tor sit after Aether in the Auto ladder and are gated in auto
 * mode (probed when faster routes fail, when learned-fastest, or in
 * ask-after-test mode) — see pickCandidate.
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
    // batteryConstrained() is two binder IPCs; the stats
    // job asked every 1 s (v0.7.19). Cache 30 s — battery
    // state does not flip faster than that matters.
    @Volatile private var batteryConstrainedCache = false
    @Volatile private var batteryConstrainedAtMs = 0L

    private fun batteryConstrainedCached(): Boolean {
        if (!Prefs.batteryAware) return false
        val now = System.currentTimeMillis()
        if (now - batteryConstrainedAtMs < 30_000) {
            return batteryConstrainedCache
        }
        // Thermal/battery QoS (v1.0.21): hot phone backs
        // off probes/monitor cadence like low battery.
        // Death detection never reads this.
        val value = NetworkIdentity.qosConstrained(this)
        batteryConstrainedCache = value
        batteryConstrainedAtMs = now
        return value
    }

    /** Autopilot-lite (v1.0.21): calibration off the
     *  connect path; cached profile orders, never gates. */
    private fun calibrateAutopilotAsync(
        snapshot: NetworkIdentity.Snapshot,
    ) {
        activeSnapshot = snapshot
        scope.launch(Dispatchers.IO) {
            runCatching {
                app.wallweb.vpn.NetworkAutopilot
                    .calibrate(this@WallWebVpnService, snapshot)
            }
        }
    }

    private fun recordAutopilotSuccess(candidateId: String) {
        val snapshot = activeSnapshot ?: return
        // masque_foreign IS plain MASQUE h2 (audit
        // 125): its win proves carrier + SNI exactly
        // like masque_h2, but was learned as nothing.
        // mim/gool prove the h2 outer SNI passes, not
        // the plain carrier choice, so SNI only.
        val carrier = when (candidateId) {
            Candidates.masqueH3.id -> "h3"
            Candidates.masqueH2.id,
            Candidates.masqueForeign.id -> "h2"
            else -> null
        }
        val sniProven = carrier != null ||
            candidateId == Candidates.mimForeign.id ||
            candidateId == Candidates.goolForeign.id
        // Config transport only when a config route
        // actually won: activeConfig survives a
        // failover away from a dead config, and its
        // transport used to be re-learned (freshness
        // refreshed) by the MASQUE/Tor winner.
        val config = activeConfig?.takeIf {
            candidateId == Candidates.configDirect.id ||
                candidateId == Candidates.configChain.id ||
                candidateId == Candidates.xrayConfig.id
        }
        app.wallweb.vpn.NetworkAutopilot.recordSuccess(
            this, snapshot,
            masqueCarrier = carrier,
            masqueSni = if (sniProven &&
                ::aether.isInitialized
            ) {
                aether.lastMasqueSni
            } else {
                null
            },
            configTransport = config?.let {
                app.wallweb.vpn.NetworkAutopilot
                    .configTransportKey(
                        it.protocol, it.network,
                        it.security, it.port,
                    )
            },
        )
    }

    // isInteractive is a binder IPC and the stats job
    // asked every 1 s; cache 2 s (screen state flips
    // are not sub-2 s critical for any caller: stats
    // cadence, monitor skip, reconnect backoff size).
    @Volatile private var screenOffCache = false
    @Volatile private var screenOffCacheAtMs = 0L

    private fun screenOff(): Boolean {
        val now = System.currentTimeMillis()
        if (now - screenOffCacheAtMs < 2_000) {
            return screenOffCache
        }
        val value = NetworkIdentity.screenOff(this)
        screenOffCache = value
        screenOffCacheAtMs = now
        return value
    }

    // Shutdown/whitelist verdict cache (rank 3): one
    // probe per network per 5 min; a network change
    // re-probes (the new network may be fine).
    @Volatile private var shutdownCacheVerdict:
        app.wallweb.vpn.ShutdownDetector.Verdict? = null
    @Volatile private var shutdownCacheAtMs = 0L
    @Volatile private var shutdownCacheNetwork: String? = null
    // Single-flight probe + wake flag (service-lifecycle
    // audit): concurrent verdict callers each ran their
    // own ~4 s probe, and a network change during the
    // 15-min shutdown wait / reconnect backoff was
    // ignored until the delay expired.
    private val shutdownProbeMutex =
        kotlinx.coroutines.sync.Mutex()
    @Volatile private var reconnectNetworkChanged = false
    @Volatile private var lastShutdownWakeProbeAtMs = 0L
    // Wake signal for the flag above (idle audit): the
    // reconnect backoff polled the flag every 1 s and
    // the 15-min shutdown wait every 5 s, waking the
    // CPU ~180-900x per wait, usually screen-off.
    // Waiters now park on this deferred; the flag stays
    // the source of truth (consumed exactly as before),
    // the deferred only wakes them to re-check it.
    @Volatile private var networkChangeSignal =
        CompletableDeferred<Unit>()
    private val networkSignalLock = Any()

    private fun signalNetworkChange() {
        reconnectNetworkChanged = true
        networkChangeSignal.complete(Unit)
    }

    /** Fresh signal when the current one already fired
     *  and its flag was consumed elsewhere. */
    private fun liveNetworkSignal(): CompletableDeferred<Unit> {
        val current = networkChangeSignal
        if (!current.isCompleted) return current
        return synchronized(networkSignalLock) {
            if (networkChangeSignal.isCompleted) {
                networkChangeSignal = CompletableDeferred()
            }
            networkChangeSignal
        }
    }

    private suspend fun shutdownVerdict(
        force: Boolean = false,
    ): app.wallweb.vpn.ShutdownDetector.Verdict {
        // Capture the network BEFORE probing: the cache
        // used to be stamped with whatever network was
        // active after the probe, so a verdict measured
        // on the old network gated retries on the new one.
        val networkAtProbe = activeNetworkKey
        val now = System.currentTimeMillis()
        val cached = shutdownCacheVerdict
        if (!force && cached != null &&
            shutdownCacheNetwork == networkAtProbe &&
            now - shutdownCacheAtMs < 300_000
        ) {
            return cached
        }
        return shutdownProbeMutex.withLock {
            // Re-check under the lock: the caller ahead of
            // us may have just probed this same network.
            val again = shutdownCacheVerdict
            if (!force && again != null &&
                shutdownCacheNetwork == networkAtProbe &&
                System.currentTimeMillis() -
                shutdownCacheAtMs < 300_000
            ) {
                return@withLock again
            }
            val verdict = withContext(Dispatchers.IO) {
                app.wallweb.vpn.ShutdownDetector.probe().first
            }
            if (activeNetworkKey == networkAtProbe) {
                // This probe already measured the network
                // the wake flag was about; do not let the
                // stale flag force an immediate re-probe.
                reconnectNetworkChanged = false
                shutdownCacheVerdict = verdict
                shutdownCacheAtMs =
                    System.currentTimeMillis()
                shutdownCacheNetwork = networkAtProbe
            }
            verdict
        }
    }

    /**
     * Backoff/shutdown wait that wakes early when the
     * physical network changes under a running reconnect
     * loop. Returns true when woken by a network change.
     * Parked on [networkChangeSignal], not polled (idle
     * audit); still cancellable (user Disconnect / gate
     * switch interrupt at once).
     */
    private suspend fun waitReconnectDelay(
        totalMs: Long,
        wakeOnNetworkChange: Boolean = true,
    ): Boolean {
        if (!wakeOnNetworkChange) {
            delay(totalMs)
            return false
        }
        val deadlineMs = System.currentTimeMillis() + totalMs
        while (true) {
            if (reconnectNetworkChanged) {
                reconnectNetworkChanged = false
                return true
            }
            val remaining =
                deadlineMs - System.currentTimeMillis()
            if (remaining <= 0) return false
            val signal = liveNetworkSignal()
            // Flag may have landed while the stale signal
            // was being replaced; re-check before parking
            // so the wake is not lost until the deadline.
            if (reconnectNetworkChanged) continue
            withTimeoutOrNull(remaining) { signal.await() }
                ?: return reconnectNetworkChanged.also {
                    if (it) reconnectNetworkChanged = false
                }
        }
    }

    private fun clearShutdownCache() {
        shutdownCacheVerdict = null
        shutdownCacheAtMs = 0L
        shutdownCacheNetwork = null
    }

    private fun shutdownErrorRes(
        verdict: app.wallweb.vpn.ShutdownDetector.Verdict,
    ): Int = if (
        verdict ==
        app.wallweb.vpn.ShutdownDetector.Verdict.WHITELIST
    ) {
        R.string.error_whitelist_mode
    } else {
        R.string.error_shutdown_mode
    }

    /**
     * Shutdown/whitelist gate for AUTO-retry (rank 3):
     * when the full signal pattern matches, no method
     * can connect — stop burning ladder attempts and
     * battery, say so honestly, keep the kill-switch
     * placeholder, and re-probe every 15 min (max ~2 h)
     * so recovery is automatic when it lifts. Returns
     * NONE when lifted (caller proceeds), the verdict
     * when rechecks gave up, null when superseded.
     * Manual connects never pass through here.
     */
    private suspend fun awaitShutdownLift(
        epoch: Int,
        initial: app.wallweb.vpn.ShutdownDetector.Verdict,
    ): app.wallweb.vpn.ShutdownDetector.Verdict? {
        var verdict = initial
        var rechecks = 0
        while (verdict !=
            app.wallweb.vpn.ShutdownDetector.Verdict.NONE
        ) {
            if (userStopped.get() || epoch != reconnectEpoch) {
                return null
            }
            val wasDnsOnly = VpnState.info.value.dnsOnly
            teardownConnection(stopService = false)
            if (!wasDnsOnly) {
                establishBlockingTun("shutdown wait")
            }
            VpnState.set(ConnectionState.CONNECTING)
            VpnState.updateInfo {
                it.copy(
                    errorRes = shutdownErrorRes(verdict),
                    noticeRes = R.string.notice_shutdown_recheck,
                    reconnecting = true,
                    reconnectAttempt = 0,
                    reconnectTotal = 0,
                )
            }
            updateShutdownNotification(verdict)
            DiagLog.log(
                "auto-retry paused: shutdown/whitelist",
                "verdict=$verdict recheck=${rechecks + 1}",
            )
            if (rechecks >= SHUTDOWN_MAX_RECHECKS) {
                return verdict
            }
            rechecks++
            // Wake early on a network change (the new
            // network may not be shut down at all) instead
            // of sleeping the full 15 min; throttled so a
            // flapping network cannot probe-storm, and a
            // wake re-probe does not burn the recheck
            // budget that bounds the ~2 h wait.
            // Parked on the network-change signal (idle
            // audit: this used to wake every 5 s for the
            // whole 15 min). Same throttle/budget rules.
            var wokeForNetwork = false
            val waitDeadlineMs =
                System.currentTimeMillis() + SHUTDOWN_RECHECK_MS
            while (true) {
                if (userStopped.get() ||
                    epoch != reconnectEpoch
                ) {
                    return null
                }
                val nowMs = System.currentTimeMillis()
                val remainingMs = waitDeadlineMs - nowMs
                if (remainingMs <= 0) break
                if (reconnectNetworkChanged) {
                    val throttleMs = 120_000 -
                        (nowMs - lastShutdownWakeProbeAtMs)
                    if (throttleMs <= 0) {
                        reconnectNetworkChanged = false
                        lastShutdownWakeProbeAtMs = nowMs
                        wokeForNetwork = true
                        break
                    }
                    // Change landed inside the throttle
                    // window: sleep out the throttle (the
                    // flag stays set), then wake above.
                    delay(minOf(throttleMs, remainingMs))
                    continue
                }
                val signal = liveNetworkSignal()
                if (reconnectNetworkChanged) continue
                withTimeoutOrNull(remainingMs) {
                    signal.await()
                }
            }
            if (wokeForNetwork) {
                rechecks--
                DiagLog.log(
                    "shutdown wait woken by network change",
                )
            }
            if (userStopped.get() || epoch != reconnectEpoch) {
                return null
            }
            verdict = shutdownVerdict(force = true)
        }
        DiagLog.log("shutdown/whitelist lifted, resuming")
        VpnState.updateInfo {
            it.copy(errorRes = null, noticeRes = null)
        }
        return verdict
    }

    private fun updateShutdownNotification(
        verdict: app.wallweb.vpn.ShutdownDetector.Verdict,
    ) {
        synchronized(notifLock) {
            updateShutdownNotificationLocked(verdict)
        }
    }

    private fun updateShutdownNotificationLocked(
        verdict: app.wallweb.vpn.ShutdownDetector.Verdict,
    ) {
        try {
            lastNotifText = null
            val manager =
                getSystemService(NotificationManager::class.java)
            manager?.notify(
                NOTIF_ID,
                buildNotification(
                    connected = false,
                    textOverride =
                        getString(shutdownErrorRes(verdict)),
                    progress = false,
                ),
            )
        } catch (_: Throwable) {
        }
    }
    /**
     * Rechecks exhausted (~2 h): stop auto-retry for
     * good, honest message stays. Kill-switch
     * placeholder keeps blocking (Disconnect in the
     * notification) exactly like reconnect exhaustion;
     * without it the service stops instead of spinning.
     */
    private fun finishShutdownStop(
        verdict: app.wallweb.vpn.ShutdownDetector.Verdict,
    ) {
        reconnectLoopActive = false
        DiagLog.log(
            "auto-retry stopped: shutdown/whitelist",
            "verdict=$verdict",
        )
        if (blockingActive) {
            VpnState.set(ConnectionState.CONNECTING)
            VpnState.updateInfo {
                it.copy(
                    errorRes = shutdownErrorRes(verdict),
                    noticeRes =
                        R.string.notice_kill_switch_blocking,
                    reconnecting = false,
                    reconnectAttempt = 0,
                    reconnectTotal = 0,
                )
            }
            updateShutdownNotification(verdict)
        } else {
            VpnState.updateInfo {
                it.copy(
                    errorRes = shutdownErrorRes(verdict),
                    reconnecting = false,
                )
            }
            stopTunnel(userInitiated = false)
        }
    }

    private var statsJob: Job? = null
    /** Bumped when a reconnect loop is superseded/cancelled so a
     *  loop that resumes late cannot restart over a newer session. */
    @Volatile private var reconnectEpoch = 0
    /** Current generation's cancel flag (see
     *  [generationCancelled]); replaced, never reset, by
     *  every starter so a superseded probe holding the
     *  old instance stays cancelled forever. */
    @Volatile private var cancelled = AtomicBoolean(false)
    /** Per-generation cancel flags (instant-switch
     *  audit): the old single shared flag was reset to
     *  false by the successor starter, reviving the old
     *  generation's blocking proof/Tor/ByeDPI loops to
     *  fight the new session for cores/ports. Each
     *  generation gets its own flag; teardown sets every
     *  outstanding one. Unknown generation = cancelled. */
    private val generationCancelled =
        java.util.concurrent.ConcurrentHashMap<Int, AtomicBoolean>()
    /** Serializes [stale check + process-core start]
     *  (Aether/AmneziaWG/Xray exec): a superseded probe
     *  that passed its stale check just before a switch
     *  must not exec a core (or reap the successor's via
     *  the shared SOCKS port) after the successor
     *  started. The successor's own start queues behind
     *  an in-flight exec only — never behind proof or
     *  teardown waits. */
    private val coreStartLock = Any()

    /** Begin a connect generation with a fresh cancel flag. */
    private fun beginGeneration(): Int {
        // Under blockingLock: TUN establishment checks
        // its generation under the same lock, so a stale
        // winner can never establish over the switch
        // placeholder/successor TUN (instant-switch audit).
        val generation = synchronized(blockingLock) {
            ++connectGeneration
        }
        val flag = AtomicBoolean(false)
        generationCancelled[generation] = flag
        cancelled = flag
        // Prune long-dead generations; their probes read
        // the unknown-generation default (cancelled).
        generationCancelled.keys.removeAll {
            it < generation - 2
        }
        return generation
    }

    /** Cancel flag owned by [generation] (never reset). */
    private fun cancelledFor(generation: Int): AtomicBoolean =
        generationCancelled[generation] ?: AtomicBoolean(true)

    /** Run a process-core start only while [generation]
     *  is still current, atomically against a successor
     *  core start. Null = superseded, nothing started. */
    private fun <T> startCoreIfCurrent(
        generation: Int, start: () -> T,
    ): T? = synchronized(coreStartLock) {
        if (stale(generation)) null else start()
    }

    private lateinit var aether: AetherProcess
    private lateinit var amneziaWg: AmneziaWgProcess
    private lateinit var torEngine: TorEngine
    private lateinit var openVpnRoute: OpenVpnRoute
    private lateinit var sstpRoute: SstpRoute
    private lateinit var softEtherRoute: SoftEtherRoute
    private lateinit var xrayProcess: XrayProcess
    /** Active public config (config section); reconnect reuses it. */
    @Volatile private var activeConfig: V2RayConfig? = null
    /** Proxy-chain: Aether MASQUE first hop, config second (v0.6.0). */
    @Volatile private var activeConfigChain: Boolean = false
    /** Picked country for chain/config method (null = best). */
    @Volatile private var activeConfigCountry: String? = null
    /** Method candidate id when config came from Methods list,
     *  null when the user tapped one config in the tab. */
    @Volatile private var activeConfigMethodId: String? = null
    /** Chain WARP-hop death memory (ACTIONABLE rank 1):
     *  when the hop dies on this network, chain connects
     *  go DIRECT for a while instead of re-burning the
     *  hop budgets before the direct fallback. */
    @Volatile private var chainHopDeadAtMs: Long = 0
    @Volatile private var chainHopDeadNetwork: String? = null
    /** Last MASQUE h2 failure this generation: the h3->h2
     *  fallback must not re-probe h2 minutes after it just
     *  failed in the same ladder (chain hop order). */
    @Volatile private var masqueH2FailedAtMs: Long = 0
    @Volatile private var masqueH2FailedGeneration: Int = -1
    /** Cross-generation recent-failure memory (v0.7.58
     *  log): h2/WG exit unread, then every reconnect
     *  attempt re-burned their full 40/90 s budgets —
     *  the generation-scoped h2 skip reset each attempt,
     *  so the loop never shortened. Plain-WARP routes
     *  that failed on THIS network within
     *  [RECENT_FAIL_WINDOW_MS] get a short quick-
     *  reconnect leash (a cached gateway proves in
     *  seconds; a dead scan does not get minutes) in
     *  ladders, failover and the chain hop, unless they
     *  are the last route left. In-memory only: a
     *  network switch or app restart retries honestly. */
    private val recentRouteFailures =
        java.util.concurrent.ConcurrentHashMap<
            String, Pair<Long, String>,
            >()

    private fun markRouteFailed(candidateId: String) {
        recentRouteFailures[candidateId] =
            System.currentTimeMillis() to activeNetworkKey
    }

    private fun clearRouteFailure(candidateId: String) {
        recentRouteFailures.remove(candidateId)
    }

    private fun recentlyFailed(candidateId: String): Boolean {
        val (atMs, network) =
            recentRouteFailures[candidateId] ?: return false
        return network == activeNetworkKey &&
            System.currentTimeMillis() - atMs in
            0..RECENT_FAIL_WINDOW_MS
    }

    /** Plain nearest/foreign WARP routes the recent-fail
     *  leash and MASQUE priority apply to. */
    private fun isPlainWarpRoute(candidate: Candidate): Boolean =
        candidate.id in PLAIN_WARP_IDS
    @Volatile private var lastVpnBookHost: String? = null
    private var tunFd: ParcelFileDescriptor? = null
    private var tun2Socks: Tun2Socks? = null
    // Kill-switch placeholder (v0.7.13 phase 1).
    @Volatile private var blockingTunFd: ParcelFileDescriptor? = null
    @Volatile private var blockingForwarder: Tun2Socks? = null
    @Volatile private var blockingActive: Boolean = false
    // Serializes placeholder arm/disarm: route TUN-down
    // callbacks (core threads), teardown and the winner
    // handover raced on blockingTunFd/blockingForwarder
    // and could leak a forwarder or drop a fresh arm.
    private val blockingLock = Any()
    private var dnsForwarder: DnsOnlyForwarder? = null
    private var byeDpi: ByeDpiProcess? = null
    // One background ByeDPI strategy refresh at a time
    // (connect path uses the cached list; see below).
    private val byeStrategyRefreshInFlight =
        AtomicBoolean(false)
    private var activeCandidate: Candidate? = null
    @Volatile private var activeByeDpi: Boolean = false
    @Volatile private var activeByeDpiStrategy: String? = null
    @Volatile private var activeFellBack: Boolean = false
    /** True while Tor is up and proven (kept across probe -> winner). */
    private var torProven = false
    /** Tor riding the MASQUE/WARP hop (MSN lesson
     *  v1.0.10): the hop core must stay alive with Tor
     *  and die with it, like the config chain. */
    @Volatile private var torOverWarp = false
    /**
     * Last OpenVPN server that proved CONNECTED + HTTPS. The ask-mode
     * winner restart tries it FIRST instead of re-probing the pool
     * from scratch (field log: JP worked in the probe, winner restart
     * burned KR+RU failures before reaching JP again).
     */
    @Volatile private var lastOpenVpnHost: String? = null
    @Volatile private var lastSstpHost: String? = null
    @Volatile private var lastSoftEtherHost: String? = null
    private var activeNetworkKey: String = "unknown"
    @Volatile private var activeSnapshot:
        NetworkIdentity.Snapshot? = null
    private val connectionHealth = ConnectionHealth()
    private var activeNetworkLabel: String = "—"
    /**
     * Session location/country snapshot (v0.7.3), taken
     * at connect: changing the location/country in the
     * UI while connecting/connected applies to the NEXT
     * connect (the UI says so), but ranking, failover,
     * in-place recovery, auto-reconnect and the learning
     * records re-read Prefs live — a mid-session change
     * silently re-aimed recovery at the new country and
     * recorded the session under the new location.
     * Every session path below reads these fields; only
     * [captureSessionSnapshot] reads Prefs.
     */
    @Volatile private var sessionLocationId: String = "auto"
    @Volatile private var sessionChainCountry: String? = null
    @Volatile private var sessionConfigCountry: String? = null
    @Volatile private var sessionVpnGateCountry: String? = null
    @Volatile private var sessionVpnBookCountry: String? = null
    @Volatile private var sessionTorExitCountry: String? = null
    @Volatile private var sessionTargetCountry: String? = null
    // Warp mode + ByeDPI join the snapshot (v0.7.4):
    // a mid-session toggle used to re-aim recovery
    // reconnects (which reuse the snapshot) at the
    // new mode / light-mode setting.
    @Volatile private var sessionWarpMode:
        app.wallweb.vpn.WarpMode =
        app.wallweb.vpn.WarpMode.AUTO
    @Volatile private var sessionByeDpiEnabled: Boolean = false
    // Smart-routing snapshot at connect (v0.7.13).
    @Volatile private var sessionSmartRouting: Boolean = false
    // Kill switch joins the snapshot (service-lifecycle
    // audit): Settings says "applies next connect", but
    // establishBlockingTun read Prefs live, so toggling
    // it mid-session silently disarmed/armed the NEXT
    // reconnect gap of the running session.
    @Volatile private var sessionKillSwitch: Boolean = true
    @Volatile private var sessionDnsServiceId: String? = null
    // Ask-after-test + DNS auto-pick join the snapshot
    // (v0.7.23): toggling ask mode or the DNS service
    // mid-connect used to flip the running session's
    // behaviour halfway (probe kept, sheet skipped;
    // TUN DNS changed under a live tunnel).
    @Volatile private var sessionAskAfterTest: Boolean = false
    // Private-DNS warning carried for the session
    // (v0.7.23): set at connect, shown on the
    // connected notice instead of being overwritten.
    @Volatile private var sessionPrivateDns: Boolean = false
    @Volatile private var sessionDnsAutoPickedId: String? = null
    // Volatile Iran-bypass: the Tun2Socks closure reads
    // this live. Geo rules (code 124): every Tun2Socks
    // route allows it — nearest, foreign, config and
    // chain alike, so Iranian/bank sites stay direct
    // on a foreign exit; only Tor and the route-TUN
    // cores (OpenVPN/SSTP/SoftEther, own TUN, no
    // forwarder to bypass in) keep it off. The user's
    // smart-routing toggle still gates all of it.
    @Volatile private var sessionIranBypassAllowed: Boolean =
        false

    private fun privateDnsActive(): Boolean = try {
        val cm = getSystemService(
            ConnectivityManager::class.java,
        )
        val net = cm?.activeNetwork
        val lp = net?.let { cm.getLinkProperties(it) }
        lp?.isPrivateDnsActive == true
    } catch (_: Throwable) {
        false
    }

    private fun captureSessionSnapshot() {
        sessionLocationId = Prefs.selectedLocationId
        // Stored selection whose core did not ship for this ABI
        // (armv7/x86, restored backup): UI already shows Auto,
        // so connect must BE Auto, not a core-missing error.
        if (!app.wallweb.vpn.CoreAvailability.locationAvailable(
                this, Locations.byId(sessionLocationId).kind,
            )
        ) {
            DiagLog.log("stored location core missing, using auto",
                "location=$sessionLocationId")
            sessionLocationId = "auto"
            // Not selectLocation(): that now also leaves
            // target-country mode, which must survive a
            // core-missing stored method. Keep the legacy
            // chain flag in sync by hand instead.
            Prefs.selectedLocationId = "auto"
            Prefs.configChainEnabled = false
        }
        // Country pins apply only to their own location
        // (v0.7.26 Gate/Tor; chain/config/VPNBook too):
        // Auto/Foreign ladders include the direct-config
        // candidate, so a stale config-country pin from
        // an earlier explicit pick silently constrained
        // it to that country while Home showed plain
        // Auto/Foreign with no country. Target-country
        // mode re-pins every method below.
        sessionChainCountry = Prefs.chainCountry
            .takeIf { sessionLocationId == "chain" }
        sessionConfigCountry = Prefs.configCountry
            .takeIf { sessionLocationId == "config" }
        sessionVpnGateCountry = Prefs.vpnGateCountry
            .takeIf { sessionLocationId == "vpngate" }
        sessionVpnBookCountry = Prefs.vpnBookCountry
            .takeIf { sessionLocationId == "vpnbook" }
        sessionTorExitCountry = Prefs.torExitCountry
            .takeIf { sessionLocationId == "tor" }
        // Target-country mode overrides every method pin:
        // all methods aim at the one picked exit country.
        sessionTargetCountry = Prefs.targetCountry
        sessionTargetCountry?.let { cc ->
            sessionChainCountry = cc
            sessionConfigCountry = cc
            sessionVpnGateCountry = cc
            sessionVpnBookCountry = cc
            sessionTorExitCountry = cc
        }
        sessionWarpMode = Prefs.warpModeEnum
        sessionByeDpiEnabled = Prefs.byeDpiEnabled
        sessionSmartRouting = Prefs.smartRouting
        sessionKillSwitch = Prefs.killSwitch
        Prefs.sessionKillSwitch = sessionKillSwitch
        // Split tunneling joins the snapshot: every TUN
        // builder in this session (incl. placeholder and
        // volunteer routes) applies the same split; a
        // Settings change applies on the next connect.
        SplitTunnel.captureSession()
        sessionDnsServiceId = Prefs.dnsServiceId
        sessionAskAfterTest = Prefs.askAfterTest
        sessionPrivateDns = privateDnsActive()
        sessionDnsAutoPickedId = Prefs.dnsAutoPickedId
        publishDnsSessionSnapshot()
        app.wallweb.vpn.tor.TorEngine.sessionTransport =
            Prefs.torTransport
    }

    /** Picked country of this session, for learning
     *  records: target-country mode first, else the
     *  selected method's own pin. Probe failures already
     *  recorded it; monitor/failover failures recorded
     *  null, so a degraded pinned method was never
     *  demoted in its own country bucket (scoring
     *  filters failures by picked country). */
    private fun sessionPickedCountry(): String? =
        (sessionTargetCountry ?: when (sessionLocationId) {
            "chain" -> sessionChainCountry
            "config" -> sessionConfigCountry
            "vpngate" -> sessionVpnGateCountry
            "vpnbook" -> sessionVpnBookCountry
            "tor" -> sessionTorExitCountry
            else -> null
        })?.uppercase()

    private fun publishDnsSessionSnapshot() {
        app.wallweb.vpn.dns.DnsServices.sessionSelectedId =
            sessionDnsServiceId
        app.wallweb.vpn.dns.DnsServices.sessionAutoPickedId =
            sessionDnsAutoPickedId
        app.wallweb.vpn.dns.DnsServices.sessionSnapshotSet =
            true
    }

    /** Final teardown: session snapshots (DNS / Tor
     *  transport / split) must not outlive the session
     *  — diagnostics cores and the next placeholder
     *  read live Settings once no session owns them. */
    private fun clearSessionSnapshots() {
        app.wallweb.vpn.dns.DnsServices.clearSessionSnapshot()
        app.wallweb.vpn.tor.TorEngine.clearSessionTransport()
        SplitTunnel.clearSession()
    }

    @Volatile private var connectGeneration = 0
    /** Teardown coordinators still stopping cores. The
     *  instant gate no longer waits on this: every stop
     *  is token/identity-guarded, so a successor may
     *  start immediately and only its own same-core
     *  exec queues behind that core's predecessor stop
     *  (inside the core's synchronized start). */
    private val teardownInFlight =
        java.util.concurrent.atomic.AtomicInteger(0)
    /** True when a probe from [generation] must stop:
     *  superseded by a newer generation, or its own
     *  per-generation cancel flag was set by teardown
     *  (never reset by a successor — see
     *  [generationCancelled]). */
    private fun stale(generation: Int): Boolean =
        generation != connectGeneration ||
            cancelledFor(generation).get()
    private var lastSwitchAtMs = 0L
    private var networkCheckJob: Job? = null
    private var reconnectJob: Job? = null
    /**
     * True while a reconnect loop owns recovery (v0.7.11
     * audit P1): a failed attempt's stopTunnel must not
     * stopSelf — Android destroyed the service and
     * onDestroy cancelled the loop during backoff, so
     * attempts 2+ never ran.
     */
    @Volatile
    private var reconnectLoopActive = false
    /** True only when the USER tapped Disconnect (stops auto-reconnect). */
    private val userStopped = java.util.concurrent.atomic.AtomicBoolean(false)
    private var networkCallback: ConnectivityManager.NetworkCallback? = null
    // Network-switch keep-alive probe (code 124): one at
    // a time; a newer change cancels the older probe.
    private var networkKeepJob: Job? = null
    private var choiceDeferred: CompletableDeferred<String?>? = null

    override fun onCreate() {
        super.onCreate()
        app.wallweb.vpn.dns.DnsHelperProcess.init(this)
        aether = AetherProcess(this)
        amneziaWg = AmneziaWgProcess(this)
        // WARP device registration must never ride the TUN
        // it is trying to replace (failover probes run with
        // the old TUN still up): protect its sockets so they
        // take the underlying network directly.
        app.wallweb.vpn.amneziawg.WarpRegistration
            .socketProtector = { socket -> protect(socket) }
        torEngine = TorEngine(applicationContext)
        // Sudden-death kill-switch (PART C audit): a winner
        // OpenVPN/SSTP/SoftEther TUN that dies or tears down
        // for internal reconnect left NO VPN interface until
        // the next monitor cycle (10-90 s direct leak).
        // Routes now notify immediately; arm the blocking
        // placeholder in that moment. Gated to a CONNECTED
        // session the user did not stop — connect/probe/
        // teardown flows own the placeholder otherwise.
        val onRouteTunDown: () -> Unit = {
            // Only a route winner's own TUN death arms the
            // placeholder: a superseded route dying during
            // a successor Aether/config session must not
            // replace the successor TUN.
            val kind = activeCandidate?.kind
            if (!userStopped.get() &&
                VpnState.state.value == ConnectionState.CONNECTED &&
                (kind?.isOpenVpn == true ||
                    kind == CandidateKind.SSTP_VPNGATE ||
                    kind == CandidateKind.SOFTETHER_VPNGATE)
            ) {
                establishBlockingTun("route tun sudden death")
            }
        }
        openVpnRoute = OpenVpnRoute(
            this,
            fallbackDns = {
                listOf(dnsService().primary, dnsService().secondary)
            },
            onTunDown = onRouteTunDown,
            onTunUp = {
                // Core re-established after internal reconnect:
                // placeholder (if armed) is superseded. Only
                // for a route winner: a superseded route
                // coming up must not drop the successor's
                // switch placeholder.
                val kind = activeCandidate?.kind
                if (blockingActive &&
                    VpnState.state.value ==
                        ConnectionState.CONNECTED &&
                    (kind?.isOpenVpn == true ||
                        kind == CandidateKind.SSTP_VPNGATE ||
                        kind == CandidateKind.SOFTETHER_VPNGATE)
                ) {
                    stopBlockingTun()
                    VpnState.updateInfo {
                        if (it.noticeRes ==
                            R.string.notice_kill_switch_blocking
                        ) {
                            it.copy(noticeRes = null)
                        } else it
                    }
                }
            },
        )
        sstpRoute = SstpRoute(
            this,
            fallbackDns = {
                listOf(dnsService().primary, dnsService().secondary)
            },
            onTunDown = onRouteTunDown,
        )
        softEtherRoute = SoftEtherRoute(
            this,
            fallbackDns = {
                listOf(dnsService().primary, dnsService().secondary)
            },
            onTunDown = onRouteTunDown,
        )
        xrayProcess = XrayProcess(this)
        registerNetworkWatcher()
        // QS tile freshness is owned HERE, not by
        // MainActivity (service-lifecycle audit): state
        // changes with no activity alive (notification
        // Disconnect, failover exhaustion, always-on
        // restore, tile-tap connect with the shade then
        // closed) left the tile showing the stale state
        // until the next bind. The service is the one
        // component alive for every transition; the
        // tile still observes live while listening.
        scope.launch {
            // State alone misses in-place failover:
            // CONNECTED stays CONNECTED while
            // reconnecting flips in info, and the tile
            // kept reading Connected with the shade
            // closed. Watch both, deduped so 1/s stats
            // emissions do not rebind the tile.
            var lastTileKey: String? = null
            fun tileKey(): String =
                VpnState.state.value.name + "|" +
                    VpnState.info.value.reconnecting + "|" +
                    VpnState.info.value.dnsOnly
            fun refreshTileIfChanged() {
                val key = tileKey()
                if (key == lastTileKey) return
                lastTileKey = key
                app.wallweb.vpn.WallWebTileService
                    .requestRefresh(this@WallWebVpnService)
            }
            launch {
                VpnState.info.collect { refreshTileIfChanged() }
            }
            VpnState.state.collect { refreshTileIfChanged() }
        }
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
            // Capability signature per network (idle
            // audit): onCapabilitiesChanged also fires
            // for signal-strength / bandwidth-estimate
            // churn, which on mobile is frequent; each
            // one used to cancel+relaunch the debounce
            // job and, 2.5 s later, run a full snapshot
            // (binder IPCs + SSID HMAC) only to find the
            // same network key. Only changes that can
            // move the snapshot key / captive / validated
            // verdict schedule a check now.
            val capsSignatures =
                java.util.concurrent.ConcurrentHashMap<Network, String>()
            fun capsSignature(caps: NetworkCapabilities): String {
                val ssid = if (
                    Build.VERSION.SDK_INT >= Build.VERSION_CODES.S
                ) {
                    (caps.transportInfo as?
                        android.net.wifi.WifiInfo)?.ssid
                } else {
                    null
                }
                // Data-SIM switch on the same cellular
                // network object (MCI -> SamanTel) changes
                // only the subscription: without it in the
                // signature the switch never scheduled a
                // network check.
                val subId = if (
                    Build.VERSION.SDK_INT >= Build.VERSION_CODES.R
                ) {
                    (caps.transportInfo as?
                        android.net.TelephonyNetworkSpecifier)
                        ?.subscriptionId
                } else {
                    null
                }
                return listOf(
                    caps.hasCapability(
                        NetworkCapabilities.NET_CAPABILITY_INTERNET,
                    ),
                    caps.hasCapability(
                        NetworkCapabilities.NET_CAPABILITY_VALIDATED,
                    ),
                    caps.hasCapability(
                        NetworkCapabilities.NET_CAPABILITY_CAPTIVE_PORTAL,
                    ),
                    caps.hasTransport(
                        NetworkCapabilities.TRANSPORT_WIFI,
                    ),
                    caps.hasTransport(
                        NetworkCapabilities.TRANSPORT_CELLULAR,
                    ),
                    caps.hasTransport(
                        NetworkCapabilities.TRANSPORT_ETHERNET,
                    ),
                    caps.hasTransport(
                        NetworkCapabilities.TRANSPORT_VPN,
                    ),
                    ssid ?: "",
                    subId ?: -1,
                ).joinToString("|")
            }
            val callback = object : ConnectivityManager.NetworkCallback() {
                override fun onAvailable(network: Network) =
                    scheduleNetworkCheck()
                override fun onLost(network: Network) {
                    capsSignatures.remove(network)
                    scheduleNetworkCheck()
                }
                override fun onCapabilitiesChanged(
                    network: Network,
                    caps: NetworkCapabilities,
                ) {
                    val signature = capsSignature(caps)
                    if (capsSignatures.put(network, signature) !=
                        signature
                    ) {
                        scheduleNetworkCheck()
                    }
                }
            }
            networkCallback = callback
            cm.registerNetworkCallback(request, callback)
        } catch (t: Throwable) {
            Log.w(TAG, "network watcher registration failed", t)
        }
    }

    private fun scheduleNetworkCheck() {
        if (VpnState.state.value == ConnectionState.DISCONNECTED) return
        val generationAtSchedule = connectGeneration
        networkCheckJob?.cancel()
        networkCheckJob = scope.launch {
            delay(NETWORK_DEBOUNCE_MS)
            // Superseded by a switch/reconnect meanwhile: its own
            // network handling owns the session now.
            if (generationAtSchedule != connectGeneration) return@launch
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
        val snapshot = NetworkIdentity.snapshot(this)
        // Resolver cache must not serve old-network
        // answers on the new network (core audit P2).
        app.wallweb.vpn.dns.ResolverRacer
            .noteNetworkKey(snapshot.key)
        // Same for WARP registration cooldowns /
        // dead-endpoint marks.
        app.wallweb.vpn.amneziawg.AmneziaWgProcess
            .noteNetworkKey(snapshot.key)
        if (VpnState.state.value == ConnectionState.DISCONNECTED) return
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
            // Pause, don't kill: keep the tunnel state and wait for the
            // next network event; when the portal sign-in completes the
            // key change re-enters here and reconnects (audit). Killing
            // the VPN left the user unprotected with no auto-resume.
            DiagLog.log("captive portal, waiting", "network=${snapshot.key}")
            VpnState.updateInfo { it.copy(noticeRes = R.string.error_captive_portal) }
            return
        }
        if (reconnectLoopActive) {
            // A reconnect/shutdown loop already owns
            // recovery: record the new network (so the
            // same-network capability events stop
            // re-entering here), drop the old network's
            // shutdown verdict, and wake the loop's
            // backoff / 15-min wait to retry NOW on the
            // new network instead of after the delay.
            activeNetworkKey = snapshot.key
            activeNetworkLabel = snapshot.label
            clearShutdownCache()
            signalNetworkChange()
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
        // Network-switch stability (code 124): a Wi-Fi /
        // mobile / operator change used to tear the whole
        // session down and re-run the ladder even when
        // the tunnel itself survives the switch (MASQUE
        // migration, WireGuard roaming, Tor circuits,
        // config TCP re-dial by the core). Probe the LIVE
        // tunnel first; only a failed proof rebuilds.
        // The 2.5 s debounce above stays the anti-flap
        // gate, and MASQUE priority is untouched — the
        // winning method simply keeps running.
        if (VpnState.state.value ==
            ConnectionState.CONNECTED &&
            (activeCandidate != null || activeByeDpi)
        ) {
            probeKeepTunnelOnNetworkChange(snapshot)
            return
        }
        reconnectForNetworkChange(snapshot)
    }

    /** Proof through the live tunnel on the new network;
     *  success adopts the network with NO teardown, no
     *  TUN rebuild and no method switch. Failure falls
     *  back to the existing full reconnect. */
    private fun probeKeepTunnelOnNetworkChange(
        snapshot: NetworkIdentity.Snapshot,
    ) {
        val generation = connectGeneration
        val candidate = activeCandidate
        val byedpi = activeByeDpi
        networkKeepJob?.cancel()
        networkKeepJob = scope.launch {
            val proof = withContext(Dispatchers.IO) {
                try {
                    when {
                        byedpi -> TunnelProber.probeOnce(
                            timeoutMs = 8_000,
                            port = Config.BYEDPI_SOCKS_PORT,
                            fastAccept = true,
                        )
                        candidate == null -> null
                        candidate.kind.isRouteTun ->
                            TunnelProber.probeDirect(
                                timeoutMs = 8_000,
                                context = this@WallWebVpnService,
                                pingCapMs = 0,
                            )
                        candidate.kind == CandidateKind.TOR ->
                            TunnelProber.probeOnce(
                                timeoutMs = 15_000,
                                port = Config.TOR_SOCKS_PORT,
                                fastAccept = true,
                                allowTorExit = true,
                            )
                        candidate.kind.isXrayConfig ->
                            TunnelProber.probeOnce(
                                timeoutMs = 8_000,
                                port = Config.XRAY_SOCKS_PORT,
                                fastAccept = true,
                                configProof = true,
                            )
                        else -> TunnelProber.probeOnce(
                            timeoutMs = 8_000,
                            port = Config.AETHER_SOCKS_PORT,
                            fastAccept = true,
                        )
                    }
                } catch (_: Throwable) {
                    null
                }
            }
            if (generation != connectGeneration ||
                userStopped.get() ||
                VpnState.state.value !=
                ConnectionState.CONNECTED
            ) {
                return@launch
            }
            // The network may have moved again while
            // probing: only adopt the snapshot we proved
            // on; a newer change re-enters the watcher.
            val now = NetworkIdentity.snapshot(
                this@WallWebVpnService,
            )
            if (now.key != snapshot.key) {
                DiagLog.log(
                    "network keep probe stale",
                    "proved=${snapshot.key} now=${now.key}",
                )
                scheduleNetworkCheck()
                return@launch
            }
            // Keep bar = monitor bar (audit code 127):
            // a surviving tunnel whose exit MOVED on
            // the new network (MASQUE migration to
            // RU/CN or IR on a foreign/pinned method,
            // warp lost) is not a keep — adopting it
            // published the wrong exit as "kept" until
            // the next monitor cycle. Tor T1/null exit
            // is unverified, not drift (monitor's real
            // -exit lookup owns that verdict).
            val proofExit = normalizeCountry(
                proof?.exitCountry,
            )
            val keepOk = proof?.success == true &&
                (byedpi || candidate == null ||
                    (!ExitPolicy.isExcluded(proofExit) &&
                        !(candidate.foreignExit &&
                            proofExit == "IR") &&
                        !(candidate.kind.isWarpExit &&
                            !proof.warpOn) &&
                        (candidate.targetCountry == null ||
                            proofExit == null ||
                            proofExit == normalizeCountry(
                                candidate.targetCountry,
                            )) &&
                        (activeConfigCountry == null ||
                            proofExit == null ||
                            proofExit == normalizeCountry(
                                activeConfigCountry,
                            ))))
            if (keepOk && proof != null) {
                activeNetworkKey = snapshot.key
                activeNetworkLabel = snapshot.label
                activeSnapshot = snapshot
                // Tell Android which physical network the
                // VPN now rides (metering/validation UI).
                try {
                    val cm = getSystemService(
                        ConnectivityManager::class.java,
                    )
                    // Prefer the validated default
                    // physical network: first-listed can
                    // be a captive/unvalidated Wi-Fi
                    // while cellular carries the tunnel.
                    val physicalNetworks =
                        cm?.allNetworks?.filter {
                            val caps =
                                cm.getNetworkCapabilities(it)
                            caps != null &&
                                caps.hasCapability(
                                    NetworkCapabilities
                                        .NET_CAPABILITY_INTERNET,
                                ) &&
                                caps.hasCapability(
                                    NetworkCapabilities
                                        .NET_CAPABILITY_NOT_VPN,
                                )
                        }.orEmpty()
                    val physical = physicalNetworks
                        .firstOrNull { it == cm?.activeNetwork }
                        ?: physicalNetworks.firstOrNull {
                            cm?.getNetworkCapabilities(it)
                                ?.hasCapability(
                                    NetworkCapabilities
                                        .NET_CAPABILITY_VALIDATED,
                                ) == true
                        }
                        ?: physicalNetworks.firstOrNull()
                    if (physical != null) {
                        setUnderlyingNetworks(
                            arrayOf(physical),
                        )
                    }
                } catch (_: Throwable) {
                }
                DiagLog.log(
                    "network changed, tunnel kept",
                    "network=${snapshot.key} " +
                        "method=${candidate?.id ?: "byedpi"} " +
                        "exit=${proof.exitCountry}",
                )
                logRoutePath(
                    candidate,
                    proof.exitCountry
                        ?: VpnState.info.value.exitCountry,
                    byedpi = byedpi,
                )
                VpnState.updateInfo {
                    it.copy(
                        noticeRes =
                            R.string.notice_network_kept,
                        exitCountry = proof.exitCountry
                            ?: it.exitCountry,
                    )
                }
            } else {
                DiagLog.log(
                    "network changed, tunnel dead, reconnecting",
                    "network=${snapshot.key} " +
                        "method=${candidate?.id ?: "byedpi"} " +
                        "proof=${proof?.success} " +
                        "exit=$proofExit " +
                        "warp=${proof?.warpOn}",
                )
                reconnectForNetworkChange(snapshot)
            }
        }
    }

    private fun reconnectForNetworkChange(snapshot: NetworkIdentity.Snapshot) {
        DiagLog.log("auto-reconnecting on new network", "network=${snapshot.key}")
        if (activeConfig != null && activeConfigMethodId == null) {
            scheduleConfigReconnect()
            return
        }
        scheduleReconnect(
            noticeRes = R.string.notice_network_reconnecting,
            reconnectedNoticeRes = R.string.notice_network_reconnected,
        )
    }

    /**
     * Full reconnect through the normal ladder (memory-ranked). Used on
     * network change and when an OpenVPN/Tor tunnel dies or degrades —
     * those routes own/rebuild their TUN, so the Aether in-place failover
     * does not apply; the failing method was already recorded so ranking
     * demotes it. Runs on reconnectJob, which teardown does not cancel.
     */
    private fun scheduleReconnect(noticeRes: Int, reconnectedNoticeRes: Int) {
        if (reconnectJob?.isActive == true) return
        reconnectLoopActive = true
        reconnectNetworkChanged = false
        val epoch = ++reconnectEpoch
        VpnState.updateInfo { it.copy(noticeRes = noticeRes) }
        reconnectJob = scope.launch {
            // Retry with backoff (Farham: «قطع خودکار و وصل شدن به
            // پروتکل دیگه نداره»): one failed ladder is not a dead
            // end. Each attempt re-runs the full memory-ranked ladder
            // (failed methods demoted, so the next protocol gets its
            // turn); state stays CONNECTING + notice visible between
            // attempts; user Disconnect cancels the loop.
            val screenOff = screenOff()
            // Fewer attempts when screen-off/battery-
            // constrained (v0.7.13); placeholder keeps
            // blocking after exhaustion either way.
            val backoffsMs = if (screenOff ||
                batteryConstrainedCached()
            ) {
                longArrayOf(400, 15_000, 60_000)
            } else {
                longArrayOf(400, 5_000, 15_000, 30_000, 60_000, 120_000)
            }
            try {
                // Rank 3 gate: in shutdown/whitelist no
                // ladder can work; probe first (~4 s)
                // instead of burning every attempt.
                val initialVerdict = shutdownVerdict()
                if (initialVerdict !=
                    app.wallweb.vpn.ShutdownDetector
                        .Verdict.NONE
                ) {
                    val lifted = awaitShutdownLift(
                        epoch, initialVerdict,
                    ) ?: return@launch
                    if (lifted !=
                        app.wallweb.vpn.ShutdownDetector
                            .Verdict.NONE
                    ) {
                        finishShutdownStop(lifted)
                        return@launch
                    }
                }
                for ((attempt, backoff) in backoffsMs.withIndex()) {
                    val wasDnsOnly = VpnState.info.value.dnsOnly
                    teardownConnection(stopService = false)
                    // ByeDPI predecessor included (PART B):
                    // its traffic was desync-protected, so
                    // the reconnect gap must not go direct
                    // for the whole reprobe+ladder. Own
                    // package is excluded from the
                    // placeholder TUN, so ciadpi probes
                    // still reach the network.
                    if (!wasDnsOnly) {
                        establishBlockingTun(
                            "reconnect attempt ${attempt + 1}",
                        )
                    }
                    VpnState.set(ConnectionState.CONNECTING)
                    VpnState.updateInfo {
                        it.copy(
                            noticeRes = noticeRes, reconnecting = true,
                            reconnectAttempt = attempt + 1,
                            reconnectTotal = backoffsMs.size,
                        )
                    }
                    // Never leave a frozen speed notification behind.
                    updateReconnectNotification(attempt + 1, backoffsMs.size)
                    if (waitReconnectDelay(
                            backoff + (backoff / 5).let { j ->
                                if (j > 0) {
                                    kotlin.random.Random.nextLong(j)
                                } else {
                                    0L
                                }
                            },
                        )
                    ) {
                        DiagLog.log(
                            "reconnect backoff woken " +
                                "by network change",
                        )
                    }
                    if (userStopped.get() || epoch != reconnectEpoch) return@launch
                    // No teardown wait: token-guarded parallel
                    // stops cannot kill this attempt's cores,
                    // and a same-core exec queues only behind
                    // that core's predecessor stop.
                    DiagLog.log(
                        "auto-reconnect attempt",
                        "attempt=${attempt + 1}/${backoffsMs.size}",
                    )
                    // Recovery never asks: the sheet would
                    // strand a screen-off reconnect (audit).
                    sessionAskAfterTest = false
                    startTunnel(
                        noticeRes = reconnectedNoticeRes,
                        internal = true,
                        // Recovery of THIS session: keep
                        // its location/country snapshot,
                        // not whatever the UI now shows.
                        reuseSessionSnapshot = true,
                    )
                    connectJob?.join()
                    if (userStopped.get() || epoch != reconnectEpoch) return@launch
                    if (VpnState.state.value == ConnectionState.CONNECTED) {
                        reconnectLoopActive = false
                        VpnState.updateInfo { it.copy(reconnecting = false) }
                        val methodRes = VpnState.info.value.methodNameRes
                        if (methodRes != null) {
                            VpnState.updateInfo {
                                it.copy(
                                    noticeRes = R.string.notice_switched_to,
                                    noticeArgRes = methodRes,
                                )
                            }
                        }
                        return@launch
                    }
                    if (userStopped.get()) return@launch
                    // Rank 3: a failed ladder on a
                    // shutdown/whitelist network must not
                    // spin the remaining attempts.
                    if (attempt < backoffsMs.lastIndex) {
                        val verdict = shutdownVerdict()
                        if (verdict !=
                            app.wallweb.vpn.ShutdownDetector
                                .Verdict.NONE
                        ) {
                            val lifted = awaitShutdownLift(
                                epoch, verdict,
                            ) ?: return@launch
                            if (lifted !=
                                app.wallweb.vpn
                                    .ShutdownDetector
                                    .Verdict.NONE
                            ) {
                                finishShutdownStop(lifted)
                                return@launch
                            }
                            continue
                        }
                    }
                    // Ladder failed: loop retries after backoff instead
                    // of leaving the user disconnected.
                    VpnState.set(ConnectionState.CONNECTING)
                    VpnState.updateInfo {
                        it.copy(errorRes = null, noticeRes = noticeRes)
                    }
                }
                reconnectLoopActive = false
                DiagLog.log("auto-reconnect exhausted", "attempts=${backoffsMs.size}")
                // Exhaustion: KEEP blocking (kill switch)
                // with Disconnect in the notification,
                // instead of silently going direct.
                if (blockingActive) {
                    VpnState.set(ConnectionState.CONNECTING)
                    VpnState.updateInfo {
                        it.copy(
                            errorRes =
                                R.string.error_connect_timeout,
                            noticeRes =
                                R.string.notice_kill_switch_blocking,
                            reconnecting = false,
                        )
                    }
                    updateReconnectNotification(0, 0)
                } else {
                    VpnState.updateInfo { it.copy(errorRes = R.string.error_connect_failed) }
                    stopTunnel(userInitiated = false)
                }
            } catch (e: CancellationException) {
                throw e
            } catch (t: Throwable) {
                reconnectLoopActive = false
                Log.e(TAG, "reconnect failed", t)
                CrashLog.record("scheduleReconnect", t)
                VpnState.updateInfo { it.copy(errorRes = R.string.error_connect_failed) }
                stopTunnel(userInitiated = false)
            }
        }
    }

    /** True when an external ACTION_START asks for
     *  exactly the tunnel session already connecting/
     *  connected (same selection snapshot): a duplicate,
     *  not a switch. Config/DNS sessions never match. */
    private fun sameTunnelIntent(): Boolean {
        if (VpnState.state.value ==
            ConnectionState.DISCONNECTED ||
            activeConfig != null ||
            VpnState.info.value.dnsOnly ||
            Prefs.persistedSession()?.kind != "tunnel"
        ) {
            return false
        }
        val pickedCountry = Prefs.targetCountry
            ?: when (Prefs.selectedLocationId) {
                "chain" -> Prefs.chainCountry
                "config" -> Prefs.configCountry
                "vpngate" -> Prefs.vpnGateCountry
                "vpnbook" -> Prefs.vpnBookCountry
                "tor" -> Prefs.torExitCountry
                else -> null
            }
        return sessionLocationId == Prefs.selectedLocationId &&
            sessionTargetCountry == Prefs.targetCountry &&
            sessionWarpMode == Prefs.warpModeEnum &&
            sessionByeDpiEnabled == Prefs.byeDpiEnabled &&
            (sessionLocationId != "tor" ||
                app.wallweb.vpn.tor.TorEngine
                    .sessionTransport == Prefs.torTransport) &&
            sessionPickedCountry() ==
            pickedCountry?.uppercase()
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
                    val deferred = choiceDeferred
                    if (deferred == null || deferred.isCompleted) {
                        // Ask-sheet zombie (v0.7.8): this
                        // start created/reached a service
                        // with no pending choice (process
                        // death, stale sheet). Returning
                        // START_STICKY left an idle service
                        // Android kept resurrecting. Stop
                        // (NOT_STICKY) only when nothing is
                        // connected or connecting. While
                        // CONNECTING/CONNECTED this stray
                        // action must not downgrade the live
                        // session to NOT_STICKY (v0.7.10):
                        // process death mid-session would
                        // then not restore the tunnel.
                        if (VpnState.state.value ==
                            ConnectionState.DISCONNECTED
                        ) {
                            DiagLog.log(
                                "choose route with no pending " +
                                    "choice, stopping zombie",
                            )
                            stopSelf()
                            return START_NOT_STICKY
                        }
                        return START_STICKY
                    }
                    deferred.complete(chosen)
                    // Valid pick (v0.7.9): a real session
                    // follows, so sticky like every other
                    // start — NOT_STICKY is only for the
                    // zombie no-pending-choice case above,
                    // else process death mid-session would
                    // not restore an ask-picked tunnel.
                    return START_STICKY
                }
                ACTION_START_CONFIG -> {
                    val link = intent.getStringExtra(EXTRA_CONFIG_LINK)
                    val source = intent.getStringExtra(EXTRA_CONFIG_SOURCE)
                        ?: "config"
                    val config = link?.let {
                        V2RayConfigParser.parse(it, source)
                    }
                    val chain = intent.getBooleanExtra(
                        EXTRA_CONFIG_CHAIN, false,
                    )
                    // Double-tap / cross-surface duplicate of
                    // the config already connecting/connected:
                    // a restart would tear down the very
                    // session the user just asked for.
                    if (config != null &&
                        VpnState.state.value !=
                        ConnectionState.DISCONNECTED &&
                        activeConfigMethodId == null &&
                        activeConfig?.dedupeKey ==
                        config.dedupeKey &&
                        activeConfigChain == chain
                    ) {
                        DiagLog.log(
                            "duplicate config start ignored",
                            "name=${config.name} chain=$chain",
                        )
                        return START_STICKY
                    }
                    if (config == null) {
                        // An invalid link must not kill or
                        // repaint a live session it never
                        // replaced.
                        if (VpnState.state.value ==
                            ConnectionState.DISCONNECTED
                        ) {
                            startForegroundSafe(connected = false)
                            VpnState.updateInfo {
                                it.copy(
                                    errorRes =
                                        R.string.error_config_invalid,
                                )
                            }
                            stopTunnel(userInitiated = false)
                        }
                    } else {
                        startForegroundSafe(connected = false)
                        startConfigTunnel(config, chain = chain)
                    }
                }
                ACTION_START_DNS -> {
                    // Duplicate DNS-only start (same service
                    // already connecting/connected) is a
                    // no-op, not a restart.
                    if (VpnState.state.value !=
                        ConnectionState.DISCONNECTED &&
                        Prefs.persistedSession()?.kind == "dns" &&
                        sessionDnsServiceId ==
                        Prefs.dnsServiceId &&
                        sessionDnsAutoPickedId ==
                        Prefs.dnsAutoPickedId
                    ) {
                        DiagLog.log("duplicate dns start ignored")
                        return START_STICKY
                    }
                    // Foreground first: startForegroundService gives ~5s to
                    // call startForeground or Android kills the app.
                    startForegroundSafe(connected = false, dnsOnly = true)
                    startDnsOnly()
                }
                ACTION_START -> {
                    // Notification Reconnect is only built while
                    // disconnected, but the shade copy can go
                    // stale: tapping it after connecting another
                    // way tore the live tunnel down as a switch.
                    if (intent.getBooleanExtra(
                            EXTRA_ONLY_IF_DISCONNECTED, false,
                        ) && VpnState.state.value !=
                        ConnectionState.DISCONNECTED
                    ) {
                        return START_STICKY
                    }
                    // Identical method intent already
                    // connecting/connected (double-tap, or
                    // re-picking the live method): restarting
                    // it would tear down the session the user
                    // just asked for. A CHANGED selection is
                    // an instant switch and falls through.
                    if (sameTunnelIntent()) {
                        DiagLog.log("duplicate tunnel start ignored")
                        return START_STICKY
                    }
                    startForegroundSafe(connected = false)
                    startTunnel()
                }
                null -> {
                    // Sticky restart / always-on after
                    // process death (v0.7.8): restore the
                    // PERSISTED session type instead of
                    // silently converting a config or
                    // DNS-only session into the default
                    // full-tunnel ladder.
                    restorePersistedSession()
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
     * Null-intent restart (v0.7.8): restore the persisted
     * session type. Normal tunnel sessions keep the
     * always-on auto behavior (full ladder with the
     * session snapshot); DNS-only restarts DNS-only; a
     * config session refetches the catalog and reconnects
     * THAT config — if it is gone, the service stays down
     * with a notice instead of substituting the ladder.
     * No persisted session (always-on first start) keeps
     * the old auto behavior.
     */
    private fun restorePersistedSession() {
        if (Prefs.noteRestoreAttempt()) {
            DiagLog.log(
                "sticky restore quarantined",
                "crash loop: 3 restores in 10 min",
            )
            Prefs.clearPersistedSession()
            Prefs.clearRestoreAttempts()
            VpnState.updateInfo {
                it.copy(errorRes = R.string.error_connect_failed)
            }
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf()
            return
        }
        val persisted = Prefs.persistedSession()
        DiagLog.log(
            "sticky restart restore",
            "kind=${persisted?.kind ?: "none"}",
        )
        when (persisted?.kind) {
            "dns" -> {
                startForegroundSafe(connected = false, dnsOnly = true)
                startDnsOnly()
            }
            "config" -> {
                startForegroundSafe(connected = false)
                val key = persisted.configKey
                if (key.isNullOrEmpty()) {
                    Prefs.clearPersistedSession()
                    VpnState.updateInfo {
                        it.copy(errorRes = R.string.error_config_failed)
                    }
                    stopForeground(STOP_FOREGROUND_REMOVE)
                    stopSelf()
                    return
                }
                val generationAtRestore = connectGeneration
                connectJob = scope.launch {
                    val item = withContext(Dispatchers.IO) {
                        ConfigCatalog.ensureLoadedBlocking(
                            this@WallWebVpnService,
                            System.currentTimeMillis() + 180_000,
                        ).firstOrNull {
                            it.config.dedupeKey == key
                        }
                    }
                    // Superseded / user stopped meanwhile:
                    // their intent owns the service now.
                    if (generationAtRestore != connectGeneration ||
                        userStopped.get() ||
                        VpnState.state.value !=
                        ConnectionState.DISCONNECTED
                    ) {
                        return@launch
                    }
                    if (item == null) {
                        DiagLog.log(
                            "config restore impossible",
                            "key not in catalog, staying down",
                        )
                        Prefs.clearPersistedSession()
                        VpnState.updateInfo {
                            it.copy(
                                errorRes =
                                    R.string.error_config_failed,
                            )
                        }
                        stopForeground(STOP_FOREGROUND_REMOVE)
                        stopSelf()
                        return@launch
                    }
                    // Internal: state was just verified
                    // DISCONNECTED and this restore job
                    // itself would trip the gate's busy
                    // check (connectJob active).
                    startConfigTunnel(
                        item.config,
                        chain = persisted.chain,
                        internal = true,
                    )
                }
            }
            "tunnel" -> {
                // Restore the session snapshot, then the
                // normal ladder (always-on auto).
                sessionLocationId = persisted.locationId
                sessionWarpMode = try {
                    app.wallweb.vpn.WarpMode.valueOf(
                        persisted.warpMode,
                    )
                } catch (_: Throwable) {
                    app.wallweb.vpn.WarpMode.AUTO
                }
                sessionChainCountry = persisted.chainCountry
                sessionConfigCountry = persisted.configCountry
                sessionVpnGateCountry = persisted.vpnGateCountry
                sessionVpnBookCountry = persisted.vpnBookCountry
                sessionTorExitCountry = persisted.torExitCountry
                sessionTargetCountry = persisted.targetCountry
                sessionTargetCountry?.let { cc ->
                    sessionChainCountry = cc
                    sessionConfigCountry = cc
                    sessionVpnGateCountry = cc
                    sessionVpnBookCountry = cc
                    sessionTorExitCountry = cc
                }
                sessionByeDpiEnabled = persisted.byeDpiEnabled
                sessionKillSwitch = Prefs.killSwitch
        Prefs.sessionKillSwitch = sessionKillSwitch
                // Split is not in the persisted session;
                // restore it from prefs like killSwitch.
                SplitTunnel.captureSession()
                // Smart routing / DNS / ask-after-test /
                // Tor transport are not persisted either
                // (settings audit): reuseSessionSnapshot
                // skipped captureSessionSnapshot, so a
                // sticky/always-on restore silently ran
                // with smart routing OFF (field default),
                // Cloudflare DNS (null snapshot) and ask
                // mode off, whatever Settings said.
                // Restore them from prefs like killSwitch.
                sessionSmartRouting = Prefs.smartRouting
                sessionDnsServiceId = Prefs.dnsServiceId
                sessionDnsAutoPickedId = Prefs.dnsAutoPickedId
                publishDnsSessionSnapshot()
                // Sticky/always-on restore is recovery, not a
                // fresh user connect: never ask (audit).
                sessionAskAfterTest = false
                sessionPrivateDns = privateDnsActive()
                app.wallweb.vpn.tor.TorEngine.sessionTransport =
                    Prefs.torTransport
                startForegroundSafe(connected = false)
                startTunnel(
                    internal = true,
                    reuseSessionSnapshot = true,
                )
            }
            else -> {
                startForegroundSafe(connected = false)
                startTunnel()
            }
        }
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

    /**
     * Single entry gate for every external start (tunnel / config /
     * DNS-only): if anything is up or in flight, cancel it and run
     * [starter] IMMEDIATELY in this call stack (instant switch).
     * The old gate waited up to SWITCH_WAIT_MS for the old
     * connectJob to join, then up to another SWITCH_WAIT_MS for
     * cores to exit — up to ~12 s where the tap looked dead and
     * the old proof/teardown owned the switch. That wait is not
     * needed for safety anymore:
     * - teardown bumps the generation and sets the old
     *   generation's own cancel flag (never reset), so old
     *   blocking proof/Tor/ByeDPI loops abort at their next
     *   check instead of reviving under the successor;
     * - every core stop is token/identity-guarded, so the
     *   parallel teardown can never kill a successor core;
     * - a successor core exec queues only behind that same
     *   core's predecessor stop inside its synchronized
     *   start() (port safety), never behind unrelated cores,
     *   the old ladder, or its proof budget;
     * - the kill-switch placeholder arms BEFORE the starter
     *   runs, so the gap never leaks direct (DNS-only
     *   predecessors excepted, as before).
     * Returns true when the start was gated (already run);
     * false = idle, caller proceeds inline.
     */
    private fun gateSwitch(starter: () -> Unit): Boolean {
        val busy = VpnState.state.value != ConnectionState.DISCONNECTED ||
            connectJob?.isActive == true ||
            reconnectJob?.isActive == true ||
            activeCandidate != null || activeConfig != null || tunFd != null
        if (!busy) return false
        DiagLog.log(
            "switching connection (gate, instant)",
            "state=${VpnState.state.value} active=${activeCandidate?.id} " +
                "config=${activeConfig?.name} dnsOnly=${VpnState.info.value.dnsOnly}",
        )
        // Newest user intent wins: cancel any auto-reconnect
        // loop for the session being replaced. Its flag must
        // reset too, or a failed successor starter would keep
        // the foreground service zombie-CONNECTING (its
        // stopTunnel reads reconnectLoopActive).
        reconnectEpoch++
        reconnectLoopActive = false
        try { reconnectJob?.cancel() } catch (_: Throwable) {}
        reconnectJob = null
        try { networkCheckJob?.cancel() } catch (_: Throwable) {}
        userStopped.set(false)
        val wasDnsOnly = VpnState.info.value.dnsOnly
        activeConfig = null // config starter re-sets it from its capture
        teardownConnection(stopService = false)
        // The placeholder must honour the kill-switch
        // setting the user has NOW, not the replaced
        // session's snapshot: toggling it on while
        // connected then switching leaked the whole gap
        // direct under the old snapshot. The starter
        // re-captures the full snapshot right after.
        sessionKillSwitch = Prefs.killSwitch
        Prefs.sessionKillSwitch = sessionKillSwitch
        // Kill-switch placeholder for the switch gap
        // (never DNS-only predecessors; ByeDPI included
        // since PART B — see scheduleReconnect).
        if (!wasDnsOnly) {
            establishBlockingTun("switch")
        }
        // Clear the replaced session's identity NOW: home /
        // protocols / notification / QS must not keep showing
        // the old method, ping and exit as the connecting
        // target while the successor proves. The starter
        // publishes its own stage/attempt right after.
        VpnState.updateInfo {
            it.copy(
                methodNameRes = null, ping = PingState(),
                exitCountry = null, dnsOnly = false,
                dnsServiceName = null, probeResults = emptyList(),
                awaitingChoice = false, torBootstrapPct = null,
                reconnecting = false, reconnectAttempt = 0,
                reconnectTotal = 0, connectedSinceMs = 0,
                errorRes = null, noticeRes = null,
                noticeArgRes = null, upBps = 0, downBps = 0,
            )
        }
        VpnState.set(ConnectionState.CONNECTING)
        starter()
        return true
    }

    private fun coresRunning(): Boolean =
        (if (::aether.isInitialized) aether.isRunning else false) ||
            (if (::amneziaWg.isInitialized) {
                amneziaWg.isRunning
            } else {
                false
            }) ||
            (if (::xrayProcess.isInitialized) xrayProcess.isRunning else false) ||
            (if (::torEngine.isInitialized) torEngine.isBound else false) ||
            (if (::openVpnRoute.isInitialized) openVpnRoute.isRunning else false) ||
            (if (::sstpRoute.isInitialized) sstpRoute.isRunning else false) ||
            (if (::softEtherRoute.isInitialized) softEtherRoute.isRunning else false) ||
            byeDpi?.isRunning == true

    private fun startTunnel(
        noticeRes: Int? = null,
        internal: Boolean = false,
        reuseSessionSnapshot: Boolean = false,
    ) {
        if (!internal && gateSwitch { startTunnel(noticeRes, internal = true) }) return
        // Manual connect is never shutdown-gated, and a
        // stale verdict must not gate the next auto-retry.
        if (!internal) clearShutdownCache()
        if (reconnectJob?.isActive != true) userStopped.set(false)
        activeConfig = null
        val generation = beginGeneration()
        // New connect snapshots the selection; a recovery
        // reconnect reuses the session's (v0.7.3).
        if (!reuseSessionSnapshot) captureSessionSnapshot()
        Prefs.savePersistedSession(
            Prefs.PersistedSession(
                kind = "tunnel",
                locationId = sessionLocationId,
                warpMode = sessionWarpMode.name,
                chainCountry = sessionChainCountry,
                configCountry = sessionConfigCountry,
                vpnGateCountry = sessionVpnGateCountry,
                vpnBookCountry = sessionVpnBookCountry,
                torExitCountry = sessionTorExitCountry,
                targetCountry = sessionTargetCountry,
                byeDpiEnabled = sessionByeDpiEnabled,
            ),
        )
        VpnState.clearError()
        VpnState.set(ConnectionState.CONNECTING)
        DiagLog.log(
            "connect tapped",
            "location=$sessionLocationId mode=$sessionWarpMode " +
                "byedpi=$sessionByeDpiEnabled"
        )
        val snapshot = NetworkIdentity.snapshot(this)
        app.wallweb.vpn.dns.ResolverRacer
            .noteNetworkKey(snapshot.key)
        // Same for WARP registration cooldowns /
        // dead-endpoint marks.
        app.wallweb.vpn.amneziawg.AmneziaWgProcess
            .noteNetworkKey(snapshot.key)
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
        val location = Locations.byId(sessionLocationId)
        val mode = sessionWarpMode
        // Location never changes the selected protocol:
        // it only pins that protocol's exit country.
        // Auto/Foreign keep their multi-method ladders.
        // No fallback ladder with a country pick (another
        // country would break the pick).
        val candidates = Candidates.forSelectionAndCountry(
            location.kind, mode, sessionTargetCountry,
        )
        val fallbackCandidates = if (
            sessionTargetCountry != null
        ) {
            emptyList()
        } else {
            Candidates.fallbackFor(location.kind, mode)
        }
        if (candidates.isEmpty()) {
            // Excluded/malformed picked country (the
            // central ladder gate) or an unavailable
            // method: fail honestly now instead of
            // probing an empty ladder / another exit.
            DiagLog.log(
                "no candidates for selection",
                "location=${location.id} " +
                    "country=$sessionTargetCountry",
            )
            VpnState.updateInfo {
                it.copy(
                    errorRes =
                        R.string.error_country_failed_fallback,
                )
            }
            stopTunnel(userInitiated = false)
            return
        }
        if (!app.wallweb.vpn.CoreAvailability.locationAvailable(
                this, location.kind,
            )
        ) {
            // Chain/Config/Tor/WARP on a device whose ABI
            // has no such core (core audit P1): fail
            // honestly up front, before catalog load /
            // real-ping budgets burn for minutes.
            DiagLog.log(
                "core missing for location",
                app.wallweb.vpn.ErrorCodes.tag(
                    app.wallweb.vpn.ErrorCodes.CORE_MISSING,
                ) + " location=${location.id} abis=" +
                    Build.SUPPORTED_ABIS.joinToString(","),
            )
            VpnState.updateInfo {
                it.copy(errorRes = R.string.error_core_missing)
            }
            stopTunnel(userInitiated = false)
            return
        }
        if (!sessionByeDpiEnabled && !aether.binaryFile().exists() &&
            !amneziaWg.binaryFile().exists() &&
            candidates.all { it.kind.isSocksWarp }
        ) {
            // No arm64 Aether binary on this device (armv7/x86) and the
            // ladder has no OpenVPN/Tor route to fall back to: say so
            // honestly instead of probing candidates that cannot start.
            CrashLog.note(
                "libaether.so missing: nativeLibraryDir=" +
                    "${applicationInfo.nativeLibraryDir} abis=${Build.SUPPORTED_ABIS.joinToString(",")}"
            )
            VpnState.updateInfo { it.copy(errorRes = R.string.error_core_missing) }
            stopTunnel(userInitiated = false)
            return
        }
        activeNetworkKey = snapshot.key
        activeNetworkLabel = snapshot.label
        calibrateAutopilotAsync(snapshot)
        // Kill-switch first connect (cores audit PART A):
        // the placeholder used to arm only on reconnect/
        // switch, so the whole first ladder (minutes on
        // Foreign) ran with app traffic direct while the
        // user believed the kill switch covered them.
        // Own package is disallowed, so cores/probes still
        // work; winner TUN replaces the placeholder, and
        // a failed ladder drops it in teardown. No-op
        // when already armed (switch/reconnect) or when
        // the kill switch is off.
        val ksArmed = establishBlockingTun("first connect")
        val autoBest = mode == app.wallweb.vpn.WarpMode.AUTO
        VpnState.updateInfo {
            it.copy(
                stage = if (autoBest) ConnectStage.FINDING_BEST else ConnectStage.CONNECTING,
                probeResults = emptyList(),
                awaitingChoice = false,
                // Preserve unprotected warning (v0.7.32):
                // updateInfo used to erase it instantly.
                noticeRes = if (!ksArmed && sessionKillSwitch) {
                    R.string.notice_reconnect_unprotected
                } else noticeRes,
            )
        }

        connectJob = scope.launch {
          try {
            val extraResults = mutableListOf<RouteProbeUi>()
            var byeProbeResult: TunnelProbe? = null
            var byeElapsedMs = 0L
            // ByeDPI light mode first (if enabled): probe strategies on this
            // network; fail through to Aether when none passes. In
            // ask-after-test mode it becomes one tested method among the
            // Aether routes and the user picks. Explicit Tor/VPN Gate
            // locations are never hijacked by light mode.
            // ByeDPI does not change the IP: it must never hijack an
            // explicit Foreign/WARP location with an Iranian exit
            // (v0.3.8 audit P0). Auto location only.
            // ByeDPI only on Auto location AND Auto mode (v0.6.3):
            // a manual WG/MASQUE mode choice must not be pre-empted
            // by light mode either.
            val byeDpiApplies = sessionByeDpiEnabled &&
                (sessionTargetCountry == null ||
                    sessionTargetCountry == "IR") &&
                location.kind == LocationKind.AUTO &&
                mode == app.wallweb.vpn.WarpMode.AUTO
            // Smart gate (v0.7.39): a network where
            // ByeDPI keeps failing must not burn 60 s
            // before the learned ladder every connect.
            val byeRecent = Prefs.recentOutcomes(
                activeNetworkKey, "byedpi", location.id,
            )
            val byeDpiGated = byeDpiApplies &&
                !(byeRecent.first >= 3 && byeRecent.second == 0)
            if (byeDpiApplies && !byeDpiGated) {
                DiagLog.log(
                    "ByeDPI skipped by smart history",
                    "fails=${byeRecent.first} wins=${byeRecent.second}",
                )
            }
            if (byeDpiGated) {
                DiagLog.log("ByeDPI probing strategies")
                VpnState.updateInfo { it.copy(stage = ConnectStage.BYEDPI_PROBING) }
                val byeOutcome = withContext(Dispatchers.IO) {
                    // No sync strategy refresh on the
                    // connect path: a stale cache used to
                    // block here for the fetch (up to
                    // 10 s) before the first probe. Probe
                    // from the cached/bundled list now;
                    // refresh in the background for the
                    // next connect (single-flight, its
                    // own 24 h TTL inside refresh()).
                    val strategies =
                        ByeDpiStrategies.cached(
                            this@WallWebVpnService,
                        )
                    if (byeStrategyRefreshInFlight
                            .compareAndSet(false, true)
                    ) {
                        scope.launch(Dispatchers.IO) {
                            try {
                                ByeDpiStrategies.refresh(
                                    this@WallWebVpnService,
                                )
                            } catch (_: Throwable) {
                            } finally {
                                byeStrategyRefreshInFlight
                                    .set(false)
                            }
                        }
                    }
                    // Initial Auto probe cap ~10 s unless
                    // a learned champion exists on this
                    // network: unproven ByeDPI is a
                    // speculative light mode and must not
                    // burn 60 s before the real ladder.
                    // A fresh champion (needsSearch false)
                    // has earned the full search budget
                    // behind it; ask mode keeps the full
                    // budget too (its result is pick
                    // data, tested like every method).
                    val learnerStats = ByeDpiLearner.decode(
                        Prefs.byeDpiStatsJson(activeNetworkKey),
                    )
                    val hasChampion =
                        !ByeDpiLearner.needsSearch(
                            strategies.distinct(),
                            learnerStats,
                            System.currentTimeMillis(),
                        )
                    val byeBudgetMs = when {
                        !sessionAskAfterTest &&
                            !hasChampion -> 10_000L
                        batteryConstrainedCached() -> 25_000L
                        // v1.0.8: champion screen+confirm
                        // worst ~20 s; 60 s blocked the
                        // whole ladder before MASQUE.
                        else -> 25_000L
                    }
                    DiagLog.log(
                        "ByeDPI probe budget",
                        "budgetMs=$byeBudgetMs " +
                            "champion=$hasChampion " +
                            "ask=$sessionAskAfterTest",
                    )
                    ByeDpiProcess.probeDetailed(
                        this@WallWebVpnService, strategies,
                        Prefs.byeDpiBest(activeNetworkKey),
                        budgetMs = byeBudgetMs,
                        cancelled = cancelledFor(generation),
                        // PART B: same-network complete
                        // failure minutes ago skips the
                        // 60 s reprobe on every connect.
                        networkKey = activeNetworkKey,
                    )
                }
                byeElapsedMs = byeOutcome.elapsedMs
                val probed = byeOutcome.process?.let { proc ->
                    byeOutcome.strategy?.let { proc to it }
                }
                if (cancelled.get() || generation != connectGeneration) {
                    probed?.first?.stop()
                    return@launch
                }
                if (probed != null) {
                    byeDpi = probed.first
                    activeByeDpiStrategy = probed.second
                    if (byeOutcome.serviceResults.isNotEmpty()) {
                        DiagLog.log(
                            "ByeDPI per-service",
                            byeOutcome.serviceResults.entries
                                .joinToString(" ") {
                                    "${it.key}=${it.value}"
                                } +
                                if (byeOutcome.partial) {
                                    " partial=true" +
                                        " telegramIpBlocked=" +
                                        byeOutcome
                                            .telegramIpBlocked
                                } else {
                                    ""
                                },
                        )
                    }
                    // Judged-profile proof (v0.7.39):
                    // strategy already passed YouTube
                    // (and Telegram, unless partial —
                    // Telegram IP-blocked); Cloudflare
                    // trace must not veto it. Exit is
                    // known IR (ByeDPI does not change IP).
                    val byeProbe = TunnelProbe(
                        success = true,
                        latencyMs = byeOutcome.latencyMs,
                        exitCountry = "IR",
                        measuredAtMs = byeOutcome.measuredAtMs,
                        samples = byeOutcome.serviceResults
                            .values.count { it },
                    )
                    byeProbeResult = byeProbe
                    extraResults += RouteProbeUi(
                        candidateId = "byedpi",
                        methodNameRes = R.string.method_byedpi,
                        success = byeProbe.success,
                        pingMs = byeProbe.latencyMs.takeIf {
                            byeProbe.pingMeasured
                        },
                        pingMeasuredAtMs = byeProbe.measuredAtMs,
                        exitCountry = byeProbe.exitCountry,
                        failureReasonRes = if (byeProbe.success) null
                            else R.string.probe_fail_timeout,
                    )
                    if (byeProbe.success) {
                        Prefs.rememberByeDpiBest(activeNetworkKey, probed.second)
                        if (sessionAskAfterTest) {
                            // Ask mode: record the tested success now
                            // (like candidate probes); the winner path
                            // then skips its second record.
                            Prefs.recordProbeSuccess(
                                activeNetworkKey, activeNetworkLabel,
                                "byedpi", location.id, byeProbe.latencyMs,
                                byeOutcome.elapsedMs,
                                byeProbe.exitCountry,
                            )
                        }
                    } else {
                        Prefs.forgetByeDpiBest(activeNetworkKey)
                        // Trace failed: do not leave ciadpi running
                        // while Aether probes (port/state confusion).
                        try { probed.first.stop() } catch (_: Throwable) {}
                        if (byeDpi === probed.first) byeDpi = null
                    }
                    if (!sessionAskAfterTest &&
                        sessionTargetCountry == null &&
                        byeProbe.success
                    ) {
                        // Auto mode keeps the old light-mode-first
                        // behavior. A chosen country (even IR)
                        // tests every method first (1.1):
                        // ByeDPI is one recorded result, the
                        // ladder still runs.
                        // Stop any stuck predecessor core first
                        // (v0.7.7): the instant gate switch does
                        // not wait for predecessor stops, and
                        // this path never called
                        // stopRoutesExcept — the old core kept
                        // running beside the ByeDPI TUN. ByeDPI
                        // itself is not a route core and survives.
                        withContext(Dispatchers.IO) {
                            stopRoutesExcept(null, generation)
                        }
                        if (cancelled.get() ||
                            generation != connectGeneration
                        ) {
                            return@launch
                        }
                        if (!establishTun(Config.BYEDPI_SOCKS_PORT, generation, iranBypassAllowed = true)) {
                            if (stale(generation)) return@launch
                            VpnState.updateInfo { it.copy(errorRes = R.string.error_tun_failed) }
                            stopTunnel(userInitiated = false)
                            return@launch
                        }
                        if (stale(generation)) return@launch
                        Prefs.recordSuccess(
                            activeNetworkKey, activeNetworkLabel, "byedpi",
                            location.id, byeProbe.latencyMs,
                            byeOutcome.elapsedMs,
                            byeProbe.exitCountry,
                        )
                        VpnState.setInfo(
                            ConnectionInfo(
                                methodNameRes = R.string.method_byedpi,
                                ping = PingState.of(
                                    byeProbe.latencyMs,
                                    byeProbe.measuredAtMs,
                                    byeProbe.samples,
                                ),
                                stage = ConnectStage.NONE,
                                exitCountry = byeProbe.exitCountry,
                                noticeRes = noticeRes,
                                probeResults = extraResults.map {
                                    it.copy(winner = it.candidateId == "byedpi")
                                },
                            )
                        )
                        activeByeDpi = true
                        VpnState.set(ConnectionState.CONNECTED)
                        DiagLog.log(
                            "connected",
                            "method=byedpi exit=" +
                                "${byeProbe.exitCountry ?: "?"} " +
                                pingLabel(byeProbe.latencyMs),
                        )
                        logRoutePath(
                            null, byeProbe.exitCountry,
                            byedpi = true,
                        )
                        startForegroundSafe(connected = true)
                        startMonitor(candidates + fallbackCandidates)
                        startStats()
                        runForwarderSelfTestAsync(Config.BYEDPI_SOCKS_PORT)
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
                    // A skipped reprobe is not a fresh
                    // failure (PART B): recording it every
                    // connect would bury the learner.
                    if (!byeOutcome.skippedRecentFailure) {
                        Prefs.recordFailure(activeNetworkKey, "byedpi", location.id)
                    }
                }
                DiagLog.log("ByeDPI: no strategy passed, trying Aether")
                Log.i(TAG, "ByeDPI: no strategy passed, falling through to Aether")
                VpnState.updateInfo {
                    it.copy(stage = if (autoBest) ConnectStage.FINDING_BEST else ConnectStage.CONNECTING)
                }
            }
            val outcome = withContext(Dispatchers.IO) {
                pickCandidate(candidates, fallbackCandidates, location.kind, extraResults, generation)
            }
            if (cancelled.get() || generation != connectGeneration) return@launch
            if (outcome.useByeDpi) {
                // Winner re-proof (v0.7.23): the strategy
                // sat through the whole ask ladder +
                // choice wait; prove it still works
                // before claiming CONNECTED.
                val byeInstance = byeDpi
                val reproof = withContext(Dispatchers.IO) {
                    if (byeInstance?.isRunning == true) {
                        val (ok, latency) =
                            ByeDpiProcess.judgedProbe(8_000)
                        TunnelProbe(
                            success = ok,
                            latencyMs = latency,
                            exitCountry = "IR",
                            measuredAtMs =
                                if (ok) {
                                    System.currentTimeMillis()
                                } else {
                                    0
                                },
                            samples = if (ok) 1 else 0,
                        )
                    } else {
                        null
                    }
                }
                if (reproof == null || !reproof.success) {
                    if (stale(generation)) return@launch
                    DiagLog.log(
                        "byedpi winner re-proof failed",
                        "running=${byeInstance?.isRunning}",
                    )
                    try { byeInstance?.stop() } catch (_: Throwable) {}
                    if (byeDpi === byeInstance) byeDpi = null
                    Prefs.recordFailure(
                        activeNetworkKey, "byedpi", location.id,
                    )
                    VpnState.updateInfo {
                        it.copy(
                            errorRes =
                                R.string.error_all_routes_failed,
                        )
                    }
                    stopTunnel(userInitiated = false)
                    return@launch
                }
                val byeProbe = reproof
                if (!establishTun(Config.BYEDPI_SOCKS_PORT, generation, iranBypassAllowed = true)) {
                    if (stale(generation)) return@launch
                    VpnState.updateInfo { it.copy(errorRes = R.string.error_tun_failed) }
                    stopTunnel(userInitiated = false)
                    return@launch
                }
                if (stale(generation)) return@launch
                if (byeProbe != null && byeProbe.success &&
                    !sessionAskAfterTest
                ) {
                    Prefs.recordSuccess(
                        activeNetworkKey, activeNetworkLabel, "byedpi",
                        location.id, byeProbe.latencyMs,
                            byeElapsedMs,
                        byeProbe.exitCountry,
                    )
                }
                VpnState.updateInfo {
                    it.copy(
                        methodNameRes = R.string.method_byedpi,
                        ping = byeProbe?.let {
                            PingState.of(
                                it.latencyMs, it.measuredAtMs,
                                it.samples,
                            )
                        } ?: PingState(),
                        stage = ConnectStage.NONE,
                        exitCountry = byeProbe?.exitCountry,
                        awaitingChoice = false,
                    )
                }
                activeByeDpi = true
                VpnState.set(ConnectionState.CONNECTED)
                DiagLog.log(
                    "connected",
                    "method=byedpi exit=" +
                        "${VpnState.info.value.exitCountry ?: "?"} " +
                        "(user pick)",
                )
                logRoutePath(
                    null, VpnState.info.value.exitCountry,
                    byedpi = true,
                )
                startForegroundSafe(connected = true)
                startMonitor(candidates + fallbackCandidates)
                startStats()
                runForwarderSelfTestAsync(Config.BYEDPI_SOCKS_PORT)
                return@launch
            }
            if (stale(generation)) return@launch
            // Tunnel winner: ByeDPI light process is no longer needed.
            val byeToStop = byeDpi
            try { byeToStop?.stop() } catch (_: Throwable) {}
            if (byeDpi === byeToStop) byeDpi = null
            val winner = outcome.winner
            if (winner == null) {
                Log.w(TAG, "no candidate connected")
                DiagLog.log(
                    "all routes failed",
                    app.wallweb.vpn.ErrorCodes.tag(
                        app.wallweb.vpn.ErrorCodes
                            .ALL_ROUTES_FAILED,
                    ) + " core tail=${aether.logTail().takeLast(3)}" +
                        " awg tail=${amneziaWg.logTail().takeLast(3)}",
                )
                VpnState.updateInfo {
                    it.copy(
                        errorRes = when (location.kind) {
                            LocationKind.TOR -> R.string.error_tor_failed
                            LocationKind.VPNGATE -> R.string.error_openvpn_failed
                            LocationKind.CHAIN ->
                                if (sessionChainCountry != null) {
                                    R.string.error_country_failed_fallback
                                } else {
                                    R.string.error_chain_failed
                                }
                            LocationKind.CONFIG ->
                                if (sessionConfigCountry != null) {
                                    R.string.error_country_failed_fallback
                                } else {
                                    R.string.error_config_method_failed
                                }
                            LocationKind.VPNBOOK -> R.string.error_vpnbook_failed
                            else -> R.string.error_all_routes_failed
                        }
                    )
                }
                stopTunnel(userInitiated = false)
                return@launch
            }
            clearRouteFailure(winner.candidate.id)
            activeCandidate = winner.candidate
            activeFellBack = winner.fellBack
            // TUN per route: OpenVPN core already established its own TUN
            // during the winner connect; Tor gets our TUN -> Tun2Socks in
            // Tor mode; Aether the usual TUN -> SOCKS5.
            val tunOk = when {
                winner.candidate.kind.isOpenVpn ->
                    openVpnRoute.isConnected
                winner.candidate.kind == CandidateKind.SSTP_VPNGATE ->
                    sstpRoute.isConnected
                winner.candidate.kind ==
                    CandidateKind.SOFTETHER_VPNGATE ->
                    softEtherRoute.isConnected
                winner.candidate.kind == CandidateKind.TOR ->
                    establishTunTor(generation)
                winner.candidate.kind.isXrayConfig ->
                    establishTun(
                        Config.XRAY_SOCKS_PORT, generation,
                        iranBypassAllowed = true,
                    )
                else -> establishTun(
                    generation = generation,
                    iranBypassAllowed = true,
                )
            }
            if (tunOk && (winner.candidate.kind.isOpenVpn ||
                    winner.candidate.kind ==
                    CandidateKind.SSTP_VPNGATE ||
                    winner.candidate.kind ==
                    CandidateKind.SOFTETHER_VPNGATE)
            ) {
                // Winner TUN replaced the placeholder
                // interface; drop our placeholder fd.
                stopBlockingTun()
            }
            if (!tunOk) {
                if (stale(generation)) return@launch
                DiagLog.log(
                    "tun establish failed",
                    app.wallweb.vpn.ErrorCodes.tag(
                        app.wallweb.vpn.ErrorCodes.TUN_FAILED,
                    ) + " method=${winner.candidate.id}",
                )
                VpnState.updateInfo { it.copy(errorRes = R.string.error_tun_failed) }
                stopTunnel(userInitiated = false)
                return@launch
            }
            if (stale(generation)) return@launch
            // Learn only once traffic can really flow (TUN up).
            // Ask-mode still-up winner was already recorded as a
            // probe success — recording again double-counted it.
            recordAutopilotSuccess(winner.candidate.id)
            if (!outcome.winnerAlreadyRecorded) {
                Prefs.recordSuccess(
                    activeNetworkKey, activeNetworkLabel, winner.candidate.id,
                    if (winner.fellBack) "warp" else location.id,
                    winner.latencyMs, winner.connectDurationMs,
                    winner.exitCountry,
                )
            }
            VpnState.updateInfo {
                it.copy(
                    methodNameRes = winner.candidate.plainNameRes,
                    ping = PingState.of(
                        winner.latencyMs, winner.pingMeasuredAtMs,
                        winner.pingSamples,
                    ),
                    stage = ConnectStage.NONE,
                    exitCountry = winner.exitCountry,
                    // v0.7.20 audit: trust warnings win over
                    // fallback/timeout notices; VPN Gate
                    // volunteer gets a notice too.
                    noticeRes = when {
                        // VPNBook trust first: Outline is an
                        // Xray route too, but the operator
                        // warning is the honest headline.
                        winner.candidate.kind.isVpnBook ->
                            R.string.notice_vpnbook_trust
                        winner.candidate.kind ==
                            CandidateKind.WARP_IN_WARP &&
                            winner.exitCountry.equals(
                                "IR", ignoreCase = true,
                            ) -> R.string.notice_warp2_ir
                        winner.candidate.kind.isXrayConfig ->
                            R.string.notice_config_public
                        winner.candidate.kind in setOf(
                            CandidateKind.OPENVPN_VPNGATE,
                            CandidateKind.SSTP_VPNGATE,
                            CandidateKind.SOFTETHER_VPNGATE,
                        ) -> R.string.notice_config_public
                        // Exit-class change outranks info
                        // notices (v0.7.26): Foreign falling
                        // back to IR must always be said.
                        winner.fellBack ->
                            R.string.notice_fell_back_nearest
                        sessionPrivateDns ->
                            R.string.notice_private_dns
                        // D5 notice (v0.7.23): encrypted
                        // DNS pick falls back to Cloudflare
                        // inside Aether/AmneziaWG tunnels —
                        // say so instead of silently
                        // downgrading.
                        dnsOnlyService().encryptedGroup != null &&
                            (winner.candidate.kind.isAether ||
                                winner.candidate.kind
                                    .isAmneziaCore) ->
                            R.string.dns_fallback_cloudflare_notice
                        outcome.choiceTimedOut -> R.string.notice_choice_timeout
                        else -> noticeRes
                    },
                    awaitingChoice = false,
                    torBootstrapPct = null,
                )
            }
            VpnState.set(ConnectionState.CONNECTED)
            DiagLog.log(
                "connected",
                connectedDetail(
                    winner.candidate, winner.exitCountry,
                    "${pingLabel(winner.latencyMs)} " +
                        "fellBack=${winner.fellBack}",
                ),
            )
            logRoutePath(
                winner.candidate, winner.exitCountry,
            )
            startForegroundSafe(connected = true)
            startMonitor(candidates + fallbackCandidates)
            startStats()
            // SoftEther excluded like SSTP/OpenVPN: it
            // owns its TUN, there is no Tun2Socks
            // forwarder to self-test (it ran against
            // the Aether port and could false-notice).
            if (!winner.candidate.kind.isOpenVpn &&
                winner.candidate.kind != CandidateKind.SSTP_VPNGATE &&
                winner.candidate.kind !=
                CandidateKind.SOFTETHER_VPNGATE) {
                runForwarderSelfTestAsync(
                    proxyPort = when {
                        winner.candidate.kind == CandidateKind.TOR ->
                            Config.TOR_SOCKS_PORT
                        winner.candidate.kind.isXrayConfig ->
                            Config.XRAY_SOCKS_PORT
                        else -> Config.AETHER_SOCKS_PORT
                    },
                    torMode = winner.candidate.kind == CandidateKind.TOR,
                )
            }
          } catch (e: CancellationException) {
            throw e
          } catch (t: Throwable) {
            Log.e(TAG, "connect failed", t)
            CrashLog.record("connectJob", t)
            if (!stale(generation)) {
                VpnState.updateInfo { it.copy(errorRes = R.string.error_connect_failed) }
                stopTunnel(userInitiated = false)
            }
          }
        }
    }

    /** Outcome of probing: an Aether winner (process running) or ByeDPI. */
    private data class PickOutcome(
        val winner: ProbeResult? = null,
        val useByeDpi: Boolean = false,
        /** Ask-mode probe success already recorded for learning;
         *  the winner must not be recorded a second time. */
        val winnerAlreadyRecorded: Boolean = false,
        val choiceTimedOut: Boolean = false,
    )

    /**
     * Probe methods/routes and pick one.
     *
     * - auto (default): FIRST SUCCESS WINS IMMEDIATELY (v0.2.2 behavior,
     *   restored in v0.3.1 after the v0.2.3 field regression where
     *   test-all probing with fair-share-divided budgets starved every
     *   route to ~17 s and nothing connected). Remembered/learned fastest
     *   is probed first with its full budget; on success we connect with
     *   that very process — no probing the rest, no winner restart. The
     *   results card shows what was tested up to the winner.
     * - ask-after-test ON (Farham's pick-after-test): every candidate is
     *   tested sequentially (parallel Aether instances would share one
     *   identity/config — not safe), each with its FULL per-method
     *   budget, results published live; a sheet shows connected methods
     *   + pings and the user taps one; no timeout auto-pick:
     *   the user chooses, or cancels.
     *
     * Budgets are never fair-share divided. Outside Iran probes nested
     * routes first (60 s each) and only probes the WARP-nearest fallback
     * (full 40 s each) if neither proves a foreign exit.
     * Leaves the winner's core running. IO dispatcher.
     */
    private suspend fun pickCandidate(
        candidates: List<Candidate>,
        fallbackCandidates: List<Candidate>,
        locationKind: LocationKind,
        extraResults: List<RouteProbeUi> = emptyList(),
        generation: Int = connectGeneration,
    ): PickOutcome {
        // A country pick does not change the protocol.
        // Only Auto/Foreign (multi-method by definition)
        // test every method for that country and rank by
        // IP risk; an explicit protocol connects on its
        // first proven exit in the picked country.
        val targetAllMethods = sessionTargetCountry != null &&
            locationKind in setOf(
                LocationKind.AUTO, LocationKind.FOREIGN,
            )
        val askMode = sessionAskAfterTest || targetAllMethods
        val startedAt = System.currentTimeMillis()
        val hardDeadline = startedAt + when {
            // Ask/chosen-country tests EVERY method (1.1):
            // the 300 s target cap skipped late methods
            // after race+sequential caps; ask budget wins.
            askMode -> AutoBestPolicy.ASK_TOTAL_BUDGET_MS
            sessionTargetCountry != null ->
                AutoBestPolicy.TARGET_TOTAL_BUDGET_MS
            else -> AutoBestPolicy.TOTAL_BUDGET_MS
        }
        // Auto first-success needs no restart reserve (winner stays up);
        // ask mode reserves time to restart the picked method.
        val probingDeadline = if (askMode) hardDeadline - RESTART_BUDGET_MS
            else hardDeadline
        val primaryDeadline = if (fallbackCandidates.isEmpty()) probingDeadline
            else minOf(
                probingDeadline,
                startedAt + AutoBestPolicy.FOREIGN_PRIMARY_BUDGET_MS,
            )
        val attemptTotal = candidates.size + fallbackCandidates.size + extraResults.size
        var attempt = extraResults.size
        val results = extraResults.toMutableList()
        // Location-scoped learned best: a Tor/VPN Gate win under its
        // own location must not gate/budget the Auto ladder (audit).
        // Picked country is part of the learning key (core
        // audit P2) for country-pinned locations.
        val pickedCountry = sessionTargetCountry
            ?: when (locationKind) {
            LocationKind.CHAIN -> sessionChainCountry
            LocationKind.CONFIG -> sessionConfigCountry
            LocationKind.VPNGATE -> sessionVpnGateCountry
            LocationKind.VPNBOOK -> sessionVpnBookCountry
            LocationKind.TOR -> sessionTorExitCountry
            else -> null
        }?.uppercase()
        val learnedBestId = Prefs.bestForNetwork(
            activeNetworkKey, sessionLocationId, pickedCountry,
        )?.record?.candidateId
        var lastProbedId: String? = null

        fun publish(winnerId: String? = null, awaiting: Boolean = false) {
            val fastestId = results.filter { it.success }
                .minByOrNull { it.pingMs ?: Long.MAX_VALUE }?.candidateId
            // Choose-a-location: recommended = lowest
            // exit-IP risk, ping tiebreak — never the
            // learned/fastest method by default.
            val lowestRiskId = if (targetAllMethods) {
                // Best speed/ping (Farham 2026-12-13).
                results.filter { it.success }
                    .minWithOrNull(
                        compareBy<RouteProbeUi> {
                            it.pingMs ?: Long.MAX_VALUE
                        }.thenBy {
                            it.ipRiskScore ?: Int.MAX_VALUE
                        },
                    )?.candidateId
            } else {
                null
            }
            val recommendedId = lowestRiskId
                ?: learnedBestId?.takeIf { id ->
                    results.any {
                        it.candidateId == id && it.success
                    }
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
            val locationId = if (fellBack) "warp" else sessionLocationId
            val rankedIds = Prefs.rankCandidates(
                activeNetworkKey, locationId, ladder.map { it.id },
                if (fellBack) null else pickedCountry,
            )
            val ranked = rankedIds.mapNotNull { id -> ladder.firstOrNull { it.id == id } }
            // TCP/443-first partition (ACTIONABLE rank 1):
            // in AUTO warp mode on Auto/Foreign/WARP ladders,
            // learned ranking orders routes WITHIN a carrier
            // tier only — every TCP-carrier route (h2,
            // config, SSTP/SoftEther/OpenVPN-TCP443) runs
            // before any UDP carrier (h3/WG/AmneziaWG/scan),
            // Tor last. A learned UDP winner from yesterday
            // must not jump the queue: UDP is the first
            // thing filtering kills. Manual WG/MASQUE modes
            // keep the user's chosen carrier first (ranked
            // order), and explicit single-route locations
            // are never reordered.
            val tcpFirst = sessionWarpMode ==
                app.wallweb.vpn.WarpMode.AUTO &&
                locationKind in setOf(
                    LocationKind.AUTO, LocationKind.FOREIGN,
                    LocationKind.WARP,
                )
            val ordered = (if (tcpFirst) {
                ranked.sortedBy { it.carrierTier }
            } else {
                ranked
            }).toMutableList()
            // MASQUE carrier exception to TCP-first (field
            // log 2026-12-13: h2 burned 75 s on a gateway
            // timeout while h3 answered at 134 ms on the
            // same network, yet the tier partition always
            // ran h2 first and h3 last). When h3 is proven
            // on this network and h2 is not — or h2 just
            // failed in this generation — h3 runs directly
            // before h2. Other TCP routes keep their order;
            // unproven h3 never jumps the queue.
            val h2Index = ordered.indexOfFirst {
                it.id == Candidates.masqueH2.id
            }
            val h3Index = ordered.indexOfFirst {
                it.id == Candidates.masqueH3.id
            }
            if (h2Index >= 0 && h3Index > h2Index &&
                masqueH3Preferred(generation)
            ) {
                val h3 = ordered.removeAt(h3Index)
                ordered.add(h2Index, h3)
                DiagLog.log(
                    "masque h3 preferred over h2",
                    "learned/just-failed carrier preference",
                )
            }
            // MASQUE priority (Farham, v0.7.58 log:
            // MASQUE connecting is especially important):
            // plain MASQUE leads every Auto/WARP/Foreign
            // and target-country ladder — h2/h3 nearest
            // first (IR WARP exit is acceptable where the
            // method allows it; RU/CN still refused by
            // --exit-loc + proof), the foreign MASQUE
            // hunt next, everything else after. Learned
            // ranking and TCP-first still order the rest,
            // and the h2/h3 carrier preference above
            // decides which plain carrier leads. Manual
            // WireGuard mode is the user's explicit
            // carrier choice and is never pre-empted.
            if (sessionWarpMode !=
                app.wallweb.vpn.WarpMode.WIREGUARD &&
                ordered.any { it.id in MASQUE_IDS }
            ) {
                val h3Leads = masqueH3Preferred(generation)
                fun masqueRank(c: Candidate): Int = when (c.id) {
                    Candidates.masqueH3.id ->
                        if (h3Leads) 0 else 1
                    Candidates.masqueH2.id ->
                        if (h3Leads) 1 else 0
                    else -> 2 // masque_foreign hunt
                }
                val masque = ordered
                    .filter { it.id in MASQUE_IDS }
                    .sortedBy { masqueRank(it) }
                if (masque.isNotEmpty() &&
                    ordered.take(masque.size) != masque
                ) {
                    ordered.removeAll(masque.toSet())
                    ordered.addAll(0, masque)
                    DiagLog.log(
                        "masque priority order",
                        "order=${ordered.map { it.id }}",
                    )
                }
            }
            // WireGuard priority tier (code 130, Farham:
            // «سرعتش خیلی بالاس باید جز اولویت ها باشه»):
            // plain Auto/WARP order is lead MASQUE, then
            // WireGuard, then the other MASQUE carrier —
            // WG shares the Aether core/port with MASQUE
            // so true parallel is impossible; interleaving
            // gives the fast WG verdict before a second
            // full MASQUE scan. Chosen-country/foreign
            // ladders unchanged (WG nearest exit only).
            if (!askMode && pickedCountry == null &&
                locationKind in setOf(
                    LocationKind.AUTO, LocationKind.WARP,
                )
            ) {
                val wg = ordered.firstOrNull {
                    it.id == Candidates.wireGuard.id
                }
                val leadMasque = ordered.firstOrNull {
                    it.id in MASQUE_IDS &&
                        it.id != "masque_foreign"
                }
                if (wg != null && leadMasque != null &&
                    ordered.indexOf(wg) > 1
                ) {
                    ordered.remove(wg)
                    ordered.add(1, wg)
                    DiagLog.log(
                        "wireguard priority order",
                        "order=${ordered.map { it.id }}",
                    )
                }
            }
            DiagLog.log(
                "learned route order",
                "network=$activeNetworkKey askMode=$askMode " +
                    "order=${ordered.map { it.id }} scores=" +
                    ordered.joinToString(",") {
                        "${it.id}=" +
                            (Prefs.candidateScore(
                                activeNetworkKey, it.id, locationId,
                                if (fellBack) null else pickedCountry,
                            )
                                ?.toInt()?.toString() ?: "new")
                    },
            )
            val probed = mutableListOf<ProbeResult>()
            var anySuccess = results.any { it.success }
            // v1.0.1 parallel race (instant connect):
            // MASQUE (Aether SOCKS 1819) and config
            // (Xray SOCKS 10808) are independent cores/
            // ports, so race them concurrently instead
            // of serial minutes. Auto: first proven
            // success wins and the loser is stopped.
            // Ask/target: both finish (target still
            // ranks lowest IP risk), then the rest of
            // the ladder runs. Gate/TUN routes stay
            // sequential (shared TUN), Aether carriers
            // share one core/port and stay sequential.
            run {
                val raceMasque = ordered.firstOrNull {
                    it.id in MASQUE_IDS
                }
                val raceConfig = ordered.firstOrNull {
                    it.id == "config_direct"
                }
                // Tor races too in target mode (v1.0.2
                // CA log: Tor was the only working CA
                // exit but sat last behind minutes of
                // failures). Own core/port, exit pinned
                // to the picked country; bootstrap gets
                // its head start in parallel instead of
                // after every other method fails.
                // Tor races in Auto too (v1.0.8): its
                // bootstrap is the slowest start, so it
                // gets a parallel head start instead of
                // starting after every faster method
                // failed. Ask mode keeps its own test.
                val raceTor =
                    ordered.firstOrNull { it.id == "tor" }
                // Second plain MASQUE carrier (h3 when h2
                // leads and vice versa) races sequentially
                // inside the MASQUE deferred: config/Tor
                // must not win before BOTH carriers had
                // their verdict (pass-2 P1; h2 cut + h3
                // 134 ms field shape).
                val raceMasqueSecond = ordered.filter {
                    it.id in MASQUE_IDS &&
                        it.id != raceMasque?.id &&
                        it.id != "masque_foreign"
                }.firstOrNull()
                // WG priority tier inside the race (code
                // 130): same Aether core/port as MASQUE,
                // so it runs between the two carriers in
                // the MASQUE deferred; a WG win returns
                // at once, never held for carrier two.
                val raceWg = if (!askMode &&
                    pickedCountry == null &&
                    locationKind in setOf(
                        LocationKind.AUTO, LocationKind.WARP,
                    )
                ) {
                    ordered.firstOrNull {
                        it.id == Candidates.wireGuard.id
                    }
                } else {
                    null
                }
                if (raceMasque != null && raceConfig != null &&
                    !stale(generation) &&
                    deadline - System.currentTimeMillis() >
                    20_000
                ) {
                    ordered.remove(raceMasque)
                    if (raceMasqueSecond != null) {
                        ordered.remove(raceMasqueSecond)
                    }
                    ordered.remove(raceConfig)
                    if (raceTor != null) ordered.remove(raceTor)
                    if (raceWg != null) ordered.remove(raceWg)
                    attempt += if (raceTor != null) 3 else 2
                    DiagLog.log(
                        "parallel race",
                        "methods=${raceMasque.id}" +
                            (if (raceWg != null) ",wg" else "") +
                            ",config_direct" +
                            (if (raceTor != null) ",tor" else "") +
                            " askMode=$askMode",
                    )
                    // Detached scope (v1.0.8): coroutineScope
                    // JOINS cancelled children, and Tor /
                    // config probes block in IO that ignores
                    // cancellation — a 5 s winner waited up
                    // to ~55 s for the Tor loser. Racers run
                    // detached; on win we cancel + token-stop
                    // loser cores immediately below.
                    val raceScope = kotlinx.coroutines.CoroutineScope(
                        kotlinx.coroutines.SupervisorJob() +
                            Dispatchers.IO,
                    )
                    // Race budgets obey the ladder
                    // deadline like the sequential path
                    // (audit code 127): nominal 45-90 s
                    // racer budgets used to run far past
                    // TOTAL/ASK/TARGET caps when the race
                    // started with ~21 s left, and the
                    // second MASQUE carrier added another
                    // full budget after the first.
                    fun raceBudget(nominalMs: Long): Long =
                        minOf(
                            nominalMs,
                            deadline -
                                System.currentTimeMillis(),
                        ).coerceAtLeast(1_000L)
                    val raceResults = run {
                        val masqueDeferred =
                            raceScope.async {
                                val first = probeCandidate(
                                    raceMasque,
                                    raceBudget(
                                        if (askMode) {
                                            60_000L
                                        } else {
                                            raceMasque.budgetMs
                                                .coerceIn(
                                                    45_000L,
                                                    75_000L,
                                                )
                                        },
                                    ),
                                    generation,
                                    keepConnected = !askMode,
                                ).copy(fellBack = fellBack)
                                val wgResult = if (
                                    !first.success && !askMode &&
                                    raceWg != null &&
                                    !stale(generation)
                                ) {
                                    probeCandidate(
                                        raceWg,
                                        raceBudget(25_000L),
                                        generation,
                                        keepConnected = true,
                                    ).copy(fellBack = fellBack)
                                } else {
                                    null
                                }
                                if ((first.success &&
                                        !askMode) ||
                                    wgResult?.success == true ||
                                    raceMasqueSecond == null ||
                                    stale(generation)
                                ) {
                                    // Ask mode (1.1): the
                                    // second carrier is
                                    // probed too — every
                                    // method gets a verdict
                                    // row, no shortcut.
                                    listOfNotNull(first, wgResult)
                                } else {
                                    listOfNotNull(
                                        first, wgResult,
                                        probeCandidate(
                                            raceMasqueSecond,
                                            raceBudget(
                                                if (askMode) {
                                                    60_000L
                                                } else {
                                                    45_000L
                                                },
                                            ),
                                            generation,
                                            keepConnected =
                                                !askMode,
                                        ).copy(
                                            fellBack = fellBack,
                                        ),
                                    )
                                }
                            }
                        val configDeferred =
                            raceScope.async {
                                probeCandidate(
                                    raceConfig,
                                    raceBudget(
                                        if (askMode) {
                                            90_000L
                                        } else {
                                            30_000L
                                        },
                                    ),
                                    generation,
                                    keepConnected = !askMode,
                                ).copy(fellBack = fellBack)
                            }
                        val torDeferred = raceTor?.let { tor ->
                            raceScope.async {
                                probeCandidate(
                                    tor,
                                    raceBudget(
                                        if (askMode) {
                                            90_000L
                                        } else {
                                            60_000L
                                        },
                                    ),
                                    generation,
                                    keepConnected = true,
                                ).copy(fellBack = fellBack)
                            }
                        }
                        if (askMode) {
                            // Ask / picked country: EVERY
                            // protocol is tested (Farham
                            // 2026-12-13) — no first-win
                            // shortcut in the race.
                            masqueDeferred.await() +
                                listOfNotNull(
                                    configDeferred.await(),
                                    torDeferred?.await(),
                                )
                        } else {
                            var winner: ProbeResult? = null
                            var winnerAtMs = 0L
                            val raceStartedAtMs =
                                System.currentTimeMillis()
                            // Target mode grace <=1 s, and
                            // only when the winner's IP
                            // risk is unknown: then a
                            // nearly-done racer with a
                            // known (lower) risk can still
                            // win the lowest-risk ranking.
                            // Known-risk winner connects
                            // at once — the old flat 8 s
                            // grace held every target
                            // connect for a comparison
                            // that rarely changed. Only a
                            // VALID exit counts as winner
                            // (target match, not RU/CN):
                            // an invalid "success" must
                            // not cut off the other racer.
                            var graceMs = 0L
                            fun noteWinner(r: ProbeResult) {
                                // MASQUE priority (Farham:
                                // Aether MASQUE is faster):
                                // a MASQUE success replaces
                                // an earlier config/Tor win
                                // inside the grace window.
                                val replaces = winner != null &&
                                    winner!!.candidate.id !in
                                        MASQUE_IDS &&
                                    r.candidate.id in MASQUE_IDS
                                if ((winner != null &&
                                        !replaces) ||
                                    !r.success ||
                                    ExitPolicy.isExcluded(
                                        r.exitCountry,
                                    ) ||
                                    (r.candidate
                                        .targetCountry != null &&
                                        !r.exitCountry.equals(
                                            r.candidate
                                                .targetCountry,
                                            ignoreCase = true,
                                        ))
                                ) {
                                    return
                                }
                                winner = r
                                winnerAtMs =
                                    System.currentTimeMillis()
                                graceMs = if (
                                    r.candidate.id !in
                                        MASQUE_IDS &&
                                    !masqueDeferred.isCompleted
                                ) {
                                    // MASQUE priority, but a
                                    // proven config/Tor win is
                                    // never held hostage
                                    // (code 130, Taha log: Tor
                                    // exit US proven, Auto
                                    // waited on dead MASQUE
                                    // h2+h3 until user gave
                                    // up): at most 15 s past
                                    // the proven win, and
                                    // never past 105 s from
                                    // race start.
                                    minOf(
                                        15_000L,
                                        (raceStartedAtMs + 105_000L -
                                            winnerAtMs)
                                            .coerceAtLeast(0L),
                                    )
                                } else {
                                    0L
                                }
                            }
                            while (
                                (!masqueDeferred.isCompleted ||
                                    !configDeferred.isCompleted ||
                                    (torDeferred != null &&
                                        !torDeferred.isCompleted)) &&
                                (winner == null ||
                                    System.currentTimeMillis() -
                                    winnerAtMs < graceMs)
                            ) {
                                if (masqueDeferred.isCompleted) {
                                    masqueDeferred.await()
                                        .forEach { noteWinner(it) }
                                }
                                if (configDeferred.isCompleted) {
                                    noteWinner(
                                        configDeferred.await(),
                                    )
                                }
                                if (torDeferred != null &&
                                    torDeferred.isCompleted
                                ) {
                                    noteWinner(
                                        torDeferred.await(),
                                    )
                                }
                                // MASQUE verdict already in
                                // and it did not replace the
                                // winner: stop holding a
                                // proven config/Tor for a
                                // grace that cannot change.
                                if (winner != null &&
                                    winner!!.candidate.id !in
                                        MASQUE_IDS &&
                                    masqueDeferred.isCompleted
                                ) {
                                    break
                                }
                                delay(100)
                            }
                            val done = (
                                if (masqueDeferred.isCompleted) {
                                    masqueDeferred.await()
                                } else {
                                    emptyList()
                                }) + listOfNotNull(
                                if (configDeferred.isCompleted) {
                                    configDeferred.await()
                                } else {
                                    null
                                },
                                if (torDeferred != null &&
                                    torDeferred.isCompleted
                                ) {
                                    torDeferred.await()
                                } else {
                                    null
                                },
                            )
                            // Loser still probing: cancel
                            // and stop its core by token
                            // capture in stopRoutesExcept
                            // at winner connect; here just
                            // cancel the waiter.
                            masqueDeferred.cancel()
                            configDeferred.cancel()
                            torDeferred?.cancel()
                            // Token-stop loser cores NOW
                            // (v1.0.8), not after a join:
                            // cancelled blocking probes
                            // would otherwise keep their
                            // core (and Tor bootstrap)
                            // running against the winner.
                            if (winner != null) {
                                val winId =
                                    winner!!.candidate.id
                                if (!winner!!.candidate.kind
                                        .isAether
                                ) {
                                    aether.stopAsync()
                                }
                                if (winId != "config_direct") {
                                    val xrayToken =
                                        xrayProcess.sessionToken
                                    Thread({
                                        xrayProcess.stopIfCurrent(
                                            xrayToken,
                                        )
                                    }, "race-loser-stop")
                                        .apply { isDaemon = true }
                                        .start()
                                }
                                if (winId != "tor") {
                                    val torToken =
                                        torEngine.sessionToken
                                    Thread({
                                        torEngine.stopIfCurrent(
                                            torToken,
                                        )
                                    }, "race-tor-stop")
                                        .apply { isDaemon = true }
                                        .start()
                                }
                            }
                            done
                        }
                    }
                    for (raw in raceResults) {
                        val valid = raw.success &&
                            !ExitPolicy.isExcluded(
                                raw.exitCountry,
                            ) && (raw.candidate.targetCountry ==
                                null || raw.exitCountry.equals(
                                    raw.candidate.targetCountry,
                                    ignoreCase = true,
                                ))
                        val result = if (raw.success &&
                            !valid
                        ) {
                            stopRoute(raw)
                            raw.copy(
                                success = false,
                                failureReasonRes =
                                    R.string
                                        .probe_fail_exit_mismatch,
                            )
                        } else {
                            raw
                        }
                        probed += result
                        lastProbedId = result.candidate.id
                        results += RouteProbeUi(
                            candidateId = result.candidate.id,
                            methodNameRes =
                                result.candidate.plainNameRes,
                            success = result.success,
                            pingMs = result.latencyMs.takeIf {
                                result.success &&
                                    result.pingMeasuredAtMs > 0
                            },
                            pingMeasuredAtMs =
                                result.pingMeasuredAtMs,
                            exitCountry = result.exitCountry,
                            ipRiskScore = result.ipRiskScore,
                            failureReasonRes =
                                result.failureReasonRes,
                        )
                        if (result.success) {
                            anySuccess = true
                            clearRouteFailure(
                                result.candidate.id,
                            )
                            if (askMode) {
                                Prefs.recordProbeSuccess(
                                    activeNetworkKey,
                                    activeNetworkLabel,
                                    result.candidate.id,
                                    locationId,
                                    result.latencyMs,
                                    result.connectDurationMs,
                                    result.exitCountry,
                                )
                            }
                        } else {
                            stopRoute(result)
                            Prefs.recordFailure(
                                activeNetworkKey,
                                result.candidate.id,
                                locationId,
                                if (fellBack) {
                                    null
                                } else {
                                    pickedCountry
                                },
                            )
                        }
                    }
                    publish()
                    // Auto (not ask / not picked
                    // country): race winner connects
                    // now. Ask and picked-country test
                    // every remaining protocol first.
                    if (!askMode && anySuccess) {
                        val raceWinner = probed
                            .filter { it.success }
                            .let { wins ->
                                if (
                                    sessionTargetCountry != null
                                ) {
                                    wins.sortedByLocationBest()
                                        .firstOrNull()
                                } else {
                                    // MASQUE priority.
                                    wins.firstOrNull {
                                        it.candidate.id in
                                            MASQUE_IDS
                                    } ?: wins.firstOrNull()
                                }
                            }
                        if (raceWinner != null) {
                            lastProbedId =
                                raceWinner.candidate.id
                            // Stop losing family cores
                            // now; cancelled probes may
                            // still be blocked in IO.
                            if (!raceWinner.candidate.kind
                                    .isAether
                            ) {
                                aether.stopAsync()
                            }
                            if (raceWinner.candidate.id !=
                                "config_direct"
                            ) {
                                val xrayToken2 = xrayProcess.sessionToken
                                Thread({ xrayProcess.stopIfCurrent(xrayToken2) }, "race-loser-stop").apply { isDaemon = true }.start()
                            }
                            if (raceWinner.candidate.id !=
                                "tor"
                            ) {
                                val torToken =
                                    torEngine.sessionToken
                                Thread({
                                    torEngine.stopIfCurrent(
                                        torToken,
                                    )
                                    if (torEngine.sessionToken ==
                                        torToken
                                    ) {
                                        torProven = false
                                    }
                                }, "race-tor-stop").apply {
                                    isDaemon = true
                                }.start()
                            }
                        }
                        DiagLog.log(
                            "parallel race winner",
                            "method=" +
                                probed.firstOrNull {
                                    it.success
                                }?.candidate?.id,
                        )
                        return probed
                    }
                }
            }
            // Index loop, not for-each: an h2 failure moves
            // h3 to the next slot mid-ladder (below).
            var index = 0
            while (index < ordered.size) {
                val candidate = ordered[index]
                index++
                if (stale(generation)) break
                // h2 already failed in this generation (as
                // the h3 fallback, or in the primary ladder
                // moments ago): re-probing it here only
                // re-burns its budget. Ask mode is exempt —
                // every method's result must be its own.
                if (!askMode &&
                    candidate.id == Candidates.masqueH2.id &&
                    masqueH2FailedGeneration == generation &&
                    System.currentTimeMillis() -
                    masqueH2FailedAtMs < 120_000
                ) {
                    DiagLog.log(
                        "masque h2 skipped",
                        "already failed this generation",
                    )
                    results += RouteProbeUi(
                        candidateId = candidate.id,
                        methodNameRes = candidate.plainNameRes,
                        success = false,
                        failureReasonRes =
                            R.string.probe_fail_known_bad,
                    )
                    publish()
                    continue
                }
                // OpenVPN/Tor gating (phase 3): in auto mode they are only
                // probed when no faster route connected yet (or they are
                // the learned fastest). Probing OpenVPN always would churn
                // the TUN + add up to 45 s; Tor is slow by design. In
                // ask-after-test mode every method is tested, as asked.
                // Explicit Tor/VPN Gate locations have a single-candidate
                // ladder and are never gated.
                if (!candidate.kind.isSocksWarp && ordered.size > 1 &&
                    !askMode && anySuccess &&
                    candidate.id != learnedBestId
                ) {
                    results += RouteProbeUi(
                        candidateId = candidate.id,
                        methodNameRes = candidate.plainNameRes,
                        success = false,
                        failureReasonRes = R.string.probe_fail_not_needed,
                    )
                    publish()
                    continue
                }
                // Ask mode speed (field log 2026-12-12: full probe
                // ~4.5 min; h3 60 s + OpenVPN 90 s of known failure).
                // A method with >=3 failures and no success on this
                // network+location in 24 h is skipped with an honest
                // label — unless it is the only route (explicit
                // location) or the learned best. It re-enters after
                // the window, and auto mode still tries it as a
                // last resort when everything else fails.
                // Target-country mode tests every method:
                // known-failing skip would break that.
                if (false && askMode &&
                    sessionTargetCountry == null &&
                    ordered.size > 1 &&
                    candidate.id != learnedBestId
                ) {
                    val (fails, wins) = Prefs.recentOutcomes(
                        activeNetworkKey, candidate.id, locationId,
                        country = if (fellBack) {
                            null
                        } else {
                            pickedCountry
                        },
                    )
                    if (fails >= 3 && wins == 0) {
                        DiagLog.log(
                            "ask probe skipped known-failing",
                            "method=${candidate.id} fails24h=$fails",
                        )
                        results += RouteProbeUi(
                            candidateId = candidate.id,
                            methodNameRes = candidate.plainNameRes,
                            success = false,
                            failureReasonRes = R.string.probe_fail_known_bad,
                        )
                        publish()
                        continue
                    }
                }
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
                // Full per-method budget, never divided (v0.2.3 regression:
                // fair-share division starved fallback routes to ~17 s).
                // Remembered fastest gets at least its generous budget.
                // Ask mode caps: testing everything must not take
                // ~4.5 min. Slow/known-flaky methods get a shorter
                // leash in ask mode only; auto/explicit keep full
                // budgets (first success wins there anyway).
                // v0.4.2 trim (ask total was still ~3.5 min in the
                // field log): every kind capped in ask mode. Proven
                // connects land well inside these (h2 8 s, h3 21 s,
                // WG 21 s, Tor 30 s); OpenVPN/SSTP now fail fast via
                // reachability + silent-server abort. Auto/explicit
                // keep full budgets.
                // v0.6.3 ask caps: OpenVPN/SSTP 40 s, Tor
                // 90 s in Foreign/Auto. Explicit Tor
                // location is exempt (full 300 s — the user picked
                // Tor and ask-testing its single route must not
                // starve bootstrap).
                // v0.6.5: explicit single-route chain/config/
                // VPNBook are exempt the same way — capping the
                // only route the user picked starves its catalog
                // load / first hop / page fetch for no benefit.
                // Foreign Aether ask cap is 75 s, not the
                // old 45 s (v0.7.63 target-US log): a dead
                // cached ring burns up to 10 s of sequential
                // verifies, the verified scan's own core
                // deadline is 60 s, and exit-loc settle
                // adds up to 10 s more — 45 s could not
                // contain one honest hunt, let alone the
                // core's reconnect/rescan after an
                // unreadable exit. Target-country foreign
                // Aether gets its full candidate budget
                // (masque_foreign 120 s, mim/gool 90 s):
                // a single-country exit hunt is strictly
                // harder than the foreign allowlist, and
                // target mode tests every method by design
                // (Tor/chain target already had 180 s).
                val askCapMs = when {
                    !askMode -> Long.MAX_VALUE
                    locationKind == LocationKind.TOR &&
                        candidate.kind == CandidateKind.TOR ->
                        Long.MAX_VALUE
                    locationKind == LocationKind.CHAIN &&
                        candidate.kind == CandidateKind.XRAY_CHAIN ->
                        Long.MAX_VALUE
                    locationKind == LocationKind.CONFIG &&
                        candidate.kind == CandidateKind.XRAY_CONFIG ->
                        Long.MAX_VALUE
                    locationKind == LocationKind.VPNBOOK &&
                        candidate.kind.isVpnBook ->
                        Long.MAX_VALUE
                    locationKind == LocationKind.WARP2 &&
                        candidate.kind ==
                        CandidateKind.WARP_IN_WARP ->
                        Long.MAX_VALUE
                    // v1.0.2: random-exit nested hunts
                    // get ONE short slice in target
                    // mode; masque_foreign keeps two
                    // gateway tries inside 45 s.
                    candidate.id == "masque_foreign" &&
                        candidate.targetCountry != null ->
                        45_000L
                    candidate.id in setOf(
                        "mim", "gool", "gool_classic",
                    ) && candidate.targetCountry != null ->
                        25_000L
                    candidate.id in setOf(
                        "masque_foreign", "mim", "gool", "gool_classic",
                    ) -> 45_000L
                    candidate.kind == CandidateKind.OPENVPN_VPNGATE ||
                        candidate.kind == CandidateKind.SSTP_VPNGATE ||
                        candidate.kind ==
                        CandidateKind.SOFTETHER_VPNGATE ||
                        candidate.kind == CandidateKind.OPENVPN_VPNBOOK ->
                        if (candidate.targetCountry != null) {
                            30_000L
                        } else {
                            40_000L
                        }
                    candidate.kind == CandidateKind.TOR &&
                        candidate.targetCountry != null ->
                        60_000L
                    candidate.kind == CandidateKind.TOR -> 60_000L
                    candidate.kind == CandidateKind.MASQUE_H3 -> 35_000L
                    // Plain h2 only (masque_foreign is
                    // id-capped above): ask-testing a dead
                    // h2 gateway must not eat 50 s when h3
                    // answers in well under a second here.
                    candidate.id == Candidates.masqueH2.id ->
                        35_000L
                    candidate.kind == CandidateKind.XRAY_CHAIN &&
                        candidate.targetCountry != null ->
                        45_000L
                    candidate.kind.isXrayConfig -> 60_000L
                    else -> 50_000L
                }
                val budget = minOf(
                    maxOf(
                        minOf(candidate.budgetMs, askCapMs),
                        if (candidate.id == learnedBestId) {
                            AutoBestPolicy.REMEMBERED_BUDGET_MS
                        } else {
                            0L
                        },
                    ),
                    remaining,
                )
                // Faster failover caps (v0.7.58 log):
                // proven plain-WARP connects land in
                // seconds (h2 ~8 s, h3 ~21 s, WG ~10 s);
                // full scan budgets only stall the routes
                // behind them. Caps apply while another
                // route remains untried and the method is
                // not the learned best; a late validation
                // still gets its proof grace on top.
                // Recent-failure leash applies even to the
                // learned best — that is the reconnect
                // loop it breaks — but never to the last
                // route left or in ask-after-test (every
                // method's test stays its own).
                val alternativesRemain =
                    index <= ordered.lastIndex
                var cappedBudget = budget
                // Ask / picked-country tests EVERY
                // protocol with its ask budget: the
                // instant-connect priority caps must
                // not truncate those tests into false
                // failures (overnight audit).
                if (alternativesRemain && !askMode) {
                    // v1.0.8 instant caps: proven connects
                    // land in seconds; a dead route must
                    // hand over in ~15-30 s, not 30-60.
                    // Learned best keeps +10 s headroom
                    // instead of full exemption.
                    val priorityCap = (when (candidate.id) {
                        // Code 130 (Taha Wi-Fi log): 15/20 s
                        // caps killed a cache-miss full scan
                        // (core turbo prober budget 45 s)
                        // before it could land; WG then
                        // connected. Plain MASQUE gets a
                        // realistic scan window; recent-fail
                        // leash below still cuts dead routes.
                        Candidates.masqueH2.id -> 30_000L
                        Candidates.masqueH3.id -> 35_000L
                        Candidates.wireGuard.id -> 20_000L
                        Candidates.amneziaWg.id,
                        Candidates.warpScan.id -> 25_000L
                        // v1.0.1 instant connect: no route
                        // holds the ladder for minutes.
                        // Foreign/target MASQUE retries
                        // fresh gateways inside 45 s (app
                        // proof, no core exit-loc loop);
                        // config proof-race and Gate
                        // volunteers likewise fail fast.
                        Candidates.masqueForeign.id -> 30_000L
                        "mim", "gool", "gool_classic" -> 25_000L
                        "config_direct" -> 30_000L
                        "config_chain" -> 40_000L
                        "sstp_vpngate", "softether_vpngate",
                        "openvpn_vpngate" -> 20_000L
                        "tor" -> 45_000L
                        else -> Long.MAX_VALUE
                    }) + if (candidate.id == learnedBestId &&
                        candidate.id != "tor"
                    ) {
                        10_000L
                    } else {
                        0L
                    }
                    cappedBudget = minOf(cappedBudget, priorityCap)
                }
                if (!askMode && alternativesRemain &&
                    isPlainWarpRoute(candidate) &&
                    recentlyFailed(candidate.id)
                ) {
                    cappedBudget = minOf(
                        cappedBudget, RECENT_FAIL_BUDGET_MS,
                    )
                    DiagLog.log(
                        "recent-fail leash",
                        "method=${candidate.id} " +
                            "budget=${cappedBudget}ms",
                    )
                }
                DiagLog.log(
                    "probing ${candidate.id}",
                    "budget=${cappedBudget}ms askMode=$askMode attempt=$attempt/$attemptTotal",
                )
                val rawResult = probeCandidate(
                    candidate, cappedBudget, generation,
                    // Auto: first success is the winner, keep it connected.
                    // Ask: OpenVPN probe disconnects (no TUN held while
                    // testing/picking); winner reconnects after the pick.
                    keepConnected = !askMode,
                ).copy(fellBack = fellBack)
                // Target-country proof (central, every
                // core): success with an exit elsewhere —
                // or unproven — is a failure for this
                // pick, never a silent other-country win.
                val result = if (rawResult.success &&
                    ExitPolicy.isExcluded(rawResult.exitCountry)) {
                    DiagLog.log(
                        "excluded exit rejected",
                        "method=${candidate.id} exit=${rawResult.exitCountry}",
                    )
                    stopRoute(rawResult)
                    rawResult.copy(
                        success = false,
                        failureReasonRes =
                            R.string.probe_fail_exit_mismatch,
                    )
                } else if (rawResult.success &&
                    candidate.targetCountry != null &&
                    !rawResult.exitCountry.equals(
                        candidate.targetCountry,
                        ignoreCase = true,
                    )
                ) {
                    DiagLog.log(
                        "target country exit rejected",
                        "method=${candidate.id} " +
                            "exit=${rawResult.exitCountry} " +
                            "target=${candidate.targetCountry}",
                    )
                    stopRoute(rawResult)
                    rawResult.copy(
                        success = false,
                        failureReasonRes =
                            R.string.probe_fail_exit_mismatch,
                    )
                } else {
                    rawResult
                }
                // A probe can win as a different candidate
                // than it started as (h3 -> h2 fallback,
                // chain -> direct config fallback): every
                // surface below names the ACTUAL winner.
                lastProbedId = result.candidate.id
                if (stale(generation)) {
                    // Do NOT stop routes here: a newer session may
                    // already own those cores; teardown/gate owns
                    // stopping the old ones (audit).
                    break
                }
                probed += result
                DiagLog.log(
                    "route ${candidate.id} result",
                    "success=${result.success} ping=" +
                        "${result.latencyMs.takeIf { it in 0..600_000 } ?: -1}ms " +
                        "connectMs=${result.connectDurationMs} exit=${result.exitCountry}" +
                        if (result.candidate.id != candidate.id) {
                            " wonAs=${result.candidate.id}"
                        } else {
                            ""
                        },
                )
                results += RouteProbeUi(
                    candidateId = result.candidate.id,
                    methodNameRes = result.candidate.plainNameRes,
                    success = result.success,
                    pingMs = result.latencyMs.takeIf {
                        result.success &&
                            result.pingMeasuredAtMs > 0
                    },
                    pingMeasuredAtMs = result.pingMeasuredAtMs,
                    exitCountry = result.exitCountry,
                    ipRiskScore = result.ipRiskScore,
                    failureReasonRes = result.failureReasonRes,
                )
                publish()
                if (result.success) {
                    clearRouteFailure(result.candidate.id)
                    anySuccess = true
                    // Ask mode: record each tested success. Auto: the
                    // winner is recorded once after TUN is up (below),
                    // not twice (v0.3.8 audit).
                    if (askMode) Prefs.recordProbeSuccess(
                        activeNetworkKey, activeNetworkLabel,
                        result.candidate.id,
                        locationId, result.latencyMs, result.connectDurationMs,
                        result.exitCountry,
                    )
                    if (!askMode) {
                        // Auto: connect NOW with this process. No probing
                        // the rest, no restart — reliability first.
                        DiagLog.log(
                            "auto first success wins",
                            "method=${result.candidate.id} ping=${result.latencyMs}ms",
                        )
                        break
                    }
                    // Ask mode: Aether keep only if last route to probe.
                    // OpenVPN probe already disconnected (TUN released).
                    // Tor stays up (no TUN yet) until the winner is known.
                    if (candidate.kind.isSocksWarp &&
                        index <= ordered.lastIndex
                    ) {
                        stopRoute(result)
                    }
                } else {
                    stopRoute(result)
                    if (isPlainWarpRoute(candidate)) {
                        markRouteFailed(candidate.id)
                    }
                    Prefs.recordFailure(
                        activeNetworkKey, candidate.id, locationId,
                        if (fellBack) null else pickedCountry,
                    )
                    // h2 just failed: h3 is the next probe,
                    // not whatever UDP routes sit between
                    // them in the ladder. Same gateway
                    // family, different carrier — on the
                    // field network h3 answered at 134 ms
                    // right after h2's gateway timeout.
                    if (candidate.id ==
                        Candidates.masqueH2.id
                    ) {
                        val h3Later = ordered
                            .withIndex()
                            .firstOrNull { (i, c) ->
                                i >= index &&
                                    c.id ==
                                    Candidates.masqueH3.id
                            }?.index
                        if (h3Later != null &&
                            h3Later > index
                        ) {
                            val h3 = ordered.removeAt(h3Later)
                            ordered.add(index, h3)
                            DiagLog.log(
                                "masque h2 failed, h3 next",
                                "carrier jump in ladder",
                            )
                        }
                    }
                }
            }
            return probed
        }

        var probed = probeLadder(candidates, primaryDeadline, fellBack = false)
        if (stale(generation)) return PickOutcome()
        if ((probed.none { it.success } ||
                sessionAskAfterTest) &&
            fallbackCandidates.isNotEmpty()
        ) {
            DiagLog.log(
                "primary routes failed, probing fallback",
                "location=$locationKind elapsed=${System.currentTimeMillis() - startedAt}ms"
            )
            probed = probed + probeLadder(fallbackCandidates, probingDeadline, fellBack = true)
            if (stale(generation)) return PickOutcome()
        }

        // Choose-a-location winner (Farham): every
        // method for the country was tested above; now
        // score each proven exit IP and connect the
        // LOWEST IP risk (ping tiebreak), not the first
        // or fastest that worked. Risk fill is parallel
        // and bounded, reserving restart time; unknown
        // risk ranks after known, never as clean.
        var rankedProbed = probed
        if (sessionTargetCountry != null &&
            probed.any { it.success }
        ) {
            val unknownIps = probed
                .filter {
                    it.success && it.ipRiskScore == null &&
                        it.exitIp != null
                }
                .mapNotNull { it.exitIp }
                .distinct()
            if (false && unknownIps.isNotEmpty() &&
                !stale(generation)
            ) {
                // Instant connect (v1.0.2): risk fill
                // is a ranking nicety, never a 15 s
                // hold on a proven exit.
                val riskDeadline = minOf(
                    hardDeadline - 20_000,
                    System.currentTimeMillis() + 6_000,
                )
                if (riskDeadline >
                    System.currentTimeMillis() + 2_000
                ) {
                    val filled = try {
                        withContext(Dispatchers.IO) {
                            IpInfoLookup.fillRiskBatch(
                                this@WallWebVpnService,
                                unknownIps.associateWith { ip ->
                                    IpInfoLookup.cached(
                                        this@WallWebVpnService,
                                        ip,
                                    )?.takeIf {
                                        it.riskScore >= 0
                                    }
                                },
                                deadlineMs = riskDeadline,
                            )
                        }
                    } catch (_: Throwable) {
                        emptyMap()
                    }
                    if (filled.isNotEmpty()) {
                        rankedProbed = probed.map { r ->
                            val risk = r.exitIp
                                ?.let { filled[it] }
                                ?.riskScore
                                ?.takeIf { it >= 0 }
                            if (r.success &&
                                r.ipRiskScore == null &&
                                risk != null
                            ) {
                                r.copy(ipRiskScore = risk)
                            } else {
                                r
                            }
                        }
                        val riskByCandidate =
                            rankedProbed
                                .filter { it.success }
                                .associate {
                                    it.candidate.id to
                                        it.ipRiskScore
                                }
                        for (i in results.indices) {
                            val row = results[i]
                            if (row.success &&
                                row.ipRiskScore == null
                            ) {
                                results[i] = row.copy(
                                    ipRiskScore =
                                        riskByCandidate[
                                            row.candidateId
                                        ],
                                )
                            }
                        }
                    }
                }
            }
            DiagLog.log(
                "location risk ranking",
                "country=$sessionTargetCountry order=" +
                    rankedProbed.filter { it.success }
                        .sortedByLocationBest()
                        .joinToString(",") {
                            "${it.candidate.id}:" +
                                "risk=${it.ipRiskScore}:" +
                                "ping=${it.latencyMs}ms"
                        },
            )
            publish()
        }
        var successes = rankedProbed.filter { it.success }
            .let {
                if (sessionTargetCountry != null) {
                    it.sortedByLocationBest()
                } else {
                    // MASQUE priority (Farham): a proven
                    // MASQUE beats a lower-ping config in
                    // plain Auto; latency only orders the
                    // rest. Ask sheet shows the same order.
                    it.sortedWith(
                        compareBy<ProbeResult> { r ->
                            if (r.candidate.id in MASQUE_IDS) {
                                0
                            } else {
                                1
                            }
                        }.thenBy { r -> r.latencyMs },
                    )
                }
            }
        var byeSuccess = results.firstOrNull { it.candidateId == "byedpi" && it.success }
        if (successes.isEmpty() && byeSuccess == null) {
            publish()
            return PickOutcome()
        }

        // Decide: user pick (ask mode) or fastest (auto).
        // Ask mode ALWAYS shows the sheet, even with one
        // success, and never substitutes another method
        // when the pick fails on restart/re-proof: the
        // failed row is removed and the user picks again
        // (Farham: ask = user chooses, never auto-pick).
        var choiceTimedOut = false
        while (true) {
        val chosenId: String = if (sessionAskAfterTest) {
            val deferred = CompletableDeferred<String?>()
            choiceDeferred = deferred
            publish(awaiting = true)
            DiagLog.log("awaiting user method pick", "results=${results.map { it.candidateId to it.pingMs }}")
            // No timeout auto-pick (Farham 2026-12-13):
            // ask mode means the USER chooses; the sheet
            // Cancel / disconnect ends this wait via the
            // generation going stale.
            val picked = deferred.await()
            choiceDeferred = null
            if (stale(generation)) return PickOutcome()
            if (picked == null || results.none { it.candidateId == picked && it.success }) {
                // Cancelled pick: connect nothing.
                publish()
                return PickOutcome()
            } else {
                picked
            }
        } else {
            successes.firstOrNull()?.candidate?.id ?: "byedpi"
        }

        if (chosenId == "byedpi") {
            if (sessionAskAfterTest) {
                val byeInstance = byeDpi
                val ok = byeInstance?.isRunning == true &&
                    ByeDpiProcess.judgedProbe(8_000).first
                if (stale(generation)) return PickOutcome()
                if (!ok) {
                    DiagLog.log("byedpi pick re-proof failed", "ask sheet again")
                    try { byeInstance?.stop() } catch (_: Throwable) {}
                    if (byeDpi === byeInstance) byeDpi = null
                    Prefs.recordFailure(activeNetworkKey, "byedpi", sessionLocationId)
                    val idx = results.indexOfFirst { it.candidateId == "byedpi" }
                    if (idx >= 0) results[idx] = results[idx].copy(
                        success = false,
                        failureReasonRes = R.string.probe_fail_timeout,
                    )
                    byeSuccess = null
                    if (successes.isEmpty()) { publish(); return PickOutcome() }
                    continue
                }
            }
            stopRoutesExcept(null, generation)
            publish(winnerId = "byedpi")
            return PickOutcome(useByeDpi = true, choiceTimedOut = choiceTimedOut)
        }

        // Connect with the chosen method; if restarting
        // it fails, fall to the next tested method in
        // the same order that ranked them (location:
        // next-lowest IP risk; otherwise next-fastest).
        val orderedChoices = if (sessionAskAfterTest) {
            successes.filter { it.candidate.id == chosenId }
        } else {
            successes.sortedWith(
                compareBy<ProbeResult> {
                    if (it.candidate.id == chosenId) 0 else 1
                }.thenBy { successes.indexOf(it) }
            )
        }
        for (choice in orderedChoices) {
            if (stale(generation)) return PickOutcome()
            publish(winnerId = choice.candidate.id)
            // Still up from its probe? Aether (last probed) and Tor are
            // kept running; OpenVPN probes always disconnect, so its
            // winner reconnects here (bounded, server failover).
            val stillUp = when {
                choice.candidate.kind == CandidateKind.TOR ->
                    torProven && torEngine.isAlive
                // Auto probe kept it connected; ask probe disconnected.
                choice.candidate.kind.isOpenVpn ->
                    openVpnRoute.isConnected
                choice.candidate.kind == CandidateKind.SSTP_VPNGATE ->
                    sstpRoute.isConnected
                choice.candidate.kind ==
                    CandidateKind.SOFTETHER_VPNGATE ->
                    softEtherRoute.isConnected
                choice.candidate.kind.isXrayConfig ->
                    choice.candidate.id == lastProbedId &&
                        xrayProcess.isRunning &&
                        (choice.candidate.kind !=
                            CandidateKind.XRAY_CHAIN ||
                            aether.isRunning)
                choice.candidate.kind.isAmneziaCore ->
                    choice.candidate.id == lastProbedId &&
                        amneziaWg.isRunning
                else -> choice.candidate.id == lastProbedId &&
                    aether.isRunning
            }
            if (stillUp) {
                stopRoutesExcept(choice.candidate, generation)
                DiagLog.log("connecting with tested method", "method=${choice.candidate.id} ping=${choice.latencyMs}ms")
                return PickOutcome(
                    winner = choice, choiceTimedOut = choiceTimedOut,
                    // Ask-mode probe success was recorded in
                    // probeLadder; auto winner was not.
                    winnerAlreadyRecorded = askMode,
                )
            }
            stopRoutesExcept(choice.candidate, generation)
            stopRoute(choice)
            VpnState.updateInfo {
                it.copy(
                    stage = ConnectStage.TRYING_ROUTE,
                    attemptMethodRes = choice.candidate.plainNameRes,
                    awaitingChoice = false,
                )
            }
            // Winner restart within the REMAINING hard
            // budget (v0.7.13): full method budget on top
            // of probing+choice overshot the total.
            val remainingHard = if (sessionAskAfterTest) {
                // Restart clock starts at the pick, not at
                // probe start: time spent choosing must
                // not starve the chosen method.
                Long.MAX_VALUE / 2
            } else {
                hardDeadline - System.currentTimeMillis()
            }
            if (remainingHard < MIN_ROUTE_BUDGET_MS) {
                DiagLog.log(
                    "winner restart skipped",
                    "remaining=${remainingHard}ms",
                )
                continue
            }
            val restartBudget = minOf(
                maxOf(
                    RESTART_BUDGET_MS,
                    choice.candidate.budgetMs,
                ),
                remainingHard,
            )
            val restarted = probeCandidate(
                choice.candidate, restartBudget, generation, keepConnected = true,
            ).copy(fellBack = choice.fellBack)
            if (stale(generation)) return PickOutcome()
            if (restarted.success &&
                !ExitPolicy.isExcluded(restarted.exitCountry) &&
                (choice.candidate.targetCountry == null ||
                    restarted.exitCountry.equals(
                        choice.candidate.targetCountry,
                        ignoreCase = true,
                    ))
            ) {
                stopRoutesExcept(choice.candidate, generation)
                DiagLog.log(
                    "connecting with tested method",
                    "method=${choice.candidate.id} ping=${restarted.latencyMs}ms"
                )
                return PickOutcome(winner = restarted, choiceTimedOut = choiceTimedOut)
            }
            stopRoute(restarted)
            Prefs.recordFailure(
                activeNetworkKey, choice.candidate.id,
                if (choice.fellBack) "warp" else sessionLocationId,
                if (choice.fellBack) null else pickedCountry,
            )
        }
        if (sessionAskAfterTest) {
            // Pick failed: no substitution. Mark it failed
            // and ask again with what remains.
            val idx = results.indexOfFirst {
                it.candidateId == chosenId && it.success
            }
            if (idx >= 0) results[idx] = results[idx].copy(
                success = false,
                failureReasonRes = R.string.probe_fail_timeout,
            )
            successes = successes.filter {
                it.candidate.id != chosenId
            }
            if (successes.isEmpty() && byeSuccess == null) {
                publish()
                return PickOutcome(choiceTimedOut = choiceTimedOut)
            }
            continue
        }
        publish()
        return PickOutcome(choiceTimedOut = choiceTimedOut)
        } // while (true) ask loop
    }

    /**
     * MASQUE carrier preference on this network: h3 first
     * when h2 just failed in this generation, or when h3
     * is proven here (success within the memory window)
     * and h2 is not, or h3's learned score beats h2's by
     * a clear margin. TCP-first remains the default for
     * unproven carriers — QUIC is still the first thing
     * filtering kills; this only stops re-burning h2's
     * budget on networks where h3 demonstrably works and
     * h2 demonstrably does not (2026-12-13 field log).
     */
    private fun masqueH3Preferred(generation: Int): Boolean {
        // Autopilot profile for THIS network first
        // (ordering only; both carriers still tried).
        activeSnapshot?.let { snapshot ->
            when (app.wallweb.vpn.NetworkAutopilot
                .preferredCarrier(this, snapshot)) {
                "h3" -> return true
                "h2" -> return false
                else -> Unit
            }
        }
        if (masqueH2FailedGeneration == generation &&
            System.currentTimeMillis() - masqueH2FailedAtMs <
            120_000
        ) {
            return true
        }
        if (!Prefs.hasRecentSuccess(
                activeNetworkKey, Candidates.masqueH3.id,
            )
        ) {
            return false
        }
        if (!Prefs.hasRecentSuccess(
                activeNetworkKey, Candidates.masqueH2.id,
            )
        ) {
            return true
        }
        val h3Score = Prefs.candidateScore(
            activeNetworkKey, Candidates.masqueH3.id,
        ) ?: return false
        val h2Score = Prefs.candidateScore(
            activeNetworkKey, Candidates.masqueH2.id,
        ) ?: return true
        return h3Score < h2Score - 50.0
    }

    /** Start Aether with [candidate], wait for proof, measure. IO thread. */
    /**
     * MASQUE h3 (QUIC/UDP) failure handling (ACTIONABLE
     * rank 1): UDP dies first under filtering, so in Auto
     * an h3 failure falls back to MASQUE h2 (TCP) inside
     * the same budget instead of retrying dead UDP — the
     * winner is then honestly masque_h2. Two exceptions
     * keep the old h3-retry: ask-after-test (each method's
     * result must be its own), and h2 having just failed
     * in this same generation (chain hop order h2 -> WG
     * -> h3; re-probing h2 there only burns budget).
     * h3 turbo scan is also flaky in the field (connected
     * in 25 s in auto, failed the full 75 s in ask mode
     * minutes later, while h2/wg connected in seconds),
     * hence the fast-fail retry on those two paths.
     * Other routes keep single-attempt semantics.
     */
    private suspend fun tryCandidate(candidate: Candidate, budgetMs: Long, generation: Int = connectGeneration): ProbeResult {
        if (candidate.kind == CandidateKind.AMNEZIAWG ||
            candidate.kind == CandidateKind.WARP_SCAN ||
            candidate.kind == CandidateKind.WARP_IN_WARP
        ) {
            return tryAmneziaWg(candidate, budgetMs, generation)
        }
        if (candidate.kind == CandidateKind.WG_VPNBOOK) {
            return probeVpnBookWg(candidate, budgetMs, generation)
        }
        if (candidate.kind != CandidateKind.MASQUE_H3) {
            // v1.0.1 foreign/target MASQUE hunt: the
            // core no longer gets --exit-loc (its settle
            // loop killed validated tunnels on an
            // unreadable exit), so the app hunts: short
            // attempts, wrong/unread exit = invalidate
            // the gateway ring and rescan fresh, up to
            // 3 gateways inside the route budget. A
            // proven exit returns immediately.
            val hunt = candidate.foreignExit ||
                candidate.targetCountry != null
            if (!hunt || budgetMs < 25_000) {
                val huntStartedAt = System.currentTimeMillis()
                var result =
                    tryCandidateOnce(candidate, budgetMs, generation)
                // Plain MASQUE landing RU/CN (1.1): one
                // fresh-gateway retry inside the budget
                // instead of losing MASQUE priority to a
                // nearest-exit coin flip.
                val remainingAfterExcluded = budgetMs -
                    (System.currentTimeMillis() - huntStartedAt)
                if (!result.success &&
                    ExitPolicy.isExcluded(result.exitCountry) &&
                    remainingAfterExcluded >= 15_000 &&
                    !stale(generation)
                ) {
                    DiagLog.log(
                        "masque excluded-exit retry",
                        "method=${candidate.id} " +
                            "exit=${result.exitCountry}",
                    )
                    aether.invalidateLastConnCacheIfProcess(
                        result.aetherToken,
                    )
                    aether.stopIfProcess(result.aetherToken)
                    result = tryCandidateOnce(
                        candidate, remainingAfterExcluded,
                        generation,
                    )
                }
                if (!result.success &&
                    candidate.id == Candidates.masqueH2.id &&
                    !stale(generation)
                ) {
                    masqueH2FailedAtMs =
                        System.currentTimeMillis()
                    masqueH2FailedGeneration = generation
                    markRouteFailed(Candidates.masqueH2.id)
                }
                return result
            }
            val huntStartedAt = System.currentTimeMillis()
            var last: ProbeResult? = null
            for (attemptNo in 1..3) {
                if (stale(generation)) break
                val remaining = budgetMs -
                    (System.currentTimeMillis() - huntStartedAt)
                if (remaining < 12_000) break
                // One slice when the budget cannot fit
                // two honest scans (v1.0.2): splitting
                // 25 s into 22+3 only restarted the
                // scan to kill it again.
                val slice = if (attemptNo == 3 ||
                    remaining < 34_000
                ) {
                    remaining
                } else {
                    minOf(remaining, 22_000L)
                }
                val sliceStartedAt =
                    System.currentTimeMillis()
                val result =
                    tryCandidateOnce(candidate, slice, generation)
                last = result
                if (result.success || stale(generation)) {
                    return result.copy(
                        connectDurationMs =
                            System.currentTimeMillis() -
                                huntStartedAt,
                    )
                }
                // Retry a fresh gateway ONLY when the
                // tunnel validated / proof landed with
                // the wrong exit, or the core died fast
                // (v1.0.2 CA log: every method burned
                // two full unvalidated slices — the
                // rescan repeats the same dead scan).
                val sliceMs = System.currentTimeMillis() -
                    sliceStartedAt
                val retryWorthwhile =
                    result.tunnelValidated ||
                        result.wrongExitRepeat ||
                        result.exitCountry != null ||
                        sliceMs < 8_000
                DiagLog.log(
                    "masque hunt retry",
                    "method=${candidate.id} attempt=$attemptNo " +
                        "exit=${result.exitCountry} " +
                        "target=${candidate.targetCountry} " +
                        "validated=${result.tunnelValidated} " +
                        "wrongExitRepeat=" +
                        "${result.wrongExitRepeat} " +
                        "retry=$retryWorthwhile",
                )
                aether.invalidateLastConnCacheIfProcess(
                    result.aetherToken,
                )
                aether.stopIfProcess(result.aetherToken)
                if (!retryWorthwhile) break
            }
            return (last ?: tryCandidateOnce(
                candidate, budgetMs, generation,
            )).copy(
                connectDurationMs =
                    System.currentTimeMillis() - huntStartedAt,
            )
        }
        val h2JustFailed = masqueH2FailedGeneration == generation &&
            System.currentTimeMillis() - masqueH2FailedAtMs < 120_000
        if (sessionAskAfterTest || h2JustFailed) {
            if (budgetMs < 40_000) {
                return tryCandidateOnce(candidate, budgetMs, generation)
            }
            val startedAt = System.currentTimeMillis()
            // First attempt gets 4/5 of the budget (>=60 s of 75 s): the
            // turbo scan's own deadline is ~45 s, and killing the core
            // right as the scan concludes wasted both attempts (audit M1).
            // Retry only when the first attempt failed FAST (early core
            // exit), with the failed gateway cache invalidated.
            val first = tryCandidateOnce(candidate, budgetMs * 4 / 5, generation)
            if (first.success || stale(generation)) return first
            val elapsed = System.currentTimeMillis() - startedAt
            val remaining = budgetMs - elapsed
            if (remaining < 20_000 || elapsed > 30_000) return first
            DiagLog.log(
                "route ${candidate.id} retrying",
                "remaining=${remaining}ms (turbo scan flake guard)",
            )
            aether.invalidateLastConnCacheIfProcess(
                first.aetherToken,
            )
            aether.stopIfProcess(first.aetherToken)
            val second = tryCandidateOnce(candidate, remaining, generation)
            return second.copy(
                connectDurationMs = System.currentTimeMillis() - startedAt,
            )
        }
        // Auto h3 -> h2 fallback: h3 gets at most 30 s
        // (proven h3 lands ~21 s; the turbo scan's 45 s
        // deadline only delays the h2 fallback — a late
        // validation still gets its proof grace), h2
        // gets everything left.
        if (budgetMs < 25_000) {
            return tryCandidateOnce(candidate, budgetMs, generation)
        }
        val startedAt = System.currentTimeMillis()
        val first = tryCandidateOnce(
            candidate,
            minOf(budgetMs * 3 / 5, 30_000L),
            generation,
        )
        if (first.success || stale(generation)) return first
        val remaining = budgetMs -
            (System.currentTimeMillis() - startedAt)
        if (remaining < 15_000) return first
        DiagLog.log(
            "masque h3 dead, falling back to h2",
            "remaining=${remaining}ms (UDP/QUIC filtered?)",
        )
        aether.invalidateLastConnCacheIfProcess(
            first.aetherToken,
        )
        aether.stopIfProcess(first.aetherToken)
        val second = tryCandidateOnce(
            // Keep exit pin (target IR / nearest) on the
            // h2 fallback: bare masqueH2 could exit in
            // another country than the pick.
            Candidates.masqueH2.copy(
                exitLoc = candidate.exitLoc,
                foreignExit = candidate.foreignExit,
                targetCountry = candidate.targetCountry,
            ),
            remaining, generation,
        )
        if (!second.success && !stale(generation)) {
            masqueH2FailedAtMs = System.currentTimeMillis()
            masqueH2FailedGeneration = generation
            markRouteFailed(Candidates.masqueH2.id)
            // Both dead: the failed route is h3 (h2 was
            // only its fallback), named honestly.
            return first.copy(
                connectDurationMs =
                    System.currentTimeMillis() - startedAt,
            )
        }
        return second.copy(
            connectDurationMs = System.currentTimeMillis() - startedAt,
        )
    }

    private suspend fun tryCandidateOnce(candidate: Candidate, budgetMs: Long, generation: Int = connectGeneration): ProbeResult {
        val attemptStartedAt = System.currentTimeMillis()
        DiagLog.log("trying route ${candidate.id}", "budget=${budgetMs}ms")
        Log.i(TAG, "trying candidate ${candidate.id} (budget ${budgetMs}ms)")
        if (stale(generation)) {
            return ProbeResult(
                candidate, success = false,
                failureReasonRes = R.string.probe_fail_timeout,
                connectDurationMs = 0,
            )
        }
        // AmneziaWG must not hold the shared SOCKS port.
        // Cross-stop + exec atomically against a successor
        // core start, stopping only the predecessor core
        // captured here (instant-switch audit).
        val predecessorToken = amneziaWg.processToken
        val started = startCoreIfCurrent(generation) {
            amneziaWg.stopIfProcess(predecessorToken)
            aether.start(
                candidate.aetherArgs, candidate.exitLoc,
                candidate.scanMode,
            )
        }
        if (started != true) {
            return ProbeResult(
                candidate, success = false,
                failureReasonRes = if (stale(generation)) {
                    R.string.probe_fail_timeout
                } else {
                    R.string.probe_fail_core
                },
                connectDurationMs = System.currentTimeMillis() - attemptStartedAt,
                aetherToken = aether.processToken,
            )
        }
        val coreToken = aether.processToken
        // Aether serves SOCKS only after data-plane
        // validation: awaitReady polls the greeting while
        // the core scans, then gives the proof its own
        // bounded window (grace past budget on late
        // validation, fast fail on validated-but-dead).
        val probe = TunnelProber.awaitReady(
            budgetMs,
            stillAlive = { aether.isRunning },
            cancelledFor(generation),
            socksGatedByValidation = true,
            validatedSignal = {
                aether.tunnelValidatedAtMs > 0
            },
            // Proof must read warp=on + exit in the same
            // trace, inside the window: one warp-off /
            // exit-unread body retries the next endpoint
            // instead of killing a validated tunnel after
            // awaitReady already returned success.
            requireWarp = true,
            // Ping must not block CONNECTED (~800 ms
            // median cap; ask mode keeps 2.5 s because
            // the ping is the user's pick data).
            pingCapMs = if (sessionAskAfterTest) {
                2_500L
            } else {
                300L
            },
            // MASQUE validated-but-exit-unread: short
            // ~6 s proof window, then this attempt
            // fails validated and the caller restarts
            // (hunt fresh gateway / h3<->h2 fallback /
            // next hop or ladder route) instead of
            // waiting out the budget on the core's
            // internal rescan. WG/mim/gool keep the
            // extend-only window (nested/WG proof is
            // slower and has no cheaper restart).
            validatedProofWindowMs = if (
                candidate.kind ==
                    CandidateKind.MASQUE_H2 ||
                candidate.kind ==
                    CandidateKind.MASQUE_H3
            ) {
                6_000L
            } else {
                null
            },
            // Wrong-exit negative cache (Foreign/target
            // hunts only): if the rescan re-picks the
            // fastest gateway whose exit already proved
            // wrong for this policy, abort at peer-pick
            // time and let the hunt roll again instead
            // of re-validating + re-proving it.
            abortSignal = {
                (candidate.foreignExit ||
                    candidate.targetCountry != null) &&
                    aether.currentPeerIsWrongExit()
            },
        )
        if (probe.success &&
            (!aether.isRunning || aether.processToken !== coreToken ||
                stale(generation))
        ) {
            // Proof answered by a previous core still holding the
            // SOCKS port, or this core died right after proof:
            // not proof for this candidate (audit).
            DiagLog.log(
                "route ${candidate.id} proof rejected",
                "core identity/running changed after proof",
            )
            return ProbeResult(
                candidate, success = false,
                failureReasonRes = R.string.probe_fail_core,
                connectDurationMs = System.currentTimeMillis() - attemptStartedAt,
                aetherToken = coreToken,
            )
        }
        if (!probe.success) {
            Log.w(TAG, "candidate ${candidate.id} failed; log tail: ${aether.logTail().takeLast(3)}")
            DiagLog.log("route ${candidate.id} failed", "core tail=${aether.logTail().takeLast(3)}")
            if (probe.abortedWrongExit) {
                DiagLog.log(
                    "masque wrong-exit gateway repeat",
                    "method=${candidate.id} aborted at " +
                        "peer pick, rolling fresh gateway",
                )
            }
            return ProbeResult(
                candidate, success = false,
                failureReasonRes = if (aether.isRunning) R.string.probe_fail_timeout
                    else R.string.probe_fail_core,
                connectDurationMs = System.currentTimeMillis() - attemptStartedAt,
                aetherToken = coreToken,
                tunnelValidated = probe.validated,
                wrongExitRepeat = probe.abortedWrongExit,
                exitCountry = probe.exitCountry,
                exitIp = probe.exitIp,
            )
        }
        // Proof strictness (v0.3.8 audit): Aether routes must show
        // warp=on (a stale SOCKS listener answering is not proof);
        // foreign routes must prove a non-null, non-IR exit, and
        // masque_foreign must land inside its allowlist.
        val exit = probe.exitCountry?.uppercase()
        val allowlist = candidate.exitLoc?.takeIf { it.contains(",") }
            ?.split(",")?.map { it.trim().uppercase() }?.toSet()
        // Picked-country exit enforced HERE (v1.0.2):
        // a wrong-country proof used to return success,
        // the hunt stopped, and the ladder rejected it
        // — the method never tried a fresh gateway.
        val targetMismatch =
            candidate.targetCountry != null &&
                !exit.equals(
                    candidate.targetCountry,
                    ignoreCase = true,
                )
        if (!probe.warpOn || ExitPolicy.isExcluded(exit) ||
            targetMismatch || (candidate.foreignExit &&
                (exit == null || exit == "IR" ||
                    (allowlist != null && exit !in allowlist)))
        ) {
            DiagLog.log(
                "route ${candidate.id} proof rejected",
                app.wallweb.vpn.ErrorCodes.tag(
                    app.wallweb.vpn.ErrorCodes.PROOF_FAILED,
                ) + " warpOn=${probe.warpOn} " +
                    "exit=${probe.exitCountry}",
            )
            // Proven wrong exit (known country, warp
            // on) on a Foreign/target hunt: negative-
            // cache this gateway for this policy so the
            // rescan does not re-pick the same fastest
            // wrong-exit gateway. An unread exit proves
            // nothing about the gateway — not remembered.
            if (probe.warpOn && exit != null &&
                (candidate.foreignExit ||
                    candidate.targetCountry != null)
            ) {
                aether.rememberWrongExitGatewayIfProcess(
                    coreToken,
                )
            }
            return ProbeResult(
                candidate, success = false,
                // "Exit was still Iran" only for an actual IR exit;
                // unknown/unlisted exit is "not verified" (audit).
                failureReasonRes = when {
                    candidate.foreignExit && exit == "IR" ->
                        R.string.probe_fail_exit_ir
                    candidate.foreignExit ->
                        R.string.probe_fail_exit_unverified
                    else -> R.string.probe_fail_core
                },
                connectDurationMs = System.currentTimeMillis() - attemptStartedAt,
                exitCountry = probe.exitCountry,
                exitIp = probe.exitIp,
                aetherToken = coreToken,
                tunnelValidated = true,
            )
        }
        // App proof passed warp + exit checks above:
        // this gateway may enter the per-exitLoc cache
        // on stop (unproven peers never do — the core
        // saves its pick before exit-loc settle).
        aether.markSessionProvenIfProcess(coreToken)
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
            pingMeasuredAtMs = probe.measuredAtMs,
            pingSamples = probe.samples,
            exitCountry = probe.exitCountry,
            exitIp = probe.exitIp,
            connectDurationMs = System.currentTimeMillis() - attemptStartedAt,
            aetherToken = coreToken,
        )
    }

    /**
     * AmneziaWG probe: ensure the persisted WARP device
     * (registering on first use, bounded slice of the
     * budget), start the core, then the same HTTPS proof +
     * warp=on strictness as Aether routes. The core itself
     * rotates endpoints and self-proves; this proof through
     * SOCKS5 is the final gate. IO dispatcher.
     */
    private suspend fun tryAmneziaWg(
        candidate: Candidate,
        budgetMs: Long,
        generation: Int = connectGeneration,
    ): ProbeResult {
        val attemptStartedAt = System.currentTimeMillis()
        var startedToken: Any? = null
        fun fail(reasonRes: Int) = ProbeResult(
            candidate, success = false,
            failureReasonRes = reasonRes,
            connectDurationMs =
                System.currentTimeMillis() - attemptStartedAt,
            amneziaToken = startedToken,
        )
        DiagLog.log("trying route ${candidate.id}", "budget=${budgetMs}ms")
        if (stale(generation)) {
            return fail(R.string.probe_fail_timeout)
        }
        if (!amneziaWg.binaryFile().exists()) {
            return fail(R.string.probe_fail_core)
        }
        // Registration slice (first run only; the device
        // is cached forever after): 2/5 of the budget, cap
        // 30 s. Registration now races endpoints and
        // fails in seconds (v0.7.58 log: serial 5 s POST
        // timeouts x4, repeated by warp_scan), and a
        // failure cooldown suppresses the duplicate
        // attempt for the next candidate, so the old 40 s
        // cap only delayed failover. The core itself
        // needs only seconds once a device exists.
        // WARP-in-WARP needs a SECOND device (inner hop)
        // — same rule, own slice.
        val nested = candidate.kind ==
            CandidateKind.WARP_IN_WARP
        val registrationSliceMs =
            minOf(budgetMs * 2 / 5, 30_000L)
        val device = amneziaWg.ensureDevice(
            registrationSliceMs,
        ) ?: run {
            DiagLog.log(
                "route ${candidate.id} failed",
                "warp device registration failed",
            )
            return fail(R.string.probe_fail_core)
        }
        val innerDevice = if (nested) {
            amneziaWg.ensureSecondDevice(
                registrationSliceMs,
            ) ?: run {
                DiagLog.log(
                    "route ${candidate.id} failed",
                    "second warp device registration failed",
                )
                return fail(R.string.probe_fail_core)
            }
        } else {
            null
        }
        if (stale(generation)) {
            return fail(R.string.probe_fail_timeout)
        }
        val remaining = budgetMs -
            (System.currentTimeMillis() - attemptStartedAt)
        if (remaining < 5_000) {
            return fail(R.string.probe_fail_timeout)
        }
        // Aether must not hold the shared SOCKS port.
        // (Cross-stop + exec under coreStartLock below,
        // stopping only the captured predecessor.)
        val predecessorToken = aether.processToken
        // Rank 7: endpoint scans stop screen-off —
        // proven/well-known endpoints only (the scan
        // winner is cached per network for next time).
        val scanAllowed = !screenOff()
        if (!scanAllowed &&
            (nested ||
                candidate.kind == CandidateKind.WARP_SCAN)
        ) {
            DiagLog.log(
                "endpoint scan skipped: screen off",
                "route=${candidate.id}",
            )
        }
        val started = startCoreIfCurrent(generation) {
            aether.stopIfProcess(predecessorToken)
            when {
                nested -> amneziaWg.startWarpInWarp(
                    device, innerDevice!!, activeNetworkKey,
                    scan = scanAllowed,
                )
                candidate.kind == CandidateKind.WARP_SCAN ->
                    amneziaWg.start(
                        device, scan = scanAllowed,
                        networkKey = activeNetworkKey,
                    )
                else -> amneziaWg.start(device)
            }
        }
        if (started != true) {
            startedToken = amneziaWg.processToken
            return fail(
                if (stale(generation)) {
                    R.string.probe_fail_timeout
                } else {
                    R.string.probe_fail_core
                },
            )
        }
        val coreToken = amneziaWg.processToken
        startedToken = coreToken
        val probe = TunnelProber.awaitReady(
            remaining,
            stillAlive = { amneziaWg.isRunning },
            cancelledFor(generation),
            requireWarp = true,
            pingCapMs = if (sessionAskAfterTest) {
                2_500L
            } else {
                300L
            },
        )
        if (probe.success &&
            (!amneziaWg.isRunning ||
                amneziaWg.processToken !== coreToken ||
                stale(generation))
        ) {
            DiagLog.log(
                "route ${candidate.id} proof rejected",
                "core identity/running changed after proof",
            )
            return fail(R.string.probe_fail_core)
        }
        if (!probe.success) {
            DiagLog.log(
                "route ${candidate.id} failed",
                "core tail=${amneziaWg.logTail().takeLast(3)}",
            )
            return fail(
                if (amneziaWg.isRunning) {
                    R.string.probe_fail_timeout
                } else {
                    R.string.probe_fail_core
                },
            )
        }
        // Same proof strictness as Aether: warp=on or it is
        // not a WARP exit (stale listener / wrong route).
        val targetMismatch = candidate.targetCountry != null &&
            !probe.exitCountry.equals(
                candidate.targetCountry, ignoreCase = true,
            )
        if (!probe.warpOn ||
            ExitPolicy.isExcluded(probe.exitCountry) ||
            targetMismatch ||
            (candidate.foreignExit &&
                (probe.exitCountry == null ||
                    probe.exitCountry.equals(
                        "IR", ignoreCase = true,
                    )))
        ) {
            // Pinned/foreign exit enforced here (1.1),
            // before the endpoint is remembered as a
            // winner for the wrong country.
            DiagLog.log(
                "route ${candidate.id} proof rejected",
                app.wallweb.vpn.ErrorCodes.tag(
                    app.wallweb.vpn.ErrorCodes.PROOF_FAILED,
                ) + " warpOn=${probe.warpOn} " +
                    "exit=${probe.exitCountry} " +
                    "target=${candidate.targetCountry}",
            )
            return fail(R.string.probe_fail_core)
        }
        if (amneziaWg.processToken === coreToken &&
            !stale(generation)
        ) amneziaWg.provenEndpoint()?.let {
            amneziaWg.rememberEndpoint(it)
            // Scan winner cached per network (7 d): the
            // next scan on this operator starts from it.
            if (candidate.kind == CandidateKind.WARP_SCAN ||
                candidate.kind == CandidateKind.WARP_IN_WARP
            ) {
                Prefs.rememberWarpScanBest(
                    activeNetworkKey, it,
                )
            }
        }
        DiagLog.log(
            "route ${candidate.id} connected",
            "ping=${probe.latencyMs}ms exit=${probe.exitCountry}",
        )
        return ProbeResult(
            candidate = candidate,
            success = true,
            latencyMs = probe.latencyMs,
            pingMeasuredAtMs = probe.measuredAtMs,
            pingSamples = probe.samples,
            exitCountry = probe.exitCountry,
            exitIp = probe.exitIp,
            connectDurationMs =
                System.currentTimeMillis() - attemptStartedAt,
            amneziaToken = coreToken,
        )
    }

    /** Probe one candidate by kind. IO dispatcher. */
    private suspend fun probeCandidate(
        candidate: Candidate,
        budgetMs: Long,
        generation: Int,
        keepConnected: Boolean,
    ): ProbeResult = captureCoreTokens(when (candidate.kind) {
        CandidateKind.OPENVPN_VPNGATE ->
            probeOpenVpn(candidate, budgetMs, keepConnected, generation)
        CandidateKind.OPENVPN_VPNBOOK ->
            probeVpnBook(candidate, budgetMs, keepConnected, generation)
        CandidateKind.SSTP_VPNGATE ->
            probeSstp(candidate, budgetMs, keepConnected, generation)
        CandidateKind.SOFTETHER_VPNGATE ->
            probeSoftEther(
                candidate, budgetMs, keepConnected, generation,
            )
        CandidateKind.TOR -> probeTor(candidate, budgetMs, generation)
        CandidateKind.XRAY_CONFIG, CandidateKind.XRAY_CHAIN ->
            probeConfigMethod(candidate, budgetMs, generation)
        CandidateKind.OUTLINE_VPNBOOK ->
            probeVpnBookOutline(candidate, budgetMs, generation)
        else -> tryCandidate(candidate, budgetMs, generation)
    }, generation)


    // ------------------------------------------------ VPN Gate ranking
    // Shared by OpenVPN + SSTP probes (v0.4.2). Field log 2026-12-12:
    // SSTP burned 60 s on 16 unreachable :443 volunteers; OpenVPN
    // burned 60 s on public-vpn-* JP servers that accept TCP then
    // never answer (poll timeout) — that whole 219.100.37.0/24 looks
    // payload-filtered from Iran, yet feed ping ranks it first.
    // Fixes: dead-host memory (24 h sink), dead-/24 memory (>=2 dead
    // hosts in a /24 sinks the range), attempt diversification
    // (max 2 per /24), parallel reachability pre-checks, and SSTP
    // alternate ports (SoftEther multiplexes SSTP on every listener,
    // so the forwarded OpenVPN TCP port is an SSTP port too; 992 is
    // the other SoftEther default).

    private fun vpnGateSubnet(ip: String): String =
        ip.substringBeforeLast('.', ip)

    /** /24s with >=2 recently-dead hosts and no recent success. */
    private fun deadSubnets(
        memory: Map<String, Prefs.VpnGateServerMemory>,
    ): Set<String> {
        val cutoff = System.currentTimeMillis() - 24L * 3600 * 1000
        return memory.values
            .filter { it.ip.isNotBlank() && it.lastDeadMs > cutoff &&
                it.lastDeadMs > it.lastOkMs }
            .groupBy { vpnGateSubnet(it.ip) }
            .filterValues { it.size >= 2 }
            .keys
    }

    private fun vpnGateRank(
        srv: app.wallweb.vpn.vpngate.VpnGateServer,
        memory: Map<String, Prefs.VpnGateServerMemory>,
        deadNets: Set<String>,
        preferTcp: Boolean,
    ): Double {
        val nowMs = System.currentTimeMillis()
        val m = memory[srv.hostName]
        var rank = srv.pingMs.coerceIn(0, 2_000).toDouble()
        // Load penalty (v0.7.46 AUTH_FAILED audit):
        // SoftEther evaluates auth at PUSH_REQUEST and
        // rejects when the hub is full, so a loaded
        // volunteer is a fast AUTH_FAILED, not a fast
        // connect. Ping-only ranking put 100-190-session
        // public-vpn hubs first and burned all attempts
        // on full servers. ~8 ms-equivalent per session:
        // a 150-session hub ranks below an idle one even
        // at single-digit ping; proven hosts (-3000)
        // still win.
        rank += srv.sessions.coerceIn(0, 200) * 8.0
        if (m != null) {
            if (m.lastOkMs > m.lastFailMs) rank -= 3_000.0
            if (nowMs - m.lastFailMs < 24L * 3600 * 1000 &&
                m.lastFailMs > m.lastOkMs
            ) {
                rank += 1_500.0
            }
            // AUTH_FAILED = hub full / session limit at
            // PUSH_REQUEST (vpn/vpn itself is correct and
            // proved on other volunteers), not a bad host:
            // sink 12 h, not 7 d — full hubs free up and
            // a week-long sink shrank the usable pool to
            // the next loaded tier. DECRYPT_ERROR shares
            // this stamp; retesting it after 12 h costs
            // one fast attempt.
            if (nowMs - m.lastAuthFailMs < 12L * 3600 * 1000 &&
                m.lastAuthFailMs > m.lastOkMs
            ) {
                rank += 20_000.0
            }
            // Unreachable / poll-timeout: dead or filtered, sink 24 h
            // below every untried server (not 7 d — volunteers churn
            // and a filtered path can heal).
            if (nowMs - m.lastDeadMs < 24L * 3600 * 1000 &&
                m.lastDeadMs > m.lastOkMs
            ) {
                rank += 6_000.0
            }
        }
        // Whole-range filtering (public-vpn 219.100.37.0/24): sink
        // unproven neighbours of dead hosts too.
        if (vpnGateSubnet(srv.ip) in deadNets &&
            (m == null || m.lastOkMs <= m.lastDeadMs)
        ) {
            rank += 6_000.0
        }
        if (preferTcp) {
            if (srv.isTcp443) rank -= 800.0
            else if (!srv.usesUdp) rank -= 400.0
            else rank += 800.0
        }
        return rank
    }

    /** Ranked pool, proven host first, diversified max 2 per /24. */
    /**
     * Choose-a-location VPN Gate order: fill IP risk
     * for the ranked head (bounded) and try lowest
     * risk first, feed ping tiebreak, unknown last.
     * Non-target modes return the pool untouched.
     */
    private fun riskRankGatePool(
        ranked: List<app.wallweb.vpn.vpngate.VpnGateServer>,
        candidate: Candidate,
        deadlineMs: Long,
    ): List<app.wallweb.vpn.vpngate.VpnGateServer> {
        if (candidate.targetCountry == null ||
            ranked.size < 2 ||
            deadlineMs - System.currentTimeMillis() < 20_000
        ) {
            return ranked
        }
        val head = ranked.take(24)
        val filled = try {
            IpInfoLookup.fillRiskBatch(
                this,
                head.map { it.ip }.distinct()
                    .associateWith { ip ->
                        IpInfoLookup.cached(this, ip)
                            ?.takeIf { it.riskScore >= 0 }
                    },
                deadlineMs = minOf(
                    deadlineMs - 15_000,
                    System.currentTimeMillis() + 10_000,
                ),
            )
        } catch (_: Throwable) {
            emptyMap()
        }
        fun riskOf(
            srv: app.wallweb.vpn.vpngate.VpnGateServer,
        ): Int = filled[srv.ip]?.riskScore
            ?.takeIf { it >= 0 }
            ?: IpInfoLookup.cached(this, srv.ip)
                ?.riskScore?.takeIf { it >= 0 }
            ?: Int.MAX_VALUE
        val sortedHead = head.withIndex().sortedWith(
            compareBy<IndexedValue<
                app.wallweb.vpn.vpngate.VpnGateServer>> {
                riskOf(it.value)
            }.thenBy { it.value.pingMs }
                .thenBy { it.index },
        ).map { it.value }
        DiagLog.log(
            "location vpngate risk order",
            "method=${candidate.id} order=" +
                sortedHead.take(8).joinToString(",") {
                    "${it.hostName}:risk=${riskOf(it)}"
                },
        )
        return sortedHead + ranked.drop(head.size)
    }

    private fun rankedVpnGatePool(
        pool: List<app.wallweb.vpn.vpngate.VpnGateServer>,
        excludeHost: String?,
        provenHost: String?,
        preferTcp: Boolean,
    ): List<app.wallweb.vpn.vpngate.VpnGateServer> {
        val memory = Prefs.vpnGateMemory()
        val deadNets = deadSubnets(memory)
        if (deadNets.isNotEmpty()) {
            DiagLog.log("vpngate dead subnets", deadNets.joinToString(","))
        }
        val ranked = pool
            .filter { it.hostName != excludeHost }
            .sortedWith(
                compareByDescending<app.wallweb.vpn.vpngate.VpnGateServer> {
                    it.hostName == provenHost
                }.thenBy { vpnGateRank(it, memory, deadNets, preferTcp) }
            )
        // Diversify: first pass max 2 per /24, then the rest in rank
        // order — 8 attempts must not be 8 hosts in one filtered range.
        val perNet = mutableMapOf<String, Int>()
        val head = mutableListOf<app.wallweb.vpn.vpngate.VpnGateServer>()
        val tail = mutableListOf<app.wallweb.vpn.vpngate.VpnGateServer>()
        for (srv in ranked) {
            val net = vpnGateSubnet(srv.ip)
            val count = perNet[net] ?: 0
            if (srv.hostName == provenHost || count < 2) {
                head += srv
                perNet[net] = count + 1
            } else {
                tail += srv
            }
        }
        return head + tail
    }

    /**
     * Parallel TCP reachability: returns host -> best reachable port
     * (earliest in each server's port list). 2.5 s per socket, all
     * concurrent, bounded wait. IO dispatcher.
     */
    /** Reachable host->port plus hosts PROVEN dead:
     *  every port job completed with failure. Hosts
     *  still untested at the early return are in
     *  neither set (v0.7.23). */
    private data class Reachability(
        val reachable: Map<String, Int>,
        val deadHosts: Set<String>,
    )

    private fun tcpReachablePorts(
        candidates: List<Pair<app.wallweb.vpn.vpngate.VpnGateServer, List<Int>>>,
        timeoutMs: Int = 2_500,
        // Return once firstK hosts answer (v0.7.13):
        // waiting for every dead volunteer burned the
        // full timeout even with plenty reachable.
        firstK: Int = 4,
    ): Reachability {
        val jobs = candidates.flatMap { (srv, ports) ->
            ports.distinct().filter { it > 0 }.mapIndexed { index, port ->
                Triple(srv, port, index)
            }
        }
        if (jobs.isEmpty()) {
            return Reachability(emptyMap(), emptySet())
        }
        val reachable = java.util.concurrent.ConcurrentHashMap<String, Int>()
        val bestIndex = java.util.concurrent.ConcurrentHashMap<String, Int>()
        val completedJobs =
            java.util.concurrent.ConcurrentHashMap.newKeySet<String>()
        val latch = java.util.concurrent.CountDownLatch(jobs.size)
        jobs.forEach { (srv, port, index) ->
            Thread({
                try {
                    java.net.Socket().use { socket ->
                        // Never route the probe into a dying TUN
                        // (in-place recovery) — test the real path.
                        protect(socket)
                        socket.connect(
                            java.net.InetSocketAddress(srv.ip, port),
                            timeoutMs,
                        )
                    }
                    synchronized(reachable) {
                        if (index < (bestIndex[srv.hostName] ?: Int.MAX_VALUE)) {
                            bestIndex[srv.hostName] = index
                            reachable[srv.hostName] = port
                        }
                    }
                } catch (_: Throwable) {
                } finally {
                    completedJobs +=
                        srv.hostName + ":" + port
                    latch.countDown()
                }
            }, "vpngate-reach").apply { isDaemon = true }.start()
        }
        val reachDeadline = System.currentTimeMillis() +
            timeoutMs + 500L
        while (System.currentTimeMillis() < reachDeadline) {
            // Early return only once no still-pending job could
            // give an already-reachable host a MORE preferred
            // port (v0.7.28): port order is meaningful (SSTP
            // 443 before the forwarded port, SoftEther the
            // reverse), and breaking the moment firstK hosts
            // answered on any port could dial a reachable host
            // on its fallback port while its preferred port
            // was still connecting.
            if (reachable.size >= firstK && jobs.none { (srv, port, index) ->
                    val best = bestIndex[srv.hostName]
                    best != null && index < best &&
                        !completedJobs.contains(
                            srv.hostName + ":" + port,
                        )
                }
            ) break
            try {
                if (latch.await(
                        50, java.util.concurrent.TimeUnit.MILLISECONDS,
                    )
                ) break
            } catch (_: InterruptedException) {
                break
            }
        }
        // Dead only when ALL of a host's port jobs
        // completed and none connected (v0.7.23):
        // the firstK early return used to mark every
        // still-untested host dead for 24 h and poison
        // its whole /24 in ranking.
        val deadHosts = candidates.map { it.first.hostName }
            .filter { host ->
                !reachable.containsKey(host) && jobs
                    .filter { it.first.hostName == host }
                    .all {
                        completedJobs.contains(host + ":" + it.second)
                    }
            }.toSet()
        return Reachability(reachable.toMap(), deadHosts)
    }

    /**
     * OpenVPN (VPN Gate) probe = real connect to the selected country's
     * best servers (failover to the next, max 3, bounded by [budgetMs]),
     * then HTTPS proof through the tunnel (the app is not excluded from
     * this TUN, so a direct request really uses it). Unless
     * [keepConnected] (winner reconnect), the session is stopped after
     * measuring so no TUN is held while other methods are tested or the
     * user picks. Smart Iran routing does not apply to this route.
     * IO dispatcher.
     */
    private fun probeOpenVpn(
        candidate: Candidate,
        budgetMs: Long,
        keepConnected: Boolean,
        generation: Int = connectGeneration,
        excludeHost: String? = null,
    ): ProbeResult {
        val blockingWasActive = blockingActive
        val attemptStartedAt = System.currentTimeMillis()
        val deadline = attemptStartedAt + budgetMs
        DiagLog.log(
            "trying route ${candidate.id}",
            "budget=${budgetMs}ms country=${sessionVpnGateCountry ?: "any"} keep=$keepConnected",
        )
        if (!OpenVpnRoute.coreAvailable()) {
            return ProbeResult(
                candidate, success = false,
                failureReasonRes = R.string.probe_fail_core,
                connectDurationMs = System.currentTimeMillis() - attemptStartedAt,
            )
        }
        var servers = VpnGateFeed.cached(this)
        val cacheAge = VpnGateFeed.cacheAgeMs(this)
        if (servers.isEmpty()) {
            // No seed/cache at all (should not happen): one fetch.
            val fresh = try {
                VpnGateFeed.fetch(this)
            } catch (t: Throwable) {
                DiagLog.log("vpngate feed fetch failed", t.toString())
                emptyList()
            }
            if (fresh.isNotEmpty()) servers = fresh
        } else if (cacheAge < 0 || cacheAge > VpnGateFeed.CACHE_STALE_MS) {
            // cacheAge -1 = seed list only, never fetched: that is
            // stale by definition and must trigger the background
            // refresh from the connect path (audit).
            // Seed/cache is primary (field log v0.3.5: https-ip read
            // timeouts spammed every connect). Refresh in background;
            // never burn the connect budget on the feed ladder.
            DiagLog.log(
                "vpngate using saved list",
                "cacheAgeH=${cacheAge / 3_600_000} servers=${servers.size}",
            )
            Thread({
                try { VpnGateFeed.fetch(this) } catch (_: Throwable) {}
            }, "vpngate-refresh").apply { isDaemon = true }.start()
        }
        val countryCode = sessionVpnGateCountry
        val poolRaw = if (countryCode != null) {
            VpnGateFeed.countries(servers)
                .firstOrNull { it.countryShort.equals(countryCode, ignoreCase = true) }
                ?.sortedServers ?: emptyList()
        } else {
            // Best overall: same UDP/ping/speed order across all countries.
            app.wallweb.vpn.vpngate.VpnGateCountry("", "", servers).sortedServers
        }
        // Foreign/Auto ladders must not use IR volunteers (v0.6.3);
        // explicit VPN Gate copies carry foreignExit=false.
        // IR volunteers excluded unless IR explicitly
        // pinned (v0.7.26): explicit best-any connected
        // an IR server despite the foreign card text.
        val pool = if (!countryCode.equals("IR", true)) {
            poolRaw.filterNot {
                it.countryShort.equals("IR", ignoreCase = true)
            }
        } else {
            poolRaw
        }
        if (pool.isEmpty()) {
            DiagLog.log("openvpn: no servers", "country=${countryCode ?: "any"} feed=${servers.size}")
            return ProbeResult(
                candidate, success = false,
                failureReasonRes = R.string.probe_fail_timeout,
                connectDurationMs = System.currentTimeMillis() - attemptStartedAt,
            )
        }
        // Winner restart / in-place recovery: the server that just
        // proved itself goes first; then shared ranking (proven >
        // feed ping, AUTH_FAILED 7 d sink, dead host//24 24 h sink)
        // + /24 diversification. TCP/443 servers always rank
        // ahead of UDP ones (ACTIONABLE rank 1: UDP dies first;
        // waiting for 2 UDP failures first burned attempts on
        // the carrier filtering kills earliest).
        val preferTcp = true
        DiagLog.log("openvpn preferring TCP servers", "tcp443-first")
        val ranked = riskRankGatePool(
            rankedVpnGatePool(
                pool, excludeHost, lastOpenVpnHost, preferTcp,
            ),
            candidate, deadline,
        )
        // Parallel reachability pre-check for TCP candidates (top 16
        // diversified): dead volunteer servers don't each burn a
        // full attempt. Unreachable TCP servers are dropped from
        // this probe entirely when anything else can be tried —
        // sorted-first alone still wasted attempts on them.
        val head = ranked.take(16)
        val tcpHead = head.filter { !it.usesUdp && it.remotePort > 0 }
        val reachability = if (tcpHead.size > 1) {
            tcpReachablePorts(tcpHead.map { it to listOf(it.remotePort) })
        } else {
            Reachability(emptyMap(), emptySet())
        }
        val reachable = reachability.reachable
        if (tcpHead.size > 1) {
            DiagLog.log(
                "openvpn tcp reachability",
                "reachable=${reachable.size}/${tcpHead.size}",
            )
            // Remember PROVEN-dead TCP hosts (all port
            // jobs completed failed) so ranking sinks
            // them next time; untested hosts are not
            // remembered (v0.7.23).
            tcpHead.filter {
                it.hostName in reachability.deadHosts
            }.forEach {
                Prefs.recordVpnGateResult(
                    it.hostName, udp = false, ok = false,
                    dead = true, ip = it.ip,
                )
            }
        }
        val orderedPool = if (reachable.isEmpty()) {
            ranked
        } else {
            val usable = ranked.filter {
                it.usesUdp || it.hostName in reachable ||
                    it.hostName == lastOpenVpnHost
            }
            usable.ifEmpty { ranked }
                .sortedByDescending { it.hostName in reachable }
        }
        // AUTH_FAILED churn (v0.7.46): a full hub rejects
        // in ~2 s, so the 8-server cap — not the route
        // budget — was what ran out. Allow twice as many
        // candidates; the deadline loop below still
        // bounds total time, and slow attempts are
        // unchanged. (Constant is shared with SSTP/
        // SoftEther probes, so widen only here.)
        val attempts = orderedPool.take(OPENVPN_MAX_SERVERS * 2)
        // Queue so an AEAD CONNECTED -> DECRYPT_ERROR in stability/
        // proof can re-queue the SAME host with the classic profile
        // (audit D-9; connect() only retries pre-CONNECTED decrypt).
        val attemptQueue = ArrayDeque<Pair<app.wallweb.vpn.vpngate.VpnGateServer, Boolean>>()
        attempts.forEach { attemptQueue.addLast(it to false) }
        val classicRetried = mutableSetOf<String>()
        var attemptIndex = 0
        var lastExitFailureRes: Int? = null
        while (attemptQueue.isNotEmpty()) {
            val (server, classic) = attemptQueue.removeFirst()
            attemptIndex++
            if (stale(generation)) break
            val remaining = deadline - System.currentTimeMillis()
            if (remaining < MIN_ROUTE_BUDGET_MS) break
            // AUTH_FAILED returns in ~2 s, so fast-skip through many
            // servers; a silent UDP server is capped at 12 s. Budget
            // is NOT divided by attempts left (that starved TCP
            // attempts to ~10 s in the v0.3.5 log).
            val cap = if (server.usesUdp) 12_000L else OPENVPN_PER_SERVER_MS
            val perServerMs = remaining.coerceIn(MIN_ROUTE_BUDGET_MS, cap)
            DiagLog.log(
                "openvpn trying server",
                "host=${server.hostName} country=${server.countryShort} " +
                    "udp=${server.usesUdp} attempt=$attemptIndex/${attempts.size} classic=$classic budget=${perServerMs}ms",
            )
            val connected = try {
                openVpnRoute.connect(
                    server, perServerMs, forceClassic = classic,
                    probeOnly = !keepConnected,
                    stillWanted = { !stale(generation) },
                )
            } catch (t: Throwable) {
                Log.e(TAG, "openvpn connect threw", t)
                CrashLog.record("probeOpenVpn", t)
                false
            }
            val attemptToken = openVpnRoute.sessionToken
            if (connected && !stale(generation)) {
                // Stability gate (v0.3.6: CONNECTED -> RECONNECTING
                // 2 s later, twice): require 3 s of continuous
                // CONNECTED before proof; a server that loops or
                // AUTH_FAILEDs on renegotiation is skipped fast
                // instead of burning proof retries.
                val stableDeadline = minOf(
                    deadline, System.currentTimeMillis() + 20_000,
                )
                while (!stale(generation) &&
                    System.currentTimeMillis() < stableDeadline
                ) {
                    if (openVpnRoute.authFailed ||
                        openVpnRoute.decryptFailed ||
                        openVpnRoute.tlsFailed ||
                        !openVpnRoute.isRunning
                    ) break
                    if (openVpnRoute.isConnected &&
                        System.currentTimeMillis() -
                        openVpnRoute.lastConnectedAtMs >= 1_000
                    ) break
                    Thread.sleep(100)
                }
                // HTTPS proof pinned to the VPN network
                // (TunnelProber.probeDirect): default
                // own-UID routing sent it around the TUN
                // (exit=IR, tunOut=0). Proof counts only
                // while CONNECTED, exit != IR for a foreign
                // server, and TUN byte counters move.
                dropPlaceholderBeforeProof("openvpn", generation)
                val statsBefore = openVpnRoute.stats()
                var probe = TunnelProber.probeDirect(
                    timeoutMs = 6_000, deadlineMs = deadline,
                    context = this,
                    // Ping cap: proof landed, median
                    // must not hold CONNECTED (ask
                    // mode keeps the full measure).
                    pingCapMs = if (sessionAskAfterTest) {
                        null
                    } else {
                        300L
                    },
                )
                var tries = 0
                fun proofValid(p: TunnelProbe): Boolean {
                    val after = openVpnRoute.stats()
                    // Counters reset per session; a stale "before"
                    // from the previous server made deltas negative
                    // (field log tunIn=-105591) — clamp at 0.
                    val moved = (((after?.tunBytesIn ?: 0) -
                        (statsBefore?.tunBytesIn ?: 0)).coerceAtLeast(0)) > 0 &&
                        (((after?.tunBytesOut ?: 0) -
                            (statsBefore?.tunBytesOut ?: 0))
                            .coerceAtLeast(0)) > 0
                    // Non-null exit required: never claim a foreign
                    // exit from the feed country alone (v0.3.8 audit).
                    return p.success && openVpnRoute.isConnected && moved &&
                        p.exitCountry != null &&
                        !ExitPolicy.isExcluded(p.exitCountry) &&
                        !(server.countryShort != "IR" &&
                            p.exitCountry.equals("IR", ignoreCase = true)) &&
                        !(candidate.foreignExit &&
                            p.exitCountry.equals("IR", ignoreCase = true)) &&
                        // Pinned VPN Gate country: exit
                        // must BE that country (v0.7.23),
                        // not merely non-IR.
                        (sessionVpnGateCountry == null ||
                            normalizeCountry(p.exitCountry) ==
                            normalizeCountry(
                                sessionVpnGateCountry,
                            ))
                }
                while (!proofValid(probe) && tries < 1 && !stale(generation) &&
                    openVpnRoute.isConnected &&
                    !openVpnRoute.decryptFailed && !openVpnRoute.authFailed &&
                    System.currentTimeMillis() < deadline
                ) {
                    // Sleep capped by the deadline too.
                    Thread.sleep(
                        minOf(
                            500L,
                            (deadline -
                                System.currentTimeMillis())
                                .coerceAtLeast(0),
                        ),
                    )
                    probe = TunnelProber.probeDirect(
                        timeoutMs = 6_000, deadlineMs = deadline,
                        context = this,
                        // Ping cap: proof landed, median
                        // must not hold CONNECTED (ask
                        // mode keeps the full measure).
                        pingCapMs = if (sessionAskAfterTest) {
                            null
                        } else {
                            300L
                        },
                    )
                    tries++
                }
                if (proofValid(probe)) {
                    lastOpenVpnHost = server.hostName
                    Prefs.recordVpnGateResult(
                        server.hostName, server.usesUdp, ok = true, ip = server.ip,
                    )
                    // Exit country from the tunnel trace; fall back to
                    // the server's country, never a stray IR reading.
                    val exit = probe.exitCountry
                    DiagLog.log(
                        "openvpn connected",
                        "host=${server.hostName} ping=${probe.latencyMs}ms exit=$exit",
                    )
                    if (!keepConnected) {
                        openVpnRoute.stopIfCurrent(
                            attemptToken, waitMs = 3_000,
                        )
                        // Probe TUN replaced the placeholder;
                        // re-arm it for the rest of the ladder.
                        if (blockingWasActive) {
                            establishBlockingTun(
                                "after openvpn probe", force = true,
                                generation = generation,
                            )
                        }
                    }
                    return ProbeResult(
                        candidate = candidate,
                        success = true,
                        latencyMs = probe.latencyMs,
                        pingMeasuredAtMs = probe.measuredAtMs,
                        pingSamples = probe.samples,
                        exitCountry = exit,
                        exitIp = probe.exitIp,
                        connectDurationMs = System.currentTimeMillis() - attemptStartedAt,
                    )
                }
                if (probe.success && candidate.foreignExit) {
                    lastExitFailureRes = if (
                        probe.exitCountry.equals("IR", ignoreCase = true)
                    ) {
                        R.string.probe_fail_exit_ir
                    } else if (probe.exitCountry == null) {
                        R.string.probe_fail_exit_unverified
                    } else {
                        lastExitFailureRes
                    }
                }
                val statsAfter = openVpnRoute.stats()
                DiagLog.log(
                    "openvpn connected but HTTPS proof failed",
                    "host=${server.hostName} exit=${probe.exitCountry} " +
                        "coreConnected=${openVpnRoute.isConnected} " +
                        "reconnects=${openVpnRoute.reconnectCount} " +
                        "tunIn=${((statsAfter?.tunBytesIn ?: 0) - (statsBefore?.tunBytesIn ?: 0)).coerceAtLeast(0)} " +
                        "tunOut=${((statsAfter?.tunBytesOut ?: 0) - (statsBefore?.tunBytesOut ?: 0)).coerceAtLeast(0)}",
                )
            }
            // AEAD connected, then DECRYPT_ERROR in stability/proof:
            // one classic-profile retry on the same host before
            // sinking it (audit D-9).
            if (connected && !classic && !openVpnRoute.usedClassicProfile && openVpnRoute.decryptFailed &&
                server.hostName !in classicRetried && !stale(generation) &&
                deadline - System.currentTimeMillis() >= MIN_ROUTE_BUDGET_MS
            ) {
                classicRetried += server.hostName
                DiagLog.log(
                    "openvpn classic profile retry after CONNECTED",
                    "host=${server.hostName}",
                )
                openVpnRoute.stopIfCurrent(
                    attemptToken, waitMs = 1_500,
                )
                attemptQueue.addFirst(server to true)
                continue
            }
            // DECRYPT_ERROR hosts sink like AUTH_FAILED (7 d): the
            // cipher mismatch will not heal by retrying (v0.4.1).
            val authFailed = openVpnRoute.authFailed ||
                openVpnRoute.decryptFailed
            if (authFailed) {
                DiagLog.log(
                    "openvpn auth/decrypt failed, skipping host",
                    "host=${server.hostName} udp=${server.usesUdp} " +
                        "decrypt=${openVpnRoute.decryptFailed}",
                )
            }
            if (stale(generation)) break
            Prefs.recordVpnGateResult(
                server.hostName, server.usesUdp, ok = false,
                authFailed = authFailed,
                // Silent/poll-timeout server: dead or filtered.
                // TLS cert failure: the presented cert will not
                // heal by retrying — sink like a dead host
                // (24 h), not the 7 d AUTH_FAILED sink.
                dead = openVpnRoute.pollTimedOut ||
                    openVpnRoute.tlsFailed,
                ip = server.ip,
            )
            openVpnRoute.stopIfCurrent(
                attemptToken, waitMs = 1_500,
            )
        }
        // Re-arm placeholder after a failed probe that
        // replaced it (v0.7.23).
        if (blockingWasActive) {
            establishBlockingTun(
                                "after openvpn probe failed", force = true,
                                generation = generation,
                            )
        }
        return ProbeResult(
            candidate, success = false,
            failureReasonRes = lastExitFailureRes
                ?: R.string.probe_fail_timeout,
            connectDurationMs = System.currentTimeMillis() - attemptStartedAt,
        )
    }


    /**
     * SSTP (VPN Gate) probe = real connect to the selected country's
     * servers over TLS/443 (failover to the next, bounded by
     * [budgetMs]), then HTTPS proof through the tunnel with byte
     * counters moving and a non-IR exit for a foreign server — same
     * proof bar as OpenVPN. Unless [keepConnected], the session is
     * stopped after measuring. IO dispatcher.
     */
    private fun probeSstp(
        candidate: Candidate,
        budgetMs: Long,
        keepConnected: Boolean,
        generation: Int = connectGeneration,
        excludeHost: String? = null,
    ): ProbeResult {
        val blockingWasActive = blockingActive
        val attemptStartedAt = System.currentTimeMillis()
        val deadline = attemptStartedAt + budgetMs
        DiagLog.log(
            "trying route ${candidate.id}",
            "budget=${budgetMs}ms country=${sessionVpnGateCountry ?: "any"} keep=$keepConnected",
        )
        var servers = VpnGateFeed.cached(this)
        if (servers.isEmpty()) {
            servers = try {
                VpnGateFeed.fetch(this)
            } catch (t: Throwable) {
                DiagLog.log("vpngate feed fetch failed", t.toString())
                emptyList()
            }
        } else if (VpnGateFeed.cacheAgeMs(this).let {
                it < 0 || it > VpnGateFeed.CACHE_STALE_MS
            }
        ) {
            // -1 = seed only: stale, refresh in background.
            Thread({
                try { VpnGateFeed.fetch(this) } catch (_: Throwable) {}
            }, "vpngate-refresh").apply { isDaemon = true }.start()
        }
        val countryCode = sessionVpnGateCountry
        val poolRaw = if (countryCode != null) {
            VpnGateFeed.countries(servers)
                .firstOrNull { it.countryShort.equals(countryCode, ignoreCase = true) }
                ?.servers ?: emptyList()
        } else {
            servers
        }
        // IR volunteers excluded unless IR explicitly
        // pinned (v0.7.26): explicit best-any connected
        // an IR server despite the foreign card text.
        val pool = if (!countryCode.equals("IR", true)) {
            poolRaw.filterNot {
                it.countryShort.equals("IR", ignoreCase = true)
            }
        } else {
            poolRaw
        }
        var lastExitFailureRes: Int? = null
        if (pool.isEmpty()) {
            DiagLog.log("sstp: no servers", "country=${countryCode ?: "any"} feed=${servers.size}")
            return ProbeResult(
                candidate, success = false,
                failureReasonRes = R.string.probe_fail_timeout,
                connectDurationMs = System.currentTimeMillis() - attemptStartedAt,
            )
        }
        // Shared ranking (proven first, dead/auth sinks, /24
        // diversification). SSTP has no UDP/TCP preference.
        val ranked = riskRankGatePool(
            rankedVpnGatePool(
                pool, excludeHost, lastSstpHost,
                preferTcp = false,
            ),
            candidate, deadline,
        )
        // Parallel reachability pre-check BEFORE any attempt
        // (v0.4.2 field log: 16/16 servers timed out/refused on
        // :443, 60 s burned). SoftEther multiplexes SSTP on every
        // listener, so candidate ports per server: 443, the
        // forwarded OpenVPN TCP port (if any), and 992 (SoftEther
        // default). Only reachable host:port pairs are attempted;
        // if none answer, fail in ~3 s instead of 60 s.
        val candidates = ranked.take(12)
        val portsByHost = candidates.associate { srv ->
            srv.hostName to listOfNotNull(
                SstpRoute.SSTP_PORT,
                srv.remotePort.takeIf { !srv.usesUdp && it > 0 },
                992,
            ).distinct()
        }
        val reachability = tcpReachablePorts(
            candidates.map { it to (portsByHost[it.hostName] ?: listOf(443)) },
        )
        val reachable = reachability.reachable
        DiagLog.log(
            "sstp reachability",
            "reachable=${reachable.size}/${candidates.size} " +
                reachable.entries.joinToString(",") { "${it.key}:${it.value}" },
        )
        candidates.filter {
            it.hostName in reachability.deadHosts
        }.forEach {
            Prefs.recordVpnGateResult(
                it.hostName, udp = false, ok = false,
                dead = true, ip = it.ip,
            )
        }
        if (reachable.isEmpty()) {
            return ProbeResult(
                candidate, success = false,
                failureReasonRes = R.string.probe_fail_timeout,
                connectDurationMs = System.currentTimeMillis() - attemptStartedAt,
            )
        }
        val attempts = candidates
            .filter { it.hostName in reachable }
            .take(OPENVPN_MAX_SERVERS)
        for ((index, server) in attempts.withIndex()) {
            if (stale(generation)) break
            val remaining = deadline - System.currentTimeMillis()
            if (remaining < MIN_ROUTE_BUDGET_MS) break
            val perServerMs = remaining.coerceIn(MIN_ROUTE_BUDGET_MS, SSTP_PER_SERVER_MS)
            val sstpPort = reachable[server.hostName] ?: SstpRoute.SSTP_PORT
            DiagLog.log(
                "sstp trying server",
                "host=${server.hostName} country=${server.countryShort} " +
                    "port=$sstpPort attempt=${index + 1}/${attempts.size} budget=${perServerMs}ms",
            )
            val connected = try {
                sstpRoute.connect(
                    server, perServerMs, sstpPort,
                    probeOnly = !keepConnected,
                    stillWanted = { !stale(generation) },
                )
            } catch (t: Throwable) {
                Log.e(TAG, "sstp connect threw", t)
                CrashLog.record("probeSstp", t)
                false
            }
            val attemptToken = sstpRoute.sessionToken
            if (connected && !stale(generation)) {
                dropPlaceholderBeforeProof("sstp", generation)
                val statsBefore = sstpRoute.stats()
                var probe = TunnelProber.probeDirect(
                    timeoutMs = 6_000, deadlineMs = deadline,
                    context = this,
                    // Ping cap: proof landed, median
                    // must not hold CONNECTED (ask
                    // mode keeps the full measure).
                    pingCapMs = if (sessionAskAfterTest) {
                        null
                    } else {
                        300L
                    },
                )
                var tries = 0
                fun proofValid(pr: TunnelProbe): Boolean {
                    val after = sstpRoute.stats()
                    val moved = (after.tunBytesIn - statsBefore.tunBytesIn) > 0 &&
                        (after.tunBytesOut - statsBefore.tunBytesOut) > 0
                    return pr.success && sstpRoute.isConnected && moved &&
                        pr.exitCountry != null &&
                        !ExitPolicy.isExcluded(pr.exitCountry) &&
                        !(server.countryShort != "IR" &&
                            pr.exitCountry.equals("IR", ignoreCase = true)) &&
                        !(candidate.foreignExit &&
                            pr.exitCountry.equals("IR", ignoreCase = true)) &&
                        (sessionVpnGateCountry == null ||
                            normalizeCountry(pr.exitCountry) ==
                            normalizeCountry(
                                sessionVpnGateCountry,
                            ))
                }
                while (!proofValid(probe) && tries < 1 && !stale(generation) &&
                    sstpRoute.isConnected &&
                    System.currentTimeMillis() < deadline
                ) {
                    // Sleep capped by the deadline too.
                    Thread.sleep(
                        minOf(
                            500L,
                            (deadline -
                                System.currentTimeMillis())
                                .coerceAtLeast(0),
                        ),
                    )
                    probe = TunnelProber.probeDirect(
                        timeoutMs = 6_000, deadlineMs = deadline,
                        context = this,
                        // Ping cap: proof landed, median
                        // must not hold CONNECTED (ask
                        // mode keeps the full measure).
                        pingCapMs = if (sessionAskAfterTest) {
                            null
                        } else {
                            300L
                        },
                    )
                    tries++
                }
                if (proofValid(probe)) {
                    lastSstpHost = server.hostName
                    Prefs.recordVpnGateResult(
                        server.hostName, false, ok = true, ip = server.ip,
                    )
                    DiagLog.log(
                        "sstp connected",
                        "host=${server.hostName} ping=${probe.latencyMs}ms exit=${probe.exitCountry}",
                    )
                    if (!keepConnected) {
                        sstpRoute.stopIfCurrentToken(attemptToken)
                        if (blockingWasActive) {
                            establishBlockingTun(
                                "after sstp probe", force = true,
                                generation = generation,
                            )
                        }
                    }
                    return ProbeResult(
                        candidate = candidate,
                        success = true,
                        latencyMs = probe.latencyMs,
                        pingMeasuredAtMs = probe.measuredAtMs,
                        pingSamples = probe.samples,
                        exitCountry = probe.exitCountry,
                        exitIp = probe.exitIp,
                        connectDurationMs = System.currentTimeMillis() - attemptStartedAt,
                    )
                }
                if (probe.success && candidate.foreignExit) {
                    lastExitFailureRes = if (
                        probe.exitCountry.equals("IR", ignoreCase = true)
                    ) {
                        R.string.probe_fail_exit_ir
                    } else if (probe.exitCountry == null) {
                        R.string.probe_fail_exit_unverified
                    } else {
                        lastExitFailureRes
                    }
                }
                val statsAfter = sstpRoute.stats()
                DiagLog.log(
                    "sstp connected but HTTPS proof failed",
                    "host=${server.hostName} exit=${probe.exitCountry} " +
                        "connected=${sstpRoute.isConnected} " +
                        "tunIn=${(statsAfter.tunBytesIn - statsBefore.tunBytesIn).coerceAtLeast(0)} " +
                        "tunOut=${(statsAfter.tunBytesOut - statsBefore.tunBytesOut).coerceAtLeast(0)}",
                )
            }
            if (stale(generation)) break
            DiagLog.log("sstp attempt result", "host=${server.hostName} lastEvent=${sstpRoute.lastEvent} auth=${sstpRoute.authFailed}")
            val sstpLocalFail = listOf("PROTECT_FAILED","TUN_","BUDGET_TOO_SMALL","CONNECT_BUSY","SUPERSEDED","CERT_EXPIRED").any { sstpRoute.lastEvent.startsWith(it) }
            if (!sstpLocalFail) Prefs.recordVpnGateResult(
                server.hostName, false, ok = false,
                authFailed = sstpRoute.authFailed,
                dead = !sstpRoute.authFailed,
                ip = server.ip,
            )
            sstpRoute.stopIfCurrentToken(attemptToken)
        }
        if (blockingWasActive) {
            establishBlockingTun(
                                "after sstp probe failed", force = true,
                                generation = generation,
                            )
        }
        return ProbeResult(
            candidate, success = false,
            failureReasonRes = lastExitFailureRes
                ?: R.string.probe_fail_timeout,
            connectDurationMs = System.currentTimeMillis() - attemptStartedAt,
        )
    }

    /**
     * SoftEther (VPN Gate) probe = real connect to the selected
     * country's servers (failover to the next, bounded by
     * [budgetMs]), then HTTPS proof through the tunnel with byte
     * counters moving and a non-IR exit for a foreign server —
     * same proof bar as OpenVPN/SSTP. Unless [keepConnected],
     * the session is stopped after measuring. IO dispatcher.
     */
    private fun probeSoftEther(
        candidate: Candidate,
        budgetMs: Long,
        keepConnected: Boolean,
        generation: Int = connectGeneration,
        excludeHost: String? = null,
    ): ProbeResult {
        val blockingWasActive = blockingActive
        val attemptStartedAt = System.currentTimeMillis()
        val deadline = attemptStartedAt + budgetMs
        DiagLog.log(
            "trying route ${candidate.id}",
            "budget=${budgetMs}ms " +
                "country=${sessionVpnGateCountry ?: "any"} " +
                "keep=$keepConnected",
        )
        var servers = VpnGateFeed.cached(this)
        if (servers.isEmpty()) {
            servers = try {
                VpnGateFeed.fetch(this)
            } catch (t: Throwable) {
                DiagLog.log("vpngate feed fetch failed", t.toString())
                emptyList()
            }
        } else if (VpnGateFeed.cacheAgeMs(this).let {
                it < 0 || it > VpnGateFeed.CACHE_STALE_MS
            }
        ) {
            Thread({
                try { VpnGateFeed.fetch(this) } catch (_: Throwable) {}
            }, "vpngate-refresh").apply { isDaemon = true }.start()
        }
        val countryCode = sessionVpnGateCountry
        val poolRaw = if (countryCode != null) {
            VpnGateFeed.countries(servers)
                .firstOrNull {
                    it.countryShort.equals(
                        countryCode, ignoreCase = true,
                    )
                }
                ?.servers ?: emptyList()
        } else {
            servers
        }
        // IR volunteers excluded unless IR explicitly
        // pinned (v0.7.26): explicit best-any connected
        // an IR server despite the foreign card text.
        val pool = if (!countryCode.equals("IR", true)) {
            poolRaw.filterNot {
                it.countryShort.equals("IR", ignoreCase = true)
            }
        } else {
            poolRaw
        }
        var lastExitFailureRes: Int? = null
        if (pool.isEmpty()) {
            DiagLog.log(
                "softether: no servers",
                "country=${countryCode ?: "any"} " +
                    "feed=${servers.size}",
            )
            return ProbeResult(
                candidate, success = false,
                failureReasonRes = R.string.probe_fail_timeout,
                connectDurationMs =
                    System.currentTimeMillis() - attemptStartedAt,
            )
        }
        val ranked = riskRankGatePool(
            rankedVpnGatePool(
                pool, excludeHost, lastSoftEtherHost,
                preferTcp = false,
            ),
            candidate, deadline,
        )
        // Reachability pre-check before any attempt. Port order
        // matters: the forwarded OpenVPN TCP port is the proven
        // SoftEther listener on NAT volunteers, so it goes
        // first, then the SoftEther defaults 443/992. A plain
        // TCP accept on 443 does not prove TLS there.
        val candidates = ranked.take(12)
        val portsByHost = candidates.associate { srv ->
            srv.hostName to listOfNotNull(
                srv.remotePort.takeIf { !srv.usesUdp && it > 0 },
                SoftEtherRoute.SOFTETHER_PORT,
                992,
            ).distinct()
        }
        val reachability = tcpReachablePorts(
            candidates.map {
                it to (portsByHost[it.hostName] ?: listOf(443))
            },
        )
        val reachable = reachability.reachable
        DiagLog.log(
            "softether reachability",
            "reachable=${reachable.size}/${candidates.size} " +
                reachable.entries.joinToString(",") {
                    "${it.key}:${it.value}"
                },
        )
        candidates.filter {
            it.hostName in reachability.deadHosts
        }.forEach {
            Prefs.recordVpnGateResult(
                it.hostName, udp = false, ok = false,
                dead = true, ip = it.ip,
            )
        }
        if (reachable.isEmpty()) {
            return ProbeResult(
                candidate, success = false,
                failureReasonRes = R.string.probe_fail_timeout,
                connectDurationMs =
                    System.currentTimeMillis() - attemptStartedAt,
            )
        }
        val attempts = candidates
            .filter { it.hostName in reachable }
            .take(OPENVPN_MAX_SERVERS)
        for ((index, server) in attempts.withIndex()) {
            if (stale(generation)) break
            val remaining = deadline - System.currentTimeMillis()
            if (remaining < MIN_ROUTE_BUDGET_MS) break
            val perServerMs = remaining.coerceIn(
                MIN_ROUTE_BUDGET_MS, SOFTETHER_PER_SERVER_MS,
            )
            val port = reachable[server.hostName]
                ?: SoftEtherRoute.SOFTETHER_PORT
            DiagLog.log(
                "softether trying server",
                "host=${server.hostName} " +
                    "country=${server.countryShort} port=$port " +
                    "attempt=${index + 1}/${attempts.size} " +
                    "budget=${perServerMs}ms",
            )
            val connected = try {
                softEtherRoute.connect(
                    server, perServerMs, port,
                    probeOnly = !keepConnected,
                    stillWanted = { !stale(generation) },
                )
            } catch (t: Throwable) {
                Log.e(TAG, "softether connect threw", t)
                CrashLog.record("probeSoftEther", t)
                false
            }
            val attemptToken = softEtherRoute.sessionToken
            if (connected && !stale(generation)) {
                dropPlaceholderBeforeProof("softether", generation)
                val statsBefore = softEtherRoute.stats()
                var probe = TunnelProber.probeDirect(
                    timeoutMs = 6_000, deadlineMs = deadline,
                    context = this,
                    // Ping cap: proof landed, median
                    // must not hold CONNECTED (ask
                    // mode keeps the full measure).
                    pingCapMs = if (sessionAskAfterTest) {
                        null
                    } else {
                        300L
                    },
                )
                var tries = 0
                fun proofValid(pr: TunnelProbe): Boolean {
                    val after = softEtherRoute.stats()
                    val moved =
                        (after.tunBytesIn -
                            statsBefore.tunBytesIn) > 0 &&
                            (after.tunBytesOut -
                                statsBefore.tunBytesOut) > 0
                    return pr.success &&
                        softEtherRoute.isConnected && moved &&
                        pr.exitCountry != null &&
                        !ExitPolicy.isExcluded(pr.exitCountry) &&
                        !(server.countryShort != "IR" &&
                            pr.exitCountry.equals(
                                "IR", ignoreCase = true,
                            )) &&
                        !(candidate.foreignExit &&
                            pr.exitCountry.equals(
                                "IR", ignoreCase = true,
                            )) &&
                        (sessionVpnGateCountry == null ||
                            normalizeCountry(pr.exitCountry) ==
                            normalizeCountry(
                                sessionVpnGateCountry,
                            ))
                }
                while (!proofValid(probe) && tries < 1 &&
                    !stale(generation) &&
                    softEtherRoute.isConnected &&
                    System.currentTimeMillis() < deadline
                ) {
                    Thread.sleep(
                        minOf(
                            500L,
                            (deadline -
                                System.currentTimeMillis())
                                .coerceAtLeast(0),
                        ),
                    )
                    probe = TunnelProber.probeDirect(
                        timeoutMs = 6_000, deadlineMs = deadline,
                        context = this,
                        // Ping cap: proof landed, median
                        // must not hold CONNECTED (ask
                        // mode keeps the full measure).
                        pingCapMs = if (sessionAskAfterTest) {
                            null
                        } else {
                            300L
                        },
                    )
                    tries++
                }
                if (proofValid(probe)) {
                    lastSoftEtherHost = server.hostName
                    Prefs.recordVpnGateResult(
                        server.hostName, false, ok = true,
                        ip = server.ip,
                    )
                    DiagLog.log(
                        "softether connected",
                        "host=${server.hostName} " +
                            "ping=${probe.latencyMs}ms " +
                            "exit=${probe.exitCountry}",
                    )
                    if (!keepConnected) {
                        softEtherRoute.stopIfCurrentToken(attemptToken)
                        if (blockingWasActive) {
                            establishBlockingTun(
                                "after softether probe",
                                force = true,
                                generation = generation,
                            )
                        }
                    }
                    return ProbeResult(
                        candidate = candidate,
                        success = true,
                        latencyMs = probe.latencyMs,
                        pingMeasuredAtMs = probe.measuredAtMs,
                        pingSamples = probe.samples,
                        exitCountry = probe.exitCountry,
                        exitIp = probe.exitIp,
                        connectDurationMs =
                            System.currentTimeMillis() -
                                attemptStartedAt,
                    )
                }
                if (probe.success && candidate.foreignExit) {
                    lastExitFailureRes = if (
                        probe.exitCountry.equals(
                            "IR", ignoreCase = true,
                        )
                    ) {
                        R.string.probe_fail_exit_ir
                    } else if (probe.exitCountry == null) {
                        R.string.probe_fail_exit_unverified
                    } else {
                        lastExitFailureRes
                    }
                }
                val statsAfter = softEtherRoute.stats()
                DiagLog.log(
                    "softether connected but HTTPS proof failed",
                    "host=${server.hostName} " +
                        "exit=${probe.exitCountry} " +
                        "connected=${softEtherRoute.isConnected} " +
                        "tunIn=${(statsAfter.tunBytesIn -
                            statsBefore.tunBytesIn)
                            .coerceAtLeast(0)} " +
                        "tunOut=${(statsAfter.tunBytesOut -
                            statsBefore.tunBytesOut)
                            .coerceAtLeast(0)}",
                )
            }
            if (stale(generation)) break
            DiagLog.log("softether attempt result", "host=${server.hostName} lastEvent=${softEtherRoute.lastEvent} auth=${softEtherRoute.authFailed}")
            val seLocalFail = listOf("PROTECT_FAILED","TUN_","BUDGET_TOO_SMALL","CONNECT_BUSY","SUPERSEDED","CERT_EXPIRED").any { softEtherRoute.lastEvent.startsWith(it) }
            if (!seLocalFail) Prefs.recordVpnGateResult(
                server.hostName, false, ok = false,
                authFailed = softEtherRoute.authFailed,
                dead = !softEtherRoute.authFailed,
                ip = server.ip,
            )
            softEtherRoute.stopIfCurrentToken(attemptToken)
        }
        if (blockingWasActive) {
            establishBlockingTun(
                "after softether probe failed",
                force = true, generation = generation,
            )
        }
        return ProbeResult(
            candidate, success = false,
            failureReasonRes = lastExitFailureRes
                ?: R.string.probe_fail_timeout,
            connectDurationMs =
                System.currentTimeMillis() - attemptStartedAt,
        )
    }

    /**
     * Tor probe = bridge fetch (cached) + PT + bootstrap + HTTPS proof
     * through Tor SOCKS, bounded by [budgetMs]. On success Tor stays
     * running (no TUN yet) until the winner is known. IO dispatcher.
     */
    private suspend fun probeTor(candidate: Candidate, budgetMs: Long, generation: Int = connectGeneration): ProbeResult {
        val attemptStartedAt = System.currentTimeMillis()
        DiagLog.log(
            "trying route ${candidate.id}",
            "budget=${budgetMs}ms exit=${sessionTorExitCountry ?: "auto"}",
        )
        if (stale(generation)) {
            return ProbeResult(
                candidate, success = false,
                failureReasonRes = R.string.probe_fail_timeout,
                connectDurationMs = 0,
            )
        }
        // MSN-GUARD combined-core lesson (v1.0.10):
        // explicit Tor only — direct bridges first
        // (phone-proven, fastest), and if they fail,
        // Tor over the MASQUE/WARP hop. Never in the
        // parallel Auto/location race: MASQUE already
        // races there on the same Aether core/port, and
        // a second owner would fight it. Reserve the
        // fallback window up front so direct attempts
        // cannot eat it all.
        val explicitTor = sessionLocationId == "tor"
        val torDeadlineMs = attemptStartedAt + budgetMs
        val directBudgetMs = if (explicitTor && budgetMs >= 90_000) {
            budgetMs - TOR_OVER_WARP_RESERVE_MS
        } else {
            budgetMs
        }
        torOverWarp = false
        var probe = torEngine.connect(
            exitCountryCode = sessionTorExitCountry,
            budgetMs = directBudgetMs,
            cancelled = cancelledFor(generation),
        ) { stageRes, pct ->
            // A superseded Tor bootstrap must not paint
            // its stage/percent over the successor session.
            if (stale(generation)) return@connect
            VpnState.updateInfo {
                it.copy(
                    stage = when (stageRes) {
                        R.string.stage_tor_bridges -> ConnectStage.TOR_BRIDGES
                        R.string.stage_tor_starting -> ConnectStage.TOR_STARTING
                        else -> ConnectStage.TOR_BOOTSTRAP
                    },
                    attemptMethodRes = candidate.plainNameRes,
                    torBootstrapPct = pct,
                )
            }
        }
        if (!probe.success && explicitTor && !stale(generation) &&
            torDeadlineMs - System.currentTimeMillis() >= 35_000
        ) {
            DiagLog.log(
                "tor direct failed, trying tor over warp",
                "remainingMs=${torDeadlineMs - System.currentTimeMillis()}",
            )
            val hop = startChainFirstHop(generation, torDeadlineMs)
            if (hop != null && !stale(generation)) {
                val torBudgetMs =
                    torDeadlineMs - System.currentTimeMillis()
                if (torBudgetMs >= 25_000) {
                    torOverWarp = true
                    probe = torEngine.connect(
                        exitCountryCode = sessionTorExitCountry,
                        budgetMs = torBudgetMs,
                        cancelled = cancelledFor(generation),
                        progress = { stageRes, pct ->
                            if (!stale(generation)) {
                                VpnState.updateInfo {
                                    it.copy(
                                        stage = when (stageRes) {
                                            R.string.stage_tor_bridges ->
                                                ConnectStage.TOR_BRIDGES
                                            R.string.stage_tor_starting ->
                                                ConnectStage.TOR_STARTING
                                            else ->
                                                ConnectStage.TOR_BOOTSTRAP
                                        },
                                        attemptMethodRes =
                                            candidate.plainNameRes,
                                        torBootstrapPct = pct,
                                    )
                                }
                            }
                        },
                        upstreamSocksPort = Config.AETHER_SOCKS_PORT,
                    )
                    if (!probe.success) {
                        torOverWarp = false
                        stopRoute(hop)
                    }
                } else {
                    stopRoute(hop)
                }
            }
        }
        // Foreign/Auto Tor must prove a non-IR exit (v0.6.3);
        // explicit Tor copies carry foreignExit=false.
        val torExitOk = !ExitPolicy.isExcluded(probe.exitCountry) &&
            (!candidate.foreignExit ||
            (probe.exitCountry != null &&
                !probe.exitCountry.equals("IR", ignoreCase = true)))
        val provenNow = probe.success && torExitOk &&
            torEngine.isAlive && !stale(generation)
        if (!stale(generation)) torProven = provenNow
        return if (provenNow) {
            ProbeResult(
                candidate = candidate,
                success = true,
                latencyMs = probe.latencyMs,
                pingMeasuredAtMs = probe.measuredAtMs,
                pingSamples = probe.samples,
                exitCountry = probe.exitCountry,
                exitIp = probe.exitIp,
                connectDurationMs = System.currentTimeMillis() - attemptStartedAt,
            )
        } else {
            ProbeResult(
                candidate, success = false,
                failureReasonRes = when {
                    probe.success && candidate.foreignExit &&
                        probe.exitCountry.equals("IR", ignoreCase = true) ->
                        R.string.probe_fail_exit_ir
                    probe.success && candidate.foreignExit &&
                        probe.exitCountry == null ->
                        R.string.probe_fail_exit_unverified
                    torEngine.corePresent() -> R.string.probe_fail_timeout
                    else -> R.string.probe_fail_core
                },
                connectDurationMs = System.currentTimeMillis() - attemptStartedAt,
            )
        }
    }

    /** Capture the exact core identity tokens a probe
     *  left running, while its generation is still
     *  current. Cleanup then stops only those cores; a
     *  successor started by an instant switch is never
     *  captured. Stale at capture = tokens stay null and
     *  teardown's own token stops own the old core. */
    private fun captureCoreTokens(
        result: ProbeResult, generation: Int,
    ): ProbeResult {
        if (stale(generation)) return result
        val kind = result.candidate.kind
        return result.copy(
            aetherToken = if (
                kind.isAether ||
                kind == CandidateKind.XRAY_CHAIN ||
                (kind == CandidateKind.TOR && torOverWarp)
            ) {
                aether.processToken
            } else {
                result.aetherToken
            },
            amneziaToken = if (
                kind.isAmneziaCore ||
                (kind == CandidateKind.TOR && torOverWarp)
            ) {
                amneziaWg.processToken
            } else {
                result.amneziaToken
            },
            xrayToken = if (kind.isXrayConfig) {
                xrayProcess.sessionToken
            } else {
                result.xrayToken
            },
            routeToken = when {
                kind == CandidateKind.TOR ->
                    torEngine.sessionToken
                kind.isOpenVpn -> openVpnRoute.sessionToken
                kind == CandidateKind.SSTP_VPNGATE ->
                    sstpRoute.sessionToken
                kind == CandidateKind.SOFTETHER_VPNGATE ->
                    softEtherRoute.sessionToken
                else -> result.routeToken
            },
        )
    }

    /** Stop the exact core(s) [result]'s probe started,
     *  async in parallel. Never blocks the ladder/switch
     *  on a stop wait: a successor/next candidate that
     *  needs the same port queues inside that core's
     *  synchronized start, and token guards keep every
     *  other core untouched. */
    private fun stopRoute(result: ProbeResult) {
        val kind = result.candidate.kind
        val stops = mutableListOf<() -> Unit>()
        when {
            kind.isOpenVpn -> result.routeToken?.let { token ->
                stops += {
                    openVpnRoute.stopIfCurrent(
                        token, waitMs = 3_000,
                    )
                }
            }
            kind == CandidateKind.SSTP_VPNGATE ->
                result.routeToken?.let { token ->
                    stops += {
                        sstpRoute.stopIfCurrentToken(token)
                    }
                }
            kind == CandidateKind.SOFTETHER_VPNGATE ->
                result.routeToken?.let { token ->
                    stops += {
                        softEtherRoute.stopIfCurrentToken(token)
                    }
                }
            kind == CandidateKind.TOR -> {
                result.routeToken?.let { token ->
                    stops += {
                        torEngine.stopIfCurrent(token)
                        if (torEngine.sessionToken == token) {
                            torProven = false
                            torOverWarp = false
                        }
                    }
                }
                // Tor-over-WARP hop dies with Tor.
                result.aetherToken?.let { token ->
                    stops += { aether.stopIfProcess(token) }
                }
                result.amneziaToken?.let { token ->
                    stops += { amneziaWg.stopIfProcess(token) }
                }
            }
            kind.isXrayConfig -> {
                result.xrayToken?.let { token ->
                    stops += { xrayProcess.stopIfCurrent(token) }
                }
                if (kind == CandidateKind.XRAY_CHAIN) {
                    result.aetherToken?.let { token ->
                        stops += { aether.stopIfProcess(token) }
                    }
                }
            }
            kind.isAmneziaCore -> result.amneziaToken?.let { token ->
                stops += { amneziaWg.stopIfProcess(token) }
            }
            else -> result.aetherToken?.let { token ->
                stops += { aether.stopIfProcess(token) }
            }
        }
        runParallelStops(stops)
    }

    /**
     * Stop every route except [winner] (null = stop all),
     * async in parallel. Tokens/identities are captured
     * synchronously at entry while [generation] is
     * current; the stops themselves never block the
     * winner TUN / next probe / switch, and a successor
     * core started meanwhile is never captured. Stale
     * at entry = teardown already owns every core.
     */
    private fun stopRoutesExcept(winner: Candidate?, generation: Int) {
        if (stale(generation)) return
        val aetherToken = aether.processToken
        val amneziaToken = amneziaWg.processToken
        val torToken = torEngine.sessionToken
        val openVpnToken = openVpnRoute.sessionToken
        val sstpToken = sstpRoute.sessionToken
        val softEtherToken = softEtherRoute.sessionToken
        val xrayToken = xrayProcess.sessionToken
        val stops = mutableListOf<() -> Unit>()
        val torWinnerOverWarp =
            winner?.kind == CandidateKind.TOR && torOverWarp
        if (winner?.kind?.isAether != true &&
            winner?.kind != CandidateKind.XRAY_CHAIN &&
            !torWinnerOverWarp
        ) {
            stops += { aether.stopIfProcess(aetherToken) }
        }
        if (winner?.kind?.isAmneziaCore != true &&
            !torWinnerOverWarp
        ) {
            stops += { amneziaWg.stopIfProcess(amneziaToken) }
        }
        if (winner?.kind != CandidateKind.TOR) {
            stops += {
                torEngine.stopIfCurrent(torToken)
                if (torEngine.sessionToken == torToken) {
                    torProven = false
                    torOverWarp = false
                }
            }
        }
        if (winner?.kind?.isOpenVpn != true) {
            stops += {
                openVpnRoute.stopIfCurrent(
                    openVpnToken, waitMs = 3_000,
                )
            }
        }
        if (winner?.kind != CandidateKind.SSTP_VPNGATE) {
            stops += { sstpRoute.stopIfCurrentToken(sstpToken) }
        }
        if (winner?.kind != CandidateKind.SOFTETHER_VPNGATE) {
            stops += {
                softEtherRoute.stopIfCurrentToken(softEtherToken)
            }
        }
        if (winner?.kind?.isXrayConfig != true) {
            stops += { xrayProcess.stopIfCurrent(xrayToken) }
        }
        runParallelStops(stops)
    }

    /**
     * Kill-switch placeholder TUN (v0.7.13 phase 1):
     * during reconnect/switch of a full-tunnel session,
     * all traffic enters a blocking forwarder (TCP RST,
     * DNS SERVFAIL, UDP ICMP unreachable) instead of
     * leaking direct. Own package disallowed so cores/
     * probes still work; session DNS snapshot; no Iran
     * bypass. Never for DNS-only sessions; ByeDPI
     * predecessors included since PART B.
     * Returns true when blocking is up.
     */
    private fun establishBlockingTun(
        reason: String, force: Boolean = false,
        generation: Int = connectGeneration,
    ): Boolean = synchronized(blockingLock) {
        // A superseded probe/reconnect must not replace
        // the successor TUN with a placeholder.
        if (generation != connectGeneration) {
            false
        } else {
            establishBlockingTunLocked(reason, force)
        }
    }

    private fun establishBlockingTunLocked(
        reason: String, force: Boolean = false,
    ): Boolean {
        if (!sessionKillSwitch) {
            // Toggled off mid-gap: drop the placeholder
            // instead of blocking until the winner lands.
            if (blockingActive) stopBlockingTun()
            return false
        }
        if (blockingActive && !force &&
            blockingForwarder?.isReaderAlive() == true
        ) {
            return true
        }
        if (blockingActive) {
            // Stale placeholder (cores audit PART A): a
            // probe route (OpenVPN/SSTP/SoftEther/VPNBook)
            // established its own TUN, replacing the
            // placeholder interface; blockingActive stayed
            // true, so every re-arm was a no-op and traffic
            // went direct for the rest of the ladder while
            // the UI claimed kill-switch blocking. Drop the
            // dead placeholder and establish a fresh one.
            DiagLog.log(
                "kill-switch placeholder stale, re-arming",
                reason,
            )
            stopBlockingTun()
        }
        if (VpnState.info.value.dnsOnly) {
            return false
        }
        return try {
            val svc = dnsService()
            val builder = Builder()
                .setSession(getString(R.string.app_name))
                .setMtu(TUN_MTU)
                .addAddress(TUN_ADDRESS, 32)
                .addRoute("0.0.0.0", 0)
                .addAddress(TUN_ADDRESS_V6, 128)
                .addRoute("::", 0)
                .addDnsServer(svc.primary)
                .addDnsServer(svc.secondary)
                .setBlocking(true)
            // Mirror the session split: apps that go
            // direct when connected must not be blocked
            // by the placeholder during the gap either.
            if (!SplitTunnel.apply(
                    builder, packageName,
                    ownRidesTunnel = false, route = "blocking",
                )
            ) {
                return false
            }
            if (Build.VERSION.SDK_INT >=
                Build.VERSION_CODES.Q
            ) {
                builder.setMetered(false)
            }
            val fd = builder.establish() ?: run {
                // Never silent fail-open (v0.7.32).
                DiagLog.log(
                    "kill-switch placeholder failed",
                    "$reason establish null",
                )
                VpnState.updateInfo {
                    it.copy(
                        noticeRes =
                            R.string.notice_reconnect_unprotected,
                    )
                }
                return false
            }
            blockingTunFd = fd
            blockingForwarder = Tun2Socks(
                fd, "127.0.0.1", 0,
                blockingOnly = true,
                dnsResolverIp = svc.primary,
            ).also { it.start() }
            blockingActive = true
            DiagLog.log("kill-switch blocking TUN up", reason)
            VpnState.updateInfo {
                it.copy(
                    noticeRes =
                        R.string.notice_kill_switch_blocking,
                )
            }
            true
        } catch (t: Throwable) {
            DiagLog.log(
                "kill-switch placeholder failed",
                "$reason $t",
            )
            VpnState.updateInfo {
                it.copy(
                    noticeRes =
                        R.string.notice_reconnect_unprotected,
                )
            }
            false
        }
    }

    /** Winner handover: drop the placeholder just before
     *  the real TUN establishes (retarget). */
    private fun stopBlockingTun() {
        synchronized(blockingLock) {
            if (!blockingActive && blockingTunFd == null) {
                return
            }
            blockingActive = false
            try {
                blockingForwarder?.stop()
            } catch (_: Throwable) {
            }
            blockingForwarder = null
            try { blockingTunFd?.close() } catch (_: Throwable) {}
            blockingTunFd = null
            // The blocking notice must not outlive the
            // placeholder (winner/failover paths overwrite
            // it, but a plain disarm left it claiming
            // traffic was still blocked).
            VpnState.updateInfo {
                if (it.noticeRes ==
                    R.string.notice_kill_switch_blocking
                ) {
                    it.copy(noticeRes = null)
                } else {
                    it
                }
            }
            DiagLog.log("kill-switch blocking TUN down")
        }
    }

    /**
     * Route TUN is up (OpenVPN/SSTP/SoftEther/VPNBook):
     * drop the kill-switch placeholder BEFORE the HTTPS
     * proof. The placeholder disallows our own package;
     * leaving its fd/forwarder open across the handover
     * left the proof's own-UID routing ambiguous on the
     * phone (CONNECTED, proof exit=IR, tunOut=0 on all
     * four routes) while blockingActive stayed true and
     * every re-arm was a stale no-op. The route TUN
     * already deactivated the placeholder interface at
     * establish(), and a probeOnly TUN never covered
     * other apps anyway, so closing the placeholder here
     * opens no new leak; callers captured
     * blockingWasActive and re-arm after the probe.
     * Proof itself is pinned to the VPN network (see
     * TunnelProber.probeDirect).
     */
    private fun dropPlaceholderBeforeProof(
        route: String, generation: Int,
    ) {
        if (generation != connectGeneration) return
        if (blockingActive) {
            DiagLog.log(
                "placeholder dropped before proof", route,
            )
            stopBlockingTun()
        }
    }

    /**
     * Route log (code 124): one plain path line per
     * established connection in the diagnostic/UI log,
     * e.g. "Phone -> MASQUE -> config -> exit DE".
     * Method/path + exit country ONLY — never a visited
     * domain, never history. Iran geo direct traffic is
     * noted as a rule, not per destination.
     */
    /**
     * SNI that actually connected (code 130, Farham:
     * «بزار تو لاگ نشون بده کدوم اس ان ای وصل شده،
     * کدوم روش http2, http3 یا هر چی»). Only the two
     * proven names are ever logged, and only for
     * MASQUE-family routes (h3/h2/mim/gool), the
     * chain's MASQUE hop, and Tor-over-WARP.
     */
    private fun connectedSni(candidate: Candidate?): String? {
        // gool_classic is WG-in-WG (no SNI) and an
        // Auto chain/Tor hop may ride WireGuard: only
        // claim an SNI when the live Aether start
        // really was MASQUE (audit code 130).
        val masqueHop = when (candidate?.kind) {
            CandidateKind.MASQUE_H3,
            CandidateKind.MASQUE_H2,
            CandidateKind.MIM_FOREIGN -> true
            CandidateKind.GOOL_FOREIGN ->
                candidate.id != "gool_classic" &&
                    aether.lastStartWasMasque
            CandidateKind.XRAY_CHAIN ->
                aether.lastStartWasMasque
            CandidateKind.TOR ->
                torOverWarp && aether.lastStartWasMasque
            else -> false
        }
        if (!masqueHop) return null
        return aether.lastMasqueSni?.lowercase()
            ?.takeIf { it == "grok.com" || it == "chatgpt.com" }
    }

    /** Unmeasured ping sentinel never prints raw. */
    private fun pingLabel(latencyMs: Long): String =
        if (latencyMs in 0..60_000) "ping=${latencyMs}ms"
        else "ping=unmeasured"

    /** One plain connected line: method + SNI + exit. */
    private fun connectedDetail(
        candidate: Candidate?,
        exitCountry: String?,
        extra: String = "",
    ): String = buildString {
        append("method=")
        append(candidate?.id ?: "unknown")
        connectedSni(candidate)?.let { append(" sni=$it") }
        exitCountry?.uppercase()
            ?.takeIf { it.matches(Regex("[A-Z]{2}")) }
            ?.let { append(" exit=$it") }
        if (extra.isNotBlank()) append(" $extra")
    }

    private fun logRoutePath(
        candidate: Candidate?,
        exitCountry: String?,
        byedpi: Boolean = false,
        dnsOnly: Boolean = false,
    ) {
        val hops = when {
            dnsOnly -> listOf("Phone", "DNS-only")
            byedpi -> listOf("Phone", "ByeDPI (direct)")
            candidate == null -> listOf("Phone", "tunnel")
            else -> when (candidate.kind) {
                CandidateKind.MASQUE_H3 ->
                    listOf("Phone", "MASQUE h3 (WARP)")
                CandidateKind.MASQUE_H2 ->
                    listOf("Phone", "MASQUE h2 (WARP)")
                CandidateKind.WIREGUARD ->
                    listOf("Phone", "WireGuard (WARP)")
                CandidateKind.AMNEZIAWG ->
                    listOf("Phone", "AmneziaWG (WARP)")
                CandidateKind.WARP_SCAN ->
                    listOf("Phone", "WARP scan")
                CandidateKind.WARP_IN_WARP -> listOf(
                    "Phone", "WARP", "WARP (nested)",
                )
                CandidateKind.GOOL_FOREIGN,
                CandidateKind.MIM_FOREIGN -> listOf(
                    "Phone",
                    if (candidate.id == "gool_classic") {
                        "WireGuard (WARP)"
                    } else {
                        "MASQUE (WARP)"
                    },
                    "foreign hop",
                )
                CandidateKind.XRAY_CHAIN -> listOf(
                    "Phone",
                    if (aether.lastStartWasMasque) {
                        "MASQUE (WARP)"
                    } else {
                        "WireGuard (WARP)"
                    },
                    "config",
                )
                CandidateKind.XRAY_CONFIG ->
                    listOf("Phone", "config")
                CandidateKind.OUTLINE_VPNBOOK ->
                    listOf("Phone", "VPNBook Outline")
                CandidateKind.WG_VPNBOOK ->
                    listOf("Phone", "VPNBook WireGuard")
                CandidateKind.OPENVPN_VPNBOOK ->
                    listOf("Phone", "VPNBook OpenVPN")
                CandidateKind.OPENVPN_VPNGATE ->
                    listOf("Phone", "VPN Gate OpenVPN")
                CandidateKind.SSTP_VPNGATE ->
                    listOf("Phone", "VPN Gate SSTP")
                CandidateKind.SOFTETHER_VPNGATE ->
                    listOf("Phone", "VPN Gate SoftEther")
                CandidateKind.TOR ->
                    if (torOverWarp) {
                        listOf(
                            "Phone",
                            if (aether.lastStartWasMasque) {
                                "MASQUE (WARP)"
                            } else {
                                "WireGuard (WARP)"
                            },
                            "Tor",
                        )
                    } else {
                        listOf("Phone", "Tor")
                    }
            }
        }
        val exit = exitCountry?.uppercase()
            ?.takeIf { it.matches(Regex("[A-Z]{2}")) }
        val routeTunKind = candidate?.kind in setOf(
            CandidateKind.OPENVPN_VPNGATE,
            CandidateKind.OPENVPN_VPNBOOK,
            CandidateKind.SSTP_VPNGATE,
            CandidateKind.SOFTETHER_VPNGATE,
            CandidateKind.TOR,
        )
        val geo = if (sessionSmartRouting &&
            sessionIranBypassAllowed && !dnsOnly && !byedpi &&
            !routeTunKind
        ) {
            " + Iran direct (geo rules)"
        } else {
            ""
        }
        DiagLog.log(
            "route",
            hops.joinToString(" -> ") +
                (exit?.let { " -> exit $it" } ?: "") +
                (connectedSni(candidate)
                    ?.let { " sni=$it" } ?: "") + geo,
        )
    }

    private fun establishTun(
        proxyPort: Int = Config.AETHER_SOCKS_PORT,
        generation: Int = connectGeneration,
        // Iran geo bypass (code 124): all Tun2Socks
        // routes pass true (see sessionIranBypassAllowed);
        // the smart-routing toggle is the user gate.
        iranBypassAllowed: Boolean = false,
    ): Boolean = synchronized(blockingLock) {
      if (generation != connectGeneration) {
        // Superseded winner: never replace the switch
        // placeholder / successor TUN.
        return@synchronized false
      }
      try {
        sessionIranBypassAllowed = iranBypassAllowed
        val builder = Builder()
            .setSession(getString(R.string.app_name))
            .setMtu(TUN_MTU)
            .addAddress(TUN_ADDRESS, 32)
            .addRoute("0.0.0.0", 0)
            // IPv6 into the TUN only to reject it fast (RST/unreachable
            // in Tun2Socks): without this, apps try IPv6 outside the
            // VPN first and hang or leak on IPv6 mobile networks.
            .addAddress(TUN_ADDRESS_V6, 128)
            .addRoute("::", 0)
            .addDnsServer(dnsService().primary)
            .addDnsServer(dnsService().secondary)
            .setBlocking(true)
        // Split tunneling + own exclusion: Aether child
        // + probes must not loop into the TUN. Without
        // the exclusion our own core/probe traffic loops:
        // fail the establish instead of building a
        // broken tunnel (audit).
        if (!SplitTunnel.apply(
                builder, packageName,
                ownRidesTunnel = false, route = "main",
            )
        ) {
            CrashLog.record(
                "establishTun split-tunnel own exclusion",
                IllegalStateException("own package not found"),
            )
            return false
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            builder.setMetered(false)
        }
        val fd = builder.establish() ?: return false
        // Establish-then-drop (v0.7.23): the blocking
        // placeholder is dropped only AFTER the real TUN
        // exists; dropping it first leaked direct when
        // establish() failed.
        stopBlockingTun()
        tunFd = fd
        IranRoutes.load(this)
        tun2Socks = Tun2Socks(
            fd, "127.0.0.1", proxyPort,
            directBypass = { address ->
                // LAN/private + Iranian geo rules direct
                // only under the smart-routing snapshot;
                // everything else rides the tunnel.
                sessionSmartRouting && (
                    address.isSiteLocalAddress ||
                        address.isLinkLocalAddress ||
                        (sessionIranBypassAllowed &&
                            IranRoutes.isIranian(address))
                    )
            },
            iranGeoRules = {
                sessionSmartRouting &&
                    sessionIranBypassAllowed
            },
            // No substitution: OpenDNS has no DoH; queries then go
            // DNS-over-TCP to the chosen resolver, not Cloudflare.
            dnsDohUrl = dnsService().dohUrl,
            dnsDohIp = dnsService().dohIp ?: dnsService().primary,
            smartRouting = sessionSmartRouting,
            dnsResolverIp = dnsService().primary,
            dnsDohOnly = proxyPort ==
                Config.BYEDPI_SOCKS_PORT,
        ).also { it.start() }
        DiagLog.log("TUN established", "proxyPort=$proxyPort")
        true
      } catch (t: Throwable) {
        Log.e(TAG, "establishTun failed", t)
        CrashLog.record("establishTun proxyPort=$proxyPort", t)
        false
      }
    }

    /**
     * Tor TUN: all IPv4 into Tun2Socks Tor mode -> Tor SOCKS5. DNS server
     * is a placeholder in Tor's virtual range; Tun2Socks forwards queries
     * to Tor DNSPort. No Iran direct-bypass in Tor mode (exit-country
     * semantics + leak), non-DNS UDP dropped (Tor is TCP-only). Own
     * package excluded so tor/PT/Moat traffic never loops.
     */
    private fun establishTunTor(
        generation: Int = connectGeneration,
    ): Boolean = synchronized(blockingLock) {
      if (generation != connectGeneration) {
        return@synchronized false
      }
      try {
        sessionIranBypassAllowed = false
        val builder = Builder()
            .setSession(getString(R.string.app_name))
            .setMtu(TUN_MTU)
            .addAddress(TUN_ADDRESS, 32)
            .addRoute("0.0.0.0", 0)
            .addAddress(TUN_ADDRESS_V6, 128)
            .addRoute("::", 0)
            .addDnsServer("10.192.0.1")
            .setBlocking(true)
        // Split tunneling + own exclusion: Tor/PT
        // traffic must never loop into its own TUN.
        if (!SplitTunnel.apply(
                builder, packageName,
                ownRidesTunnel = false, route = "tor",
            )
        ) {
            CrashLog.record(
                "establishTunTor split-tunnel own exclusion",
                IllegalStateException("own package not found"),
            )
            return false
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            builder.setMetered(false)
        }
        val fd = builder.establish() ?: return false
        stopBlockingTun()
        tunFd = fd
        tun2Socks = Tun2Socks(
            fd, "127.0.0.1", Config.TOR_SOCKS_PORT,
            directBypass = { false },
            udpDropNonDns = true,
            dnsUdpPort = Config.TOR_DNS_PORT,
        ).also { it.start() }
        DiagLog.log("TUN established (Tor)", "socksPort=${Config.TOR_SOCKS_PORT}")
        true
      } catch (t: Throwable) {
        Log.e(TAG, "establishTunTor failed", t)
        CrashLog.record("establishTunTor", t)
        false
      }
    }

    // ------------------------------------------------------------- monitor

    /**
     * Post-connect traffic proof through the forwarder (audit C1): the
     * SOCKS probe can pass while app traffic is dead. Runs async, logs
     * to DiagLog, retries once, and if still failing shows a plain
     * error notice instead of a fake "connected".
     */
    private fun runForwarderSelfTestAsync(proxyPort: Int, torMode: Boolean = false) {
        val generationAtStart = connectGeneration
        scope.launch {
            // Tor circuits are slow: the 20 s default self-test failed
            // in the field while real traffic flowed (33 TCP flows ok).
            val selfTestTimeout = if (torMode) 45_000L else 20_000L
            val result = withContext(Dispatchers.IO) {
                var attempt = ForwarderSelfTest.run(
                    proxyPort = proxyPort,
                    dnsDohUrl = if (torMode) null else dnsService().dohUrl,
                    dnsDohIp = if (torMode) null else dnsService().dohIp ?: dnsService().primary,
                    dnsResolverIp = if (torMode) null else dnsService().primary,
                    dnsUdpPort = if (torMode) Config.TOR_DNS_PORT else null,
                    timeoutMs = selfTestTimeout,
                )
                if (!attempt.ok &&
                    generationAtStart == connectGeneration) {
                    delay(3_000)
                    // Retry the CHOSEN service only
                    // (v0.7.13): substituting Cloudflare
                    // masked a dead chosen resolver.
                    attempt = ForwarderSelfTest.run(
                        proxyPort = proxyPort,
                        dnsDohUrl = if (torMode) null
                            else dnsService().dohUrl,
                        dnsDohIp = if (torMode) null
                            else dnsService().dohIp
                                ?: dnsService().primary,
                        dnsResolverIp = if (torMode) null
                            else dnsService().primary,
                        dnsUdpPort = if (torMode) Config.TOR_DNS_PORT else null,
                        timeoutMs = selfTestTimeout,
                    )
                }
                attempt
            }
            if (cancelled.get() || generationAtStart != connectGeneration) {
                return@launch
            }
            // Real app traffic already flowing beats a slow synthetic
            // test — never brand a working (Tor) tunnel as broken.
            val trafficFlowing = (tun2Socks?.bytesDown?.get() ?: 0L) > 0L
            if (!result.ok && !trafficFlowing &&
                VpnState.state.value == ConnectionState.CONNECTED
            ) {
                DiagLog.log(
                    "forwarder self-test failed after connect",
                    result.detail,
                )
                VpnState.updateInfo {
                    it.copy(noticeRes = R.string.error_tun_traffic_failed)
                }
            }
        }
    }

    /** Core-process death verdict for [kind] (the
     *  monitor's pre-probe and post-probe checks and
     *  its wait poll all read this one verdict). */
    private fun monitorCoreDead(kind: CandidateKind?): Boolean =
        when (kind) {
            CandidateKind.AMNEZIAWG,
            CandidateKind.WARP_SCAN,
            CandidateKind.WARP_IN_WARP,
            CandidateKind.WG_VPNBOOK ->
                !amneziaWg.isRunning
            CandidateKind.TOR -> !torEngine.isAlive ||
                (torOverWarp && !aether.isRunning &&
                    !amneziaWg.isRunning)
            // OpenVPN core reconnects internally; dead =
            // thread gone, or auth/decrypt latched failed
            // (renegotiation will not heal those).
            CandidateKind.OPENVPN_VPNGATE,
            CandidateKind.OPENVPN_VPNBOOK ->
                !openVpnRoute.isRunning ||
                    openVpnRoute.authFailed ||
                    openVpnRoute.decryptFailed
            CandidateKind.SSTP_VPNGATE -> !sstpRoute.isRunning
            CandidateKind.SOFTETHER_VPNGATE ->
                !softEtherRoute.isRunning
            CandidateKind.XRAY_CONFIG,
            CandidateKind.XRAY_CHAIN,
            CandidateKind.OUTLINE_VPNBOOK ->
                !xrayProcess.isRunning ||
                    (activeConfigChain && !aether.isRunning)
            else -> if (activeByeDpi) {
                byeDpi?.isRunning != true
            } else {
                !aether.isRunning
            }
        }

    /** Tun2Socks reader death blackholes app traffic
     *  while SOCKS probes still pass (v0.7.28) — treat
     *  it as core death. Route-TUN kinds own their TUN
     *  and have no reader to die. */
    private fun monitorReaderDead(kind: CandidateKind?): Boolean =
        tun2Socks != null &&
            tun2Socks?.isReaderAlive() != true &&
            kind?.isRouteTun != true

    private fun startMonitor(candidates: List<Candidate>) {
        connectionHealth.reset()
        lastSwitchAtMs = System.currentTimeMillis()
        // Generation captured at start: teardown cancels this job,
        // but a monitor parked in an IO probe can resume after a
        // switch/reconnect and must not write state, record
        // failures, or fail over the NEW session (audit).
        val generation = connectGeneration
        monitorJob?.cancel()
        monitorJob = scope.launch {
            var badSamples = 0
            var failures = 0
            // Quality prediction (v0.7.25): EWMA ping trend;
            // a steadily rising ping counts as a bad sample
            // before it crosses the failover threshold.
            var pingEwma = 0.0
            var pingTrend = 0.0
            var lastPingSampleAtMs = 0L
            var firstCycle = true
            // Stable stretch: after ~1 min of clean
            // cycles the tunnel has proven itself, so the
            // ping re-measure cadence lengthens (battery):
            // 10 s active, 30 s stable/screen-off, 60-90 s
            // battery-constrained. Every cycle measures
            // the SAME metric (median HTTPS real delay);
            // the old cheap-TCP/full-trace alternation is
            // what made ping jump 1601 -> 156 on one
            // tunnel. Any failure/bad sample resets to
            // fast cadence; core-death checked per cycle.
            var goodStreak = 0
            var lastTrafficBytes = -1L
            // Last cycle that ran a real probe (not a
            // traffic/screen-off skip): caps how long
            // the screen-off skip can hide a blackhole
            // whose core stays alive.
            var lastRealProbeAtMs =
                System.currentTimeMillis()
            while (isActive && !cancelled.get() &&
                generation == connectGeneration
            ) {
              try {
                val constrained = batteryConstrainedCached()
                // Battery profile (user toggle, read per
                // cycle so flipping it live takes effect
                // next cycle): longer probe cadence even
                // at full charge. It only stretches the
                // wait/probe-skip below — the death poll
                // chunk (10 s screen-on) is untouched, so
                // fast core-death detection stays.
                val batteryProfile = Prefs.batteryProfile
                val isScreenOff = screenOff()
                val stable = goodStreak >= MONITOR_STABLE_STREAK
                // First cycle runs at once: a winner whose
                // ping was unmeasured at connect (—) gets
                // its first real number in ~1 s, not after
                // a full monitor interval.
                val baseWaitMs = if (firstCycle) 0L else when {
                    constrained && isScreenOff && !stable ->
                        MONITOR_INTERVAL_BATTERY_MS * 3
                    constrained && stable ->
                        MONITOR_INTERVAL_STABLE_MS * 2
                    constrained -> MONITOR_INTERVAL_BATTERY_MS
                    isScreenOff && stable ->
                        MONITOR_INTERVAL_STABLE_MS * 2
                    isScreenOff -> MONITOR_INTERVAL_STABLE_MS
                    stable -> MONITOR_INTERVAL_STABLE_MS
                    else -> MONITOR_INTERVAL_MS
                }
                val waitMs = if (firstCycle || !batteryProfile) {
                    baseWaitMs
                } else {
                    // Screen-on: 30 s floor (was 10 s
                    // active); screen-off: 120 s floor.
                    // max() keeps any longer constrained/
                    // stable wait already in force.
                    maxOf(
                        baseWaitMs,
                        if (isScreenOff) {
                            MONITOR_INTERVAL_STABLE_MS * 2
                        } else {
                            MONITOR_INTERVAL_BATTERY_MS
                        },
                    )
                }
                firstCycle = false
                // Death poll inside the wait (v1.0.12
                // engine): the long stable/screen-off/
                // battery waits (60-120 s) used to hide a
                // dead core or TUN reader for the whole
                // interval before failover even started.
                // Chunk the wait and check only process/
                // thread liveness between chunks — no
                // network probe, no ping publish — so a
                // death breaks the wait within one chunk
                // (10 s screen-on, 30 s screen-off) and
                // this cycle fails over at once. The
                // normal 10 s cadence is a single chunk:
                // no extra wakeups there.
                val deathPollMs = if (isScreenOff) {
                    MONITOR_DEATH_POLL_SCREEN_OFF_MS
                } else {
                    MONITOR_DEATH_POLL_MS
                }
                var waitedMs = 0L
                while (waitedMs < waitMs) {
                    val sliceMs = minOf(
                        deathPollMs, waitMs - waitedMs,
                    )
                    delay(sliceMs)
                    waitedMs += sliceMs
                    if (generation != connectGeneration ||
                        cancelled.get()
                    ) {
                        break
                    }
                    if (waitedMs < waitMs &&
                        VpnState.state.value ==
                        ConnectionState.CONNECTED
                    ) {
                        val kind = activeCandidate?.kind
                        if (monitorCoreDead(kind) ||
                            monitorReaderDead(kind)
                        ) {
                            DiagLog.log(
                                "monitor death poll",
                                "kind=$kind waitedMs=$waitedMs " +
                                    "of waitMs=$waitMs",
                            )
                            break
                        }
                    }
                }
                if (generation != connectGeneration) break
                if (VpnState.state.value != ConnectionState.CONNECTED) continue
                val activeKind = activeCandidate?.kind
                // One metric every cycle: median HTTPS
                // real delay through the active tunnel
                // (proof trace + 3 timed traces). No cheap
                // TCP cycle, no single-sample cycle — the
                // displayed ping must mean the same thing
                // at connect, in the tested list, and live.
                // Traffic suppression: real user traffic is
                // stronger health proof than a synthetic
                // probe, so a cycle may skip ONLY while the
                // displayed ping is still young (<40 s, or
                // <80 s battery/screen-off); it can never
                // skip the ping into staleness.
                val trafficNow = currentTrafficCounters()
                    ?.let { it.first + it.second } ?: -1L
                val trafficFlowing = lastTrafficBytes >= 0 &&
                    trafficNow - lastTrafficBytes > 65_536
                if (trafficNow >= 0) {
                    lastTrafficBytes = trafficNow
                }
                val pingAgeMs = VpnState.info.value.ping.ageMs()
                // Rank 7: screen off + stable tunnel =
                // no ping probe at all. Nobody watches
                // the number; it goes stale and surfaces
                // show — honestly. A network change still
                // reconnects via the watcher.
                // Core-process death (idle audit): this
                // used to cover only Aether/AmneziaWG and
                // even then the cycle still ran the full
                // probe (up to 12-20 s of TLS attempts
                // into a dead SOCKS) before failover, and
                // a dead ByeDPI core read as alive here
                // (!activeByeDpi && ...). Mirror the
                // coreDied verdict below for every kind;
                // a known-dead core synthesizes the
                // failure and failover starts this cycle.
                val coreDead = monitorCoreDead(activeKind)
                // Screen-off skip is capped (v1.0.12
                // engine): uncapped, a blackhole whose
                // core stays alive was never probed
                // again screen-off. One real probe per
                // cap window bounds that detection while
                // keeping the idle cadence probe-free
                // between caps.
                val screenOffSkip = isScreenOff && stable &&
                    failures == 0 && !coreDead &&
                    System.currentTimeMillis() -
                    lastRealProbeAtMs <
                    if (batteryProfile) {
                        // Battery profile: one real
                        // screen-off probe per 10 min
                        // instead of 4 (death poll and
                        // network watcher still run).
                        MONITOR_SCREEN_OFF_PROBE_PROFILE_MAX_MS
                    } else {
                        MONITOR_SCREEN_OFF_PROBE_MAX_MS
                    }
                val probeSkipped = !coreDead &&
                    (screenOffSkip ||
                    (trafficFlowing &&
                    failures == 0 &&
                    pingAgeMs < if (constrained || isScreenOff) {
                        80_000
                    } else if (batteryProfile) {
                        80_000
                    } else {
                        40_000
                    }))
                val probe = if (coreDead) {
                    TunnelProbe(success = false)
                } else if (probeSkipped) {
                    // Skipped cycle: no measurement, no
                    // bytes; the ping state keeps its own
                    // timestamp and expires on schedule.
                    TunnelProbe(
                        success = true,
                        exitCountry =
                            VpnState.info.value.exitCountry,
                    )
                } else withContext(Dispatchers.IO) {
                    when (activeKind) {
                        CandidateKind.TOR -> {
                            val torProbe = TunnelProber.probeOnce(
                                timeoutMs = 20_000,
                                port = Config.TOR_SOCKS_PORT,
                                samples = 4,
                                allowTorExit = true,
                            )
                            // Tor country drift: trace loc=T1
                            // for Tor exits made torDrift
                            // dead code. With a pinned exit,
                            // look up the REAL exit through
                            // Tor SOCKS (bounded); null stays
                            // unverified.
                            if (torProbe.success) {
                                // Always look up the real
                                // exit (1.1): without a pin,
                                // loc=T1 hid RU/CN drift.
                                val realExit = torEngine
                                    .currentExitCountry(10_000)
                                if (realExit != null) {
                                    torProbe.copy(
                                        exitCountry = realExit,
                                    )
                                } else torProbe
                            } else torProbe
                        }
                        CandidateKind.XRAY_CONFIG,
                        CandidateKind.XRAY_CHAIN,
                        CandidateKind.OUTLINE_VPNBOOK ->
                            TunnelProber.probeOnce(
                                timeoutMs = if (constrained) {
                                    8_000
                                } else {
                                    12_000
                                },
                                port = Config.XRAY_SOCKS_PORT,
                            )
                        // SoftEther owns its TUN like SSTP
                        // (app rides it): direct probe.
                        CandidateKind.OPENVPN_VPNGATE,
                        CandidateKind.OPENVPN_VPNBOOK,
                        CandidateKind.SSTP_VPNGATE,
                        CandidateKind.SOFTETHER_VPNGATE ->
                            TunnelProber.probeDirect(
                                timeoutMs = if (constrained) {
                                    8_000
                                } else {
                                    12_000
                                },
                                context = this@WallWebVpnService,
                            )
                        else -> if (activeByeDpi) {
                            val (ok, latency) =
                                ByeDpiProcess.judgedProbe(
                                    if (constrained) {
                                        8_000
                                    } else {
                                        12_000
                                    },
                                )
                            TunnelProbe(
                                success = ok,
                                latencyMs = latency,
                                exitCountry = "IR",
                                measuredAtMs =
                                    if (ok) {
                                        System.currentTimeMillis()
                                    } else {
                                        0
                                    },
                                samples = if (ok) 1 else 0,
                            )
                        } else {
                            // WARP monitor proof races the
                            // endpoints and must read warp=on
                            // + exit in-trace (v0.7.58 exit-
                            // unread loops): one hanging /
                            // unread endpoint no longer eats
                            // the whole cycle or fakes health.
                            TunnelProber.probeOnce(
                                timeoutMs = if (constrained) {
                                    8_000
                                } else {
                                    10_000
                                },
                                requireWarp =
                                    activeKind?.isWarpExit == true,
                                raceProof = true,
                            )
                        }
                    }
                }
                if (cancelled.get() || generation != connectGeneration) break
                if (!probeSkipped) {
                    lastRealProbeAtMs =
                        System.currentTimeMillis()
                }
                // OpenVPN proof must stay foreign: exit=IR means
                // traffic escaped the tunnel (v0.3.6 routing bug) —
                // count it as failure so failover kicks in.
                val openVpnEscaped = activeKind?.isOpenVpn == true &&
                    probe.success &&
                    probe.exitCountry.equals("IR", ignoreCase = true) &&
                    openVpnRoute.countryShort != "IR"
                val foreignEscaped = activeCandidate?.foreignExit == true &&
                    probe.success &&
                    probe.exitCountry.equals("IR", ignoreCase = true)
                // SSTP/SoftEther escape (v0.7.32): explicit
                // VPN Gate foreignExit=false, so IR exit on
                // a non-IR server means TUN fell/direct.
                val gateEscaped = probe.success &&
                    probe.exitCountry.equals("IR", ignoreCase = true) &&
                    ((activeKind == CandidateKind.SSTP_VPNGATE &&
                        sstpRoute.server?.countryShort != "IR") ||
                        (activeKind ==
                            CandidateKind.SOFTETHER_VPNGATE &&
                            softEtherRoute.server?.countryShort != "IR"))
                // WARP monitor must keep warp=on (v0.7.32).
                val warpLost = activeCandidate?.kind?.isWarpExit == true &&
                    probe.success && !probe.warpOn && !probeSkipped
                // Pinned-country drift (v0.6.5): a chain/config
                // session pinned to a country whose exit moved
                // elsewhere is a failure, not a silent success.
                // Best/Auto (no pin) accepts any non-IR exit.
                // Null/T1 exit samples are unverified, not
                // drift (v0.6.6): only a real other country
                // counts against the pin.
                val probeExit = normalizeCountry(probe.exitCountry)
                    ?.takeUnless { it == "T1" }
                val excludedDrift = probe.success &&
                    ExitPolicy.isExcluded(probeExit)
                val targetDrift = activeCandidate?.targetCountry != null &&
                    probe.success && probeExit != null &&
                    probeExit != normalizeCountry(
                        activeCandidate?.targetCountry,
                    )
                val pinnedDrift = activeKind?.isXrayConfig == true &&
                    activeConfigCountry != null && probe.success &&
                    probeExit != null &&
                    probeExit !=
                    normalizeCountry(activeConfigCountry)
                // VPNBook monitor checks the server country
                // too (v0.6.6), not just non-IR.
                val vpnBookWgDrift =
                    activeKind == CandidateKind.WG_VPNBOOK &&
                        sessionVpnBookCountry != null &&
                        probe.success && probeExit != null &&
                        probeExit != normalizeCountry(
                            sessionVpnBookCountry,
                        )
                val vpnBookDrift =
                    activeKind == CandidateKind.OPENVPN_VPNBOOK &&
                        probe.success && probeExit != null &&
                        openVpnRoute.countryShort != null &&
                        probeExit != normalizeCountry(
                            openVpnRoute.countryShort,
                        )
                // Tor pinned-exit drift (v0.7.23): the
                // monitor never compared Tor's exit with
                // the pinned country, so a circuit change
                // silently moved the exit. T1/null =
                // unverified, not drift.
                val torDrift =
                    activeKind == CandidateKind.TOR &&
                        sessionTorExitCountry != null &&
                        probe.success && probeExit != null &&
                        probeExit != normalizeCountry(
                            sessionTorExitCountry,
                        )
                // VPN Gate pinned-country drift, same
                // rule for OpenVPN/SSTP/SoftEther.
                val vpnGateDrift = activeKind in setOf(
                    CandidateKind.OPENVPN_VPNGATE,
                    CandidateKind.SSTP_VPNGATE,
                    CandidateKind.SOFTETHER_VPNGATE,
                ) && sessionVpnGateCountry != null &&
                    probe.success && probeExit != null &&
                    probeExit != normalizeCountry(
                        sessionVpnGateCountry,
                    )
                if (torDrift || vpnGateDrift) {
                    DiagLog.log(
                        "exit country drift",
                        "kind=$activeKind exit=$probeExit " +
                            "pinnedTor=$sessionTorExitCountry " +
                            "pinnedGate=$sessionVpnGateCountry",
                    )
                }
                if (vpnBookDrift) {
                    DiagLog.log(
                        "vpnbook country drift",
                        "server=${openVpnRoute.countryShort} " +
                            "exit=${probe.exitCountry}",
                    )
                }
                if (pinnedDrift) {
                    DiagLog.log(
                        "pinned country drift",
                        "pinned=$activeConfigCountry " +
                            "exit=${probe.exitCountry}",
                    )
                }
                if (probe.success && !openVpnEscaped &&
                    !foreignEscaped && !gateEscaped && !warpLost &&
                    !pinnedDrift && !excludedDrift &&
                    !targetDrift &&
                    !vpnBookDrift && !vpnBookWgDrift &&
                    !torDrift && !vpnGateDrift
                ) {
                    // Skipped/synthetic cycle is not proof:
                    // it must not reset the failure counter
                    // or republish stale ping/exit as fresh.
                    if (!probeSkipped) {
                        failures = 0
                        // Real monitor proof (warp + exit
                        // checks above passed): the
                        // gateway the core is on NOW —
                        // incl. after an internal
                        // reconnect/rescan that cleared
                        // the flag — may enter the
                        // per-exitLoc cache on stop.
                        if (activeKind?.isAether == true) {
                            aether.markSessionProven()
                        }
                    }
                    // Publish the ONE ping state. An
                    // unmeasured/skipped cycle keeps the
                    // previous value WITH its old timestamp
                    // (it expires to — on schedule, never
                    // republished as fresh). The tested-
                    // methods winner row is synced to the
                    // same value+timestamp, so it can never
                    // show 1500 while home shows 130.
                    // Idle audit: a skipped cycle with
                    // nothing to change (ping already
                    // synced/expired on the winner row, no
                    // weak-quality notice to clear) must
                    // not publish at all — the copy + list
                    // rebuild woke every info collector
                    // every 60-120 s screen-off for a
                    // byte-identical state.
                    val publishNeeded = !probeSkipped ||
                        (VpnState.info.value.noticeRes ==
                            R.string.notice_quality_weak &&
                            badSamples == 0) ||
                        VpnState.info.value.probeResults.any {
                            it.winner && it.pingMs !=
                                VpnState.info.value.ping
                                    .freshMs()
                        }
                    if (publishNeeded) VpnState.updateInfo { info ->
                        val newPing = if (probe.pingMeasured) {
                            PingState.of(
                                probe.latencyMs,
                                probe.measuredAtMs, probe.samples,
                            )
                        } else {
                            info.ping
                        }
                        info.copy(
                            noticeRes = if (
                                info.noticeRes ==
                                R.string.notice_quality_weak &&
                                badSamples == 0
                            ) {
                                null
                            } else {
                                info.noticeRes
                            },
                            ping = newPing,
                            // Winner row follows the live
                            // method (v0.7.39): failover
                            // used to paint the new ping
                            // onto the dead method's row.
                            probeResults = run {
                                val liveId =
                                    activeCandidate?.id
                                        ?: if (activeByeDpi) {
                                            "byedpi"
                                        } else {
                                            null
                                        }
                                val rows = info.probeResults
                                if (liveId != null &&
                                    rows.none {
                                        it.winner &&
                                            it.candidateId ==
                                            liveId
                                    } &&
                                    info.methodNameRes != null
                                ) {
                                    listOf(
                                        RouteProbeUi(
                                            candidateId = liveId,
                                            methodNameRes =
                                                info.methodNameRes,
                                            success = true,
                                            pingMs =
                                                newPing.freshMs(),
                                            pingMeasuredAtMs =
                                                newPing
                                                    .measuredAtMs,
                                            exitCountry =
                                                probe.exitCountry,
                                            winner = true,
                                        ),
                                    )
                                } else {
                                    rows.map { row ->
                                        if (row.winner) {
                                            row.copy(
                                                pingMs = newPing
                                                    .freshMs(),
                                                pingMeasuredAtMs =
                                                    newPing
                                                        .measuredAtMs,
                                                exitCountry =
                                                    probe
                                                        .exitCountry,
                                            )
                                        } else {
                                            row
                                        }
                                    }
                                }
                            },
                            // Tor trace loc=T1 is not a country.
                            exitCountry = probe.exitCountry
                                ?.takeUnless { c -> c == "T1" }
                                ?: info.exitCountry,
                        )
                    }
                    // Hysteresis: very bad ping counts double, good ping
                    // resets, middling ping only decays the counter. Tor
                    // ping is naturally high — only extreme values count.
                    // Thresholds are for median HTTPS
                    // real delay (higher than old TCP RTT).
                    // Unmeasured cycle: no latency verdict.
                    badSamples = if (probeSkipped ||
                        !probe.pingMeasured
                    ) {
                        badSamples
                    } else if (activeKind == CandidateKind.TOR ||
                        activeKind == CandidateKind.OPENVPN_VPNGATE ||
                        activeKind == CandidateKind.SSTP_VPNGATE ||
                        activeKind == CandidateKind.SOFTETHER_VPNGATE ||
                        activeKind == CandidateKind.OPENVPN_VPNBOOK ||
                        activeKind == CandidateKind.WG_VPNBOOK ||
                        activeKind == CandidateKind.OUTLINE_VPNBOOK
                    ) {
                        // Tor/VPN Gate ping is naturally high
                        // (code 130, Farham phone log): a JP
                        // volunteer HTTPS real delay routinely
                        // sits over the 1_200 ms failover bar,
                        // so 2-3 healthy samples read
                        // "degraded" and the app bounced
                        // SSTP<->SoftEther every ~2.5 min with
                        // failures=0 and proof passing — the
                        // other protocol on the same pool is
                        // equally slow, so switching fixes
                        // nothing. Only extreme latency counts
                        // here; real death still fails over via
                        // failures/coreDied above.
                        when {
                            probe.latencyMs > 4_000 -> badSamples + 1
                            probe.latencyMs < 2_500 -> 0
                            else -> (badSamples - 1).coerceAtLeast(0)
                        }
                    } else {
                        when {
                            probe.latencyMs > 2_000 -> badSamples + 2
                            probe.latencyMs > AutoBestPolicy.FAILOVER_PING_MS -> badSamples + 1
                            probe.latencyMs < 800 -> 0
                            else -> (badSamples - 1).coerceAtLeast(0)
                        }
                    }
                    // Skipped cycles carry no measurement:
                    // EWMA/trend must not move (v0.7.26).
                    if (probeSkipped || !probe.pingMeasured) {
                        // no EWMA update
                    } else if (pingEwma == 0.0) {
                        pingEwma = probe.latencyMs.toDouble()
                        lastPingSampleAtMs =
                            System.currentTimeMillis()
                    } else {
                        // Time-normalized (v0.7.39): sample
                        // cadence varies 10-180 s; one alpha
                        // made trend incomparable.
                        val nowMs = System.currentTimeMillis()
                        val dtSec = ((nowMs -
                            lastPingSampleAtMs) / 1000.0)
                            .coerceIn(1.0, 180.0)
                        lastPingSampleAtMs = nowMs
                        val alpha = 1.0 -
                            kotlin.math.exp(-dtSec / 60.0)
                        val delta = probe.latencyMs - pingEwma
                        pingTrend = pingTrend * (1 - alpha) +
                            delta * alpha
                        pingEwma += delta * alpha
                        // Trend bonus only when this sample
                        // was not already counted bad
                        // (v0.7.26 double-count).
                        if (activeKind != CandidateKind.TOR &&
                            activeKind != CandidateKind.OPENVPN_VPNGATE &&
                            activeKind != CandidateKind.SSTP_VPNGATE &&
                            activeKind != CandidateKind.SOFTETHER_VPNGATE &&
                            activeKind != CandidateKind.OPENVPN_VPNBOOK &&
                            activeKind != CandidateKind.WG_VPNBOOK &&
                            activeKind != CandidateKind.OUTLINE_VPNBOOK &&
                            pingTrend > 400 && pingEwma > 1_000 &&
                            probe.latencyMs <=
                            AutoBestPolicy.FAILOVER_PING_MS
                        ) {
                            badSamples += 1
                            DiagLog.log(
                                "quality prediction rising ping",
                                "ewma=${pingEwma.toInt()} " +
                                    "trend=${pingTrend.toInt()}",
                            )
                        }
                    }
                    // Skipped cycle (v0.7.25) must not touch
                    // streak/bad-sample counters.
                    if (!probeSkipped) {
                        goodStreak =
                            if (badSamples == 0) goodStreak + 1 else 0
                    }
                } else if (!probeSkipped) {
                    failures++
                    badSamples++
                    goodStreak = 0
                }
                // ByeDPI diversity learning (v0.7.38):
                // real traffic is the measurement. A
                // traffic-flowing skipped cycle and every
                // real monitor probe feed the learner, so
                // degradation is detected from use, not
                // from re-probing the whole list.
                // Traffic alone never records success
                // (v0.7.39): aggregate counters include
                // direct Iran/LAN/DNS bytes and froze a
                // dead champion forever. Only a real
                // judged probe, and slow = failure.
                if (activeByeDpi &&
                    activeByeDpiStrategy != null &&
                    !probeSkipped
                ) {
                    val stats = ByeDpiLearner.decode(
                        Prefs.byeDpiStatsJson(activeNetworkKey),
                    )
                    ByeDpiLearner.record(
                        stats, activeByeDpiStrategy!!,
                        probe.success &&
                            (!probe.pingMeasured ||
                                probe.latencyMs <=
                                AutoBestPolicy.FAILOVER_PING_MS),
                        System.currentTimeMillis(),
                    )
                    Prefs.saveByeDpiStatsJson(
                        activeNetworkKey,
                        ByeDpiLearner.encode(stats),
                    )
                }
                val coreDied = monitorCoreDead(activeKind)
                // OpenVPN renegotiation grace: RECONNECTING inside the
                // core (tunPersist=false rebuilds the TUN) is not a
                // dead tunnel. Field log v0.3.4: CONNECTED, then
                // RECONNECTING 12 s later, AUTH_FAILED, degraded
                // switch tore everything down. Give the core up to
                // 90 s to come back before counting it dead; probe
                // failures during that window don't accumulate.
                if (activeKind?.isOpenVpn == true &&
                    openVpnRoute.isReconnecting &&
                    !openVpnRoute.authFailed && !openVpnRoute.decryptFailed
                ) {
                    val since = openVpnRoute.disconnectedSinceMs
                    if (since > 0 &&
                        System.currentTimeMillis() - since < OPENVPN_RECONNECT_GRACE_MS
                    ) {
                        failures = 0
                        badSamples = 0
                        continue
                    }
                }
                // Two failed monitor probes during heavy
                // traffic tore down a working chain on the
                // phone (102 MB moved, tcpOk=280). Dead =
                // core died or 3 straight failures.
                // v0.7.28: Tun2Socks reader death blackholes
                // app traffic while SOCKS probes still pass —
                // treat it as core death.
                val readerDead =
                    monitorReaderDead(activeKind)
                // MASQUE/WG failover after 2 unread/dead
                // cycles, not 3 (v0.7.58): each cycle is
                // interval + up to 10 s proof, so 3 meant
                // ~1 min on a dead exit before switching.
                // Other routes keep 3 (heavier TUN churn).
                val tunnelDead = coreDied || readerDead ||
                    failures >= if (
                        activeKind?.isSocksWarp == true
                    ) {
                        2
                    } else {
                        3
                    }
                // Post-switch grace (v0.7.18): probes through
                // a just-switched exit are slow while routes
                // warm up; phone log flagged degraded ~21 s
                // after both country switches. Bad-ping
                // samples inside 45 s of a switch do not
                // count toward degraded (core-dead still does).
                val sinceSwitchMs =
                    System.currentTimeMillis() - lastSwitchAtMs
                if (lastSwitchAtMs > 0 && sinceSwitchMs < 45_000 &&
                    !coreDied
                ) {
                    badSamples = 0
                }
                val degraded = badSamples >= AutoBestPolicy.FAILOVER_SAMPLES
                // Anti-flapping FSM (v1.0.21): degraded-only
                // verdicts hold one window before failover;
                // a dip that recovers never restarts. Real
                // death bypasses the hold at once.
                if (tunnelDead) {
                    connectionHealth.onDead()
                } else if (!degraded && probe.success &&
                    badSamples == 0
                ) {
                    connectionHealth.onGood(
                        System.currentTimeMillis(),
                    )
                }
                if (!tunnelDead && !degraded) continue
                if (degraded && !tunnelDead &&
                    !connectionHealth.onDegraded(
                        System.currentTimeMillis(),
                    )
                ) {
                    DiagLog.log(
                        "quality degraded hold",
                        "state=${connectionHealth.state} " +
                            "badSamples=$badSamples",
                    )
                    badSamples =
                        AutoBestPolicy.FAILOVER_SAMPLES - 1
                    continue
                }
                if (degraded && !tunnelDead && !Prefs.smartAutoSwitch) {
                    // User turned auto-switch off: warn plainly, stay put.
                    VpnState.updateInfo { it.copy(noticeRes = R.string.notice_quality_weak) }
                    app.wallweb.vpn.Notifications.alert(
                        this@WallWebVpnService, "degraded", getString(R.string.app_name),
                        getString(R.string.notif_degraded),
                    )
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
                if (generation != connectGeneration || userStopped.get()) break
                DiagLog.log(
                    "connection degraded, switching route",
                    "coreDied=$coreDied failures=$failures badSamples=$badSamples kind=$activeKind latencyMs=${probe.latencyMs} pingMeasured=${probe.pingMeasured}"
                )
                Log.w(TAG, "failover: coreDied=$coreDied failures=$failures bad=$badSamples")
                VpnState.updateInfo {
                    it.copy(
                        noticeRes = R.string.notice_quality_switching,
                        reconnecting = true,
                    )
                }
                updateReconnectNotification(0, 0)
                app.wallweb.vpn.Notifications.alert(
                    this@WallWebVpnService, "failover", getString(R.string.app_name),
                    getString(R.string.notif_failover),
                )
                val active = activeCandidate
                if (activeByeDpi) {
                    Prefs.recordFailure(
                        activeNetworkKey, "byedpi", sessionLocationId,
                        sessionPickedCountry(),
                    )
                    scheduleReconnect(
                        noticeRes = R.string.notice_quality_switching,
                        reconnectedNoticeRes = R.string.notice_quality_switched,
                    )
                    break
                }
                if (active != null &&
                    active.kind == CandidateKind.OPENVPN_VPNGATE && tunnelDead
                ) {
                    // Session died (e.g. AUTH_FAILED on renegotiation):
                    // try the NEXT VPN Gate servers in place first —
                    // same route, UI stays CONNECTED, no full ladder
                    // re-probe. Only if that fails do we reconnect.
                    val deadHost = lastOpenVpnHost
                    DiagLog.log(
                        "openvpn session died, trying next servers in place",
                        "deadHost=$deadHost lastEvent=${openVpnRoute.lastEvent}",
                    )
                    // Blocking TUN across in-place
                    // recovery (v0.7.23): between dead
                    // session and next server, traffic
                    // must not leak direct.
                    establishBlockingTun(
                        "openvpn in-place recovery",
                    )
                    val recovered = withContext(Dispatchers.IO) {
                        probeOpenVpn(
                            active, active.budgetMs, keepConnected = true,
                            generation = generation,
                            excludeHost = deadHost,
                        )
                    }
                    if (generation != connectGeneration) break
                    if (recovered.success && !cancelled.get()) {
                        stopBlockingTun()
                        lastSwitchAtMs = System.currentTimeMillis()
                        failures = 0
                        badSamples = 0
                        VpnState.updateInfo {
                            it.copy(
                                ping = PingState.of(
                                    recovered.latencyMs,
                                    recovered.pingMeasuredAtMs,
                                    recovered.pingSamples,
                                ),
                                exitCountry = recovered.exitCountry
                                    ?: it.exitCountry,
                                noticeRes = R.string.notice_quality_switched,
                                reconnecting = false,
                                connectedSinceMs = System.currentTimeMillis(),
                            )
                        }
                        DiagLog.log(
                            "openvpn recovered on next server",
                            "host=$lastOpenVpnHost ping=${recovered.latencyMs}ms",
                        )
                        continue
                    }
                    if (cancelled.get() || generation != connectGeneration) break
                }
                if (active != null &&
                    active.kind == CandidateKind.SSTP_VPNGATE && tunnelDead
                ) {
                    // Same in-place next-server recovery as OpenVPN.
                    val deadHost = lastSstpHost
                    DiagLog.log(
                        "sstp session died, trying next servers in place",
                        "deadHost=$deadHost lastEvent=${sstpRoute.lastEvent}",
                    )
                    // Blocking TUN across in-place
                    // recovery (v0.7.23): between dead
                    // session and next server, traffic
                    // must not leak direct.
                    establishBlockingTun(
                        "sstp in-place recovery",
                    )
                    val recovered = withContext(Dispatchers.IO) {
                        probeSstp(
                            active, active.budgetMs, keepConnected = true,
                            generation = generation,
                            excludeHost = deadHost,
                        )
                    }
                    if (generation != connectGeneration) break
                    if (recovered.success && !cancelled.get()) {
                        stopBlockingTun()
                        lastSwitchAtMs = System.currentTimeMillis()
                        failures = 0
                        badSamples = 0
                        VpnState.updateInfo {
                            it.copy(
                                ping = PingState.of(
                                    recovered.latencyMs,
                                    recovered.pingMeasuredAtMs,
                                    recovered.pingSamples,
                                ),
                                exitCountry = recovered.exitCountry
                                    ?: it.exitCountry,
                                noticeRes = R.string.notice_quality_switched,
                                reconnecting = false,
                                connectedSinceMs = System.currentTimeMillis(),
                            )
                        }
                        DiagLog.log(
                            "sstp recovered on next server",
                            "host=$lastSstpHost ping=${recovered.latencyMs}ms",
                        )
                        continue
                    }
                    if (cancelled.get() || generation != connectGeneration) break
                }
                if (active != null &&
                    active.kind == CandidateKind.SOFTETHER_VPNGATE &&
                    tunnelDead
                ) {
                    // Same in-place next-server recovery as SSTP.
                    val deadHost = lastSoftEtherHost
                    DiagLog.log(
                        "softether session died, trying next " +
                            "servers in place",
                        "deadHost=$deadHost " +
                            "lastEvent=${softEtherRoute.lastEvent}",
                    )
                    // Blocking TUN across in-place
                    // recovery (v0.7.23): between dead
                    // session and next server, traffic
                    // must not leak direct.
                    establishBlockingTun(
                        "softether in-place recovery",
                    )
                    val recovered = withContext(Dispatchers.IO) {
                        probeSoftEther(
                            active, active.budgetMs,
                            keepConnected = true,
                            generation = generation,
                            excludeHost = deadHost,
                        )
                    }
                    if (generation != connectGeneration) break
                    if (recovered.success && !cancelled.get()) {
                        stopBlockingTun()
                        lastSwitchAtMs = System.currentTimeMillis()
                        failures = 0
                        badSamples = 0
                        VpnState.updateInfo {
                            it.copy(
                                ping = PingState.of(
                                    recovered.latencyMs,
                                    recovered.pingMeasuredAtMs,
                                    recovered.pingSamples,
                                ),
                                exitCountry = recovered.exitCountry
                                    ?: it.exitCountry,
                                noticeRes =
                                    R.string
                                        .notice_quality_switched,
                                reconnecting = false,
                                connectedSinceMs =
                                    System.currentTimeMillis(),
                            )
                        }
                        DiagLog.log(
                            "softether recovered on next server",
                            "host=$lastSoftEtherHost " +
                                "ping=${recovered.latencyMs}ms",
                        )
                        continue
                    }
                    if (cancelled.get() ||
                        generation != connectGeneration
                    ) {
                        break
                    }
                }
                if (active != null &&
                    active.kind == CandidateKind.OPENVPN_VPNBOOK &&
                    tunnelDead
                ) {
                    DiagLog.log(
                        "vpnbook session died, trying next servers in place",
                        "deadHost=$lastVpnBookHost " +
                            "lastEvent=${openVpnRoute.lastEvent}",
                    )
                    // Blocking TUN across in-place
                    // recovery (v0.7.23): between dead
                    // session and next server, traffic
                    // must not leak direct.
                    establishBlockingTun(
                        "vpnbook in-place recovery",
                    )
                    val recovered = withContext(Dispatchers.IO) {
                        probeVpnBook(
                            active, active.budgetMs,
                            keepConnected = true,
                            generation = generation,
                            excludeHost = lastVpnBookHost,
                        )
                    }
                    if (generation != connectGeneration) break
                    if (recovered.success && !cancelled.get()) {
                        stopBlockingTun()
                        lastSwitchAtMs = System.currentTimeMillis()
                        failures = 0
                        badSamples = 0
                        VpnState.updateInfo {
                            it.copy(
                                ping = PingState.of(
                                    recovered.latencyMs,
                                    recovered.pingMeasuredAtMs,
                                    recovered.pingSamples,
                                ),
                                exitCountry = recovered.exitCountry
                                    ?: it.exitCountry,
                                noticeRes = R.string.notice_quality_switched,
                                reconnecting = false,
                                connectedSinceMs = System.currentTimeMillis(),
                            )
                        }
                        continue
                    }
                    if (cancelled.get() ||
                        generation != connectGeneration
                    ) {
                        break
                    }
                }
                if (active != null && active.kind.isXrayConfig) {
                    // Chain hop died under a live config
                    // (ACTIONABLE rank 1): remember it so the
                    // reconnect connects the config DIRECT
                    // instead of re-burning hop budgets first.
                    if (activeConfigChain && !aether.isRunning) {
                        chainHopDeadAtMs =
                            System.currentTimeMillis()
                        chainHopDeadNetwork = activeNetworkKey
                        DiagLog.log(
                            "chain hop died mid-session",
                            "reconnect will fall back to direct config",
                        )
                    }
                    if (activeConfigMethodId != null) {
                        // Methods-list chain/config: reconnect
                        // through the method (next best config of
                        // the same country), not the dead one.
                        DiagLog.log(
                            "config method degraded, reconnecting method",
                            "method=$activeConfigMethodId " +
                                "country=${activeConfigCountry ?: "best"} " +
                                "name=${activeConfig?.name}",
                        )
                        Prefs.recordFailure(
                            activeNetworkKey, active.id,
                            sessionLocationId,
                            sessionPickedCountry(),
                        )
                        // Penalize degraded endpoint
                        // (v0.7.32) or ranking reselects it
                        // forever (flap loop).
                        activeConfig?.let { cfg ->
                            try {
                                Prefs.recordProofFailedEndpoints(
                                    listOf(cfg.endpointKey),
                                    if (active.kind ==
                                        CandidateKind.XRAY_CHAIN
                                    ) "chain" else "direct",
                                )
                                Prefs.recordConfigOutcome(
                                    cfg.endpointKey,
                                    activeConfigCountry,
                                    cfg.protocol, false, 0,
                                )
                                // Degraded in use: strike the
                                // IP/SNI toward burnt so
                                // selection rotates off it.
                                Prefs.recordBurntStrikes(
                                    cfg.reputationKeys(null),
                                )
                            } catch (_: Throwable) {}
                        }
                        scheduleReconnect(
                            noticeRes = R.string.notice_quality_switching,
                            reconnectedNoticeRes = R.string.notice_quality_switched,
                        )
                    } else {
                        // Tab-picked config died/degraded: restart
                        // the SAME config (user picked it).
                        DiagLog.log(
                            "xray config degraded, reconnecting same config",
                            "name=${activeConfig?.name}",
                        )
                        scheduleConfigReconnect()
                    }
                    break
                }
                if (active != null &&
                    (!active.kind.isSocksWarp ||
                        active.kind ==
                        CandidateKind.WG_VPNBOOK)) {
                    // OpenVPN/Tor own/rebuild their TUN: full reconnect
                    // through the ladder (failing method demoted first).
                    // Explicit Tor/VPN Gate reconnects the same route
                    // (new bridges / next servers).
                    Prefs.recordFailure(
                        activeNetworkKey, active.id, sessionLocationId,
                        sessionPickedCountry(),
                    )
                    scheduleReconnect(
                        noticeRes = R.string.notice_quality_switching,
                        reconnectedNoticeRes = R.string.notice_quality_switched,
                    )
                    break
                }
                failover(candidates, generation)
                if (generation != connectGeneration) break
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

    /**
     * Restart Aether with the next Aether candidate; TUN stays up
     * throughout. OpenVPN/Tor are not in this rotation (they rebuild
     * their TUN) — if every Aether route fails and the ladder has them,
     * a full reconnect through the ladder takes over.
     */
    private suspend fun failover(candidates: List<Candidate>, generation: Int) {
        if (generation != connectGeneration || userStopped.get()) return
        val current = activeCandidate
        lastSwitchAtMs = System.currentTimeMillis()
        // Effective learning bucket (v0.7.7): a session that
        // fell back to nearest learns under "warp", not the
        // foreign session location — ranking, failures and
        // success below all use it (previously only the
        // current method's failure did, so nearest-exit
        // results polluted the foreign bucket).
        val effectiveBucket =
            if (activeFellBack) "warp" else sessionLocationId
        // Next-best by learned score for this network; current method last.
        // Penalise the degraded current method so it is not ranked
        // first again next connect (audit).
        if (current != null) {
            if (isPlainWarpRoute(current)) {
                markRouteFailed(current.id)
            }
            Prefs.recordFailure(
                activeNetworkKey, current.id, effectiveBucket,
                if (activeFellBack) null
                else sessionPickedCountry(),
            )
        }
        // Keep the exit class by foreignExit flag (masque_foreign is
        // kind MASQUE_H2): a foreign winner must not silently fail
        // over to a nearest/IR-exit route (v0.3.8 audit P0).
        val others = candidates.filter {
            it != current && it.kind.isSocksWarp &&
                (current?.foreignExit != true || it.foreignExit)
        }
        val rankedIds = Prefs.rankCandidates(
            activeNetworkKey, effectiveBucket, others.map { it.id },
            if (activeFellBack) null else sessionPickedCountry(),
        )
        val rankedOthers = rankedIds.mapNotNull { id ->
            others.firstOrNull { it.id == id }
        }
        // MASQUE-first failover (v0.7.58 priority, same
        // as the connect ladders): plain MASQUE carriers
        // rotate before WG/Amnezia/scan, foreign MASQUE
        // hunt before nested exits; learned order holds
        // for the rest. Manual WireGuard mode keeps its
        // carrier family. The degraded current stays
        // last, on the recent-fail leash.
        val rotatedBase = rankedOthers.toMutableList()
        if (sessionWarpMode !=
            app.wallweb.vpn.WarpMode.WIREGUARD
        ) {
            val h3Leads = masqueH3Preferred(generation) ||
                current?.id == Candidates.masqueH2.id
            fun masqueRank(c: Candidate): Int = when (c.id) {
                Candidates.masqueH3.id ->
                    if (h3Leads) 0 else 1
                Candidates.masqueH2.id ->
                    if (h3Leads) 1 else 0
                Candidates.masqueForeign.id -> 2
                else -> 3
            }
            val sorted = rotatedBase.sortedBy { masqueRank(it) }
            rotatedBase.clear()
            rotatedBase.addAll(sorted)
        }
        val rotated = rotatedBase + listOfNotNull(current)
        VpnState.updateInfo { it.copy(stage = ConnectStage.FINDING_BEST) }
        // Total failover deadline (v0.7.7): full per-candidate
        // budgets summed to ~630 s of blackhole TUN while the
        // UI still said CONNECTED. Cap the whole rotation at
        // FAILOVER_TOTAL_MS; each candidate gets
        // min(full budget, remaining), and on expiry the
        // full reconnect ladder takes over with the state
        // honestly CONNECTING.
        // Foreign failover cap (cores audit PART A): the
        // flat 120 s total / 45 s per-candidate caps were
        // below the foreign routes' own budgets (90-120 s,
        // verified scan core deadline 60 s), so a foreign
        // failover rotation was structurally unable to
        // succeed unless quick-reconnect hit — it burned
        // 120 s of blackhole TUN and handed over to the
        // full ladder anyway. Foreign rotations get the
        // sum of two full candidate budgets; nearest
        // rotations keep the tight caps (90 s total,
        // v0.7.58: MASQUE-first + recent-fail leash make
        // a longer blackhole rotation pointless).
        val foreignRotation = current?.foreignExit == true
        val failoverTotalMs = if (foreignRotation) {
            FAILOVER_FOREIGN_TOTAL_MS
        } else {
            FAILOVER_TOTAL_MS
        }
        val failoverDeadlineMs =
            System.currentTimeMillis() + failoverTotalMs
        var deadlineExceeded = false
        val winner = withContext(Dispatchers.IO) {
            if (generation != connectGeneration || userStopped.get()) {
                return@withContext null
            }
            // Identity async stops: rotation starts now;
            // the first candidate exec queues only on the
            // same core's predecessor stop.
            aether.stopAsync()
            amneziaWg.stopAsync()
            var found: ProbeResult? = null
            for ((index, candidate) in rotated.withIndex()) {
                if (cancelled.get() || generation != connectGeneration ||
                    userStopped.get()
                ) break
                val remainingMs = failoverDeadlineMs -
                    System.currentTimeMillis()
                if (remainingMs < 3_000) {
                    deadlineExceeded = true
                    break
                }
                VpnState.updateInfo {
                    it.copy(
                        stage = ConnectStage.TRYING_ROUTE,
                        attemptMethodRes = candidate.plainNameRes,
                        attemptIndex = index + 1,
                        attemptTotal = rotated.size,
                    )
                }
                // Per-candidate cap (v0.7.11 audit): one
                // 120 s candidate ate the whole rotation.
                // Foreign candidates keep their full budget
                // (cores audit PART A, see deadline above);
                // nearest candidates stay capped at 45 s.
                var candidateBudgetMs = if (foreignRotation) {
                    minOf(candidate.budgetMs, remainingMs)
                } else {
                    minOf(
                        candidate.budgetMs, remainingMs, 45_000L,
                    )
                }
                // Recent-fail leash: a route that just
                // failed (incl. the degraded current,
                // retried last) does not re-burn its full
                // budget inside this rotation or the
                // reconnect ladder after it.
                if (isPlainWarpRoute(candidate) &&
                    recentlyFailed(candidate.id)
                ) {
                    candidateBudgetMs = minOf(
                        candidateBudgetMs,
                        RECENT_FAIL_BUDGET_MS,
                    )
                }
                val result = captureCoreTokens(
                    tryCandidate(
                        candidate, candidateBudgetMs, generation,
                    ),
                    generation,
                )
                if (generation != connectGeneration) break
                // Failover stays in the picked country too.
                if (result.success &&
                    !ExitPolicy.isExcluded(result.exitCountry) &&
                    (candidate.targetCountry == null ||
                        result.exitCountry.equals(
                            candidate.targetCountry,
                            ignoreCase = true,
                        ))
                ) {
                    found = result
                    break
                }
                stopRoute(result)
                if (isPlainWarpRoute(candidate)) {
                    markRouteFailed(candidate.id)
                }
                Prefs.recordFailure(
                    activeNetworkKey, candidate.id, effectiveBucket,
                    if (activeFellBack) null
                    else sessionPickedCountry(),
                )
                if (System.currentTimeMillis() >= failoverDeadlineMs) {
                    deadlineExceeded = true
                    break
                }
            }
            found
        }
        // Stale failover must not stop/schedule over the new session
        // (its winner core, if any, is the new owner's to manage).
        if (cancelled.get() || generation != connectGeneration ||
            userStopped.get()
        ) return
        if (winner == null) {
            DiagLog.log(
                "failover: no Aether route reconnected",
                "deadlineExceeded=$deadlineExceeded",
            )
            if (deadlineExceeded) {
                // Rotation cap hit with routes untried: hand
                // over to the reconnect ladder (backoff, all
                // methods) and say CONNECTING, not CONNECTED
                // over a blackhole TUN (v0.7.7).
                VpnState.set(ConnectionState.CONNECTING)
                VpnState.updateInfo {
                    it.copy(reconnecting = true)
                }
                scheduleReconnect(
                    noticeRes = R.string.notice_quality_switching,
                    reconnectedNoticeRes = R.string.notice_quality_switched,
                )
            } else {
                // Every full-tunnel method gets the bounded
                // reconnect ladder; explicit WARP-family
                // used to permanently disconnect here.
                scheduleReconnect(
                    noticeRes = R.string.notice_quality_switching,
                    reconnectedNoticeRes = R.string.notice_quality_switched,
                )
            }
            return
        }
        clearRouteFailure(winner.candidate.id)
        activeCandidate = winner.candidate
        // Geo rules survive failover (code 124): the
        // Iran bypass stays on for the new winner too,
        // TUN untouched. (Tor/route-TUN winners never
        // reach this Aether failover path.)
        sessionIranBypassAllowed = true
        activeFellBack = !winner.candidate.foreignExit &&
            sessionLocationId == "foreign"
        // Success bucket by proven exit class (v0.7.7): a
        // foreign session whose failover winner is nearest
        // records under "warp" (the effective bucket), not
        // "foreign"; a winner that recovers a foreign exit
        // records under "foreign" again.
        val successBucket = when {
            sessionLocationId == "foreign" &&
                winner.candidate.foreignExit -> "foreign"
            sessionLocationId == "foreign" -> "warp"
            else -> effectiveBucket
        }
        recordAutopilotSuccess(winner.candidate.id)
        Prefs.recordSuccess(
            activeNetworkKey, activeNetworkLabel, winner.candidate.id,
            successBucket,
            winner.latencyMs, winner.connectDurationMs,
            winner.exitCountry,
        )
        DiagLog.log(
            "switched route",
            connectedDetail(
                winner.candidate, winner.exitCountry,
                "${pingLabel(winner.latencyMs)}",
            ),
        )
        logRoutePath(winner.candidate, winner.exitCountry)
        VpnState.updateInfo {
            it.copy(
                methodNameRes = winner.candidate.plainNameRes,
                ping = PingState.of(
                    winner.latencyMs, winner.pingMeasuredAtMs,
                    winner.pingSamples,
                ),
                stage = ConnectStage.NONE,
                attemptMethodRes = null,
                exitCountry = winner.exitCountry ?: it.exitCountry,
                // A foreign session that failed over to a
                // nearest exit must say so (v0.7.7), not hide
                // behind the generic switched notice.
                noticeRes = if (activeFellBack) {
                    R.string.notice_fell_back_nearest
                } else {
                    R.string.notice_switched_to
                },
                noticeArgRes = if (activeFellBack) {
                    null
                } else {
                    winner.candidate.plainNameRes
                },
                reconnecting = false,
                connectedSinceMs = System.currentTimeMillis(),
            )
        }
        // History: close the degraded method's segment,
        // open the winner's (byte delta from here).
        rollHistorySegment()
    }

    // Session traffic base: counters restart per core, totals must not.
    @Volatile private var sessionBaseUp = 0L
    @Volatile private var sessionBaseDown = 0L
    // Last sampled core counters (v0.7.3): the fold used
    // to live only in the stats job's locals, so a
    // reconnect (new stats job, last=-1) dropped the old
    // core's whole total instead of folding it into the
    // base. Fields survive the job; teardown folds them.
    @Volatile private var sessionLastUp = -1L
    @Volatile private var sessionLastDown = -1L
    /** Serializes stats-job counter mutation against
     *  teardown's fold/reset (v0.7.4). */
    private val trafficLock = Any()
    /** Stats started for a live session and its
     *  counters not yet folded (v0.7.5): a session
     *  shorter than the first stats sample (1-3 s)
     *  has sessionLast=-1 but real live counters —
     *  the fold must take them, exactly once. */
    @Volatile private var sessionTrafficActive = false

    // ------------------------------------------------- session history
    // One open segment per connected method: opened in
    // startStats (every connect winner) and rolled on
    // in-place failover, finalized into Prefs on the
    // next segment / final teardown. Bytes are the
    // session-counter delta across the segment, so a
    // failover/reconnect never double-counts and the
    // data card sums counted segments only. Method id
    // + exit country + ping only — no IP/credential/
    // config data ever reaches the history store.
    @Volatile private var historySegStartMs = 0L
    @Volatile private var historySegMethodId: String? = null
    @Volatile private var historySegExit: String? = null
    @Volatile private var historySegPingMs = 0L
    @Volatile private var historySegBaseUp = 0L
    @Volatile private var historySegBaseDown = 0L

    /** Session byte totals so far (folded base + last
     *  sampled live counters; after a teardown fold the
     *  last sample is -1 and the base alone is exact). */
    private fun historyTotals(): Pair<Long, Long> =
        synchronized(trafficLock) {
            (sessionBaseUp +
                sessionLastUp.coerceAtLeast(0)) to
                (sessionBaseDown +
                    sessionLastDown.coerceAtLeast(0))
        }

    /** Finalize the open segment, if any. Idempotent:
     *  the start stamp clears, so a second teardown /
     *  rollover cannot record the segment twice. Exit
     *  and ping refresh from live info when it still
     *  describes this segment (same method live). */
    private fun finalizeHistorySegment() {
        val startMs = historySegStartMs
        val methodId = historySegMethodId
        if (startMs <= 0 || methodId == null) return
        historySegStartMs = 0L
        historySegMethodId = null
        val info = VpnState.info.value
        // activeByeDpi alone is not proof: it clears
        // only in teardown, so a ByeDPI segment rolled
        // into a tunnel winner would inherit the new
        // exit/ping. The published method must match.
        val liveSameMethod =
            (activeCandidate?.id == methodId &&
                info.methodNameRes ==
                activeCandidate?.plainNameRes) ||
                (methodId == "byedpi" && activeByeDpi &&
                    info.methodNameRes ==
                    R.string.method_byedpi)
        val (totalUp, totalDown) = historyTotals()
        try {
            Prefs.recordSession(
                methodId = methodId,
                exitCountry = if (liveSameMethod) {
                    info.exitCountry ?: historySegExit
                } else {
                    historySegExit
                },
                pingMs = if (liveSameMethod) {
                    info.pingMs ?: historySegPingMs
                } else {
                    historySegPingMs
                },
                startMs = startMs,
                durationMs =
                    System.currentTimeMillis() - startMs,
                bytesUp = (totalUp - historySegBaseUp)
                    .coerceAtLeast(0),
                bytesDown = (totalDown - historySegBaseDown)
                    .coerceAtLeast(0),
            )
        } catch (_: Throwable) {
        }
        historySegExit = null
        historySegPingMs = 0L
    }

    /** Open a segment for the now-live method. Called
     *  from startStats (connect winners) and failover
     *  (in-place switch); any previous segment is
     *  finalized first with its own byte delta. */
    private fun rollHistorySegment() {
        finalizeHistorySegment()
        val methodId = activeCandidate?.id
            ?: if (activeByeDpi) "byedpi" else null
            ?: return
        val info = VpnState.info.value
        val (totalUp, totalDown) = historyTotals()
        historySegStartMs = System.currentTimeMillis()
        historySegMethodId = methodId
        historySegExit = info.exitCountry
        historySegPingMs = info.pingMs ?: 0L
        historySegBaseUp = totalUp
        historySegBaseDown = totalDown
    }

    /** Current core counters, same source pick as stats. */
    private fun currentTrafficCounters(): Pair<Long, Long>? = try {
        when {
            activeCandidate?.kind?.isOpenVpn == true -> {
                val stats = try {
                    openVpnRoute.stats()
                } catch (_: Throwable) {
                    null
                }
                (stats?.tunBytesIn ?: 0L) to
                    (stats?.tunBytesOut ?: 0L)
            }
            activeCandidate?.kind ==
                CandidateKind.SSTP_VPNGATE -> {
                val stats = sstpRoute.stats()
                stats.tunBytesIn to stats.tunBytesOut
            }
            activeCandidate?.kind ==
                CandidateKind.SOFTETHER_VPNGATE -> {
                val stats = softEtherRoute.stats()
                stats.tunBytesIn to stats.tunBytesOut
            }
            else -> tun2Socks?.let {
                it.bytesUp.get() to it.bytesDown.get()
            }
        }
    } catch (_: Throwable) {
        null
    }

    /**
     * Fold the outgoing core's counters into the session
     * base (v0.7.3), reading the live counters when the
     * core is still readable and falling back to the
     * last sample. Idempotent: last resets to -1, so a
     * second teardown cannot double-count.
     */
    private fun foldSessionTraffic() {
        synchronized(trafficLock) {
            if (!sessionTrafficActive) return
            sessionTrafficActive = false
            // Short session (v0.7.5): never sampled,
            // sessionLast still -1 — fold the live
            // counters below instead of dropping the
            // whole session's traffic.
            if (sessionLastUp < 0 && sessionLastDown < 0) {
                val (up, down) = currentTrafficCounters()
                    ?: (0L to 0L)
                sessionBaseUp += up.coerceAtLeast(0)
                sessionBaseDown += down.coerceAtLeast(0)
                return
            }
            val (up, down) = currentTrafficCounters()
                ?: (sessionLastUp.coerceAtLeast(0) to
                    sessionLastDown.coerceAtLeast(0))
            // A counter below the last sample already
            // reset (in-place recovery the stats job
            // had not seen): the sample is the old
            // core's total and the live value is the
            // new core's — teardown stops that core
            // too, so fold both.
            sessionBaseUp += if (up < sessionLastUp) {
                sessionLastUp + up
            } else {
                up
            }
            sessionBaseDown += if (down < sessionLastDown) {
                sessionLastDown + down
            } else {
                down
            }
            sessionLastUp = -1L
            sessionLastDown = -1L
        }
    }
    @Volatile private var lastNotifText: String? = null
    // Serializes ongoing-notification writes: the stats
    // job (speed) raced failover/reconnect/shutdown
    // writers and could resurrect a frozen speed
    // notification over the reconnecting one.
    private val notifLock = Any()

    private fun startStats() {
        // History segment for this winner (finalizes
        // any previous segment with its byte delta).
        rollHistorySegment()
        Prefs.clearRestoreAttempts()
        synchronized(trafficLock) {
            sessionTrafficActive = true
        }
        // Every (re)connect restarts the session clock: keeping the
        // old value across a reconnect made the notification
        // chronometer count the dead session too (audit).
        VpnState.updateInfo {
            it.copy(
                connectedSinceMs = System.currentTimeMillis(),
                reconnecting = false,
            )
        }
        val generation = connectGeneration
        statsJob?.cancel()
        statsJob = scope.launch {
            var emaUp = 0.0
            var emaDown = 0.0
            var lastAt = System.currentTimeMillis()
            var lastPublishedUp = -1L
            var lastPublishedDown = -1L
            var idleStreak = 0
            var lastRawUp = -1L
            var lastRawDown = -1L
            var lastNotifAtMs = 0L
            while (isActive && !cancelled.get() &&
                generation == connectGeneration
            ) {
                // Screen-off nobody reads the speed
                // (v0.7.19): 5 s cadence instead of 1 s;
                // totals stay exact (counters, not sums
                // of samples), only the display lags.
                // Screen-off AND idle (idle audit):
                // 15 s — counters unchanged, speed zero,
                // nothing to display; the first sample
                // after traffic resumes is still exact.
                delay(
                    when {
                        screenOff() && idleStreak >= 2 ->
                            15_000
                        screenOff() -> 5_000
                        batteryConstrainedCached() -> 3_000
                        // Idle cadence (v0.7.23): counters
                        // unchanged for 5+ samples = no
                        // traffic to display; 5 s until
                        // bytes move again.
                        idleStreak >= 5 -> 5_000
                        else -> 1_000
                    },
                )
                if (generation != connectGeneration) break
                try {
                    // OpenVPN: core TUN counters (in=up, out=down).
                    // Aether/Tor/ByeDPI: Tun2Socks payload counters.
                    // OpenVPN routes (Gate + VPNBook, v0.6.5):
                    // core TUN counters. VPNBook used to fall
                    // through to the Tun2Socks branch and its
                    // speed/total froze at zero.
                    val (up, down) =
                        currentTrafficCounters() ?: continue
                    idleStreak = if (up == lastRawUp &&
                        down == lastRawDown
                    ) {
                        idleStreak + 1
                    } else {
                        lastRawUp = up
                        lastRawDown = down
                        0
                    }
                    // Generation recheck INSIDE the
                    // traffic lock, before any fold /
                    // sessionLast write (v0.7.4): a
                    // teardown that folded and reset
                    // mid-sample used to be overwritten
                    // by this job's stale sessionLast,
                    // double-counting the old core in
                    // the next session. Teardown folds
                    // under the same lock, so either
                    // this write lands first (and the
                    // fold includes it) or the recheck
                    // sees the new generation and
                    // nothing is written.
                    val totals = synchronized(trafficLock) {
                        if (generation != connectGeneration) {
                            null
                        } else {
                            val now =
                                System.currentTimeMillis()
                            val elapsedSec =
                                ((now - lastAt) / 1000.0)
                                    .coerceAtLeast(0.1)
                            if (sessionLastUp < 0) {
                                sessionLastUp = up
                                sessionLastDown = down
                            }
                            // Counter reset (route switch
                            // / in-place recovery): fold
                            // old totals into the session
                            // base instead of dropping to 0.
                            if (up < sessionLastUp) {
                                sessionBaseUp += sessionLastUp
                            }
                            if (down < sessionLastDown) {
                                sessionBaseDown +=
                                    sessionLastDown
                            }
                            val rawUp =
                                ((up - sessionLastUp)
                                    .coerceAtLeast(0) /
                                    elapsedSec)
                            val rawDown =
                                ((down - sessionLastDown)
                                    .coerceAtLeast(0) /
                                    elapsedSec)
                            // EMA smoothing: no 1 s
                            // jitter/flicker in UI/notif.
                            // EMA tau from elapsed dt
                            // (v0.7.13): fixed 0.35 at 3 s
                            // cadence lagged 3x longer.
                            val alpha = 1.0 - kotlin.math.exp(
                                -elapsedSec / 2.0,
                            )
                            emaUp = if (emaUp == 0.0) {
                                rawUp
                            } else {
                                emaUp * (1 - alpha) +
                                    rawUp * alpha
                            }
                            emaDown = if (emaDown == 0.0) {
                                rawDown
                            } else {
                                emaDown * (1 - alpha) +
                                    rawDown * alpha
                            }
                            if (rawUp == 0.0 && emaUp < 1024) {
                                emaUp = 0.0
                            }
                            if (rawDown == 0.0 && emaDown < 1024) {
                                emaDown = 0.0
                            }
                            val totalUp = sessionBaseUp + up
                            val totalDown =
                                sessionBaseDown + down
                            // Idle skip (v0.7.19): publishing
                            // identical totals+zero speed
                            // every second woke every
                            // StateFlow collector (UI
                            // recompose) for nothing.
                            if (totalUp != lastPublishedUp ||
                                totalDown != lastPublishedDown ||
                                emaUp > 0.0 || emaDown > 0.0
                            ) {
                                lastPublishedUp = totalUp
                                lastPublishedDown = totalDown
                                VpnState.updateInfo {
                                    it.copy(
                                        bytesUp = totalUp,
                                        bytesDown = totalDown,
                                        upBps = emaUp.toLong(),
                                        downBps = emaDown.toLong(),
                                    )
                                }
                            }
                            sessionLastUp = up
                            sessionLastDown = down
                            lastAt = now
                            totalUp to totalDown
                        }
                    } ?: break
                    val (totalUp, totalDown) = totals
                    // v2rayNG-style persistent notification with live
                    // speed (Farham's request). Loop cadence is 1 s
                    // (3 s battery-constrained) — no extra wakeups.
                    // Not while reconnecting (v0.7.11 audit):
                    // the speed notification overwrote the
                    // reconnecting one during failover.
                    // Screen-off notification throttle
                    // (idle audit): with traffic flowing
                    // the speed text changed every 5 s
                    // sample, re-posting the notification
                    // (SystemUI wake) all night for a
                    // shade nobody opens. 30 s screen-off;
                    // screen-on keeps the live cadence and
                    // the first sample after wake updates
                    // at once (lastNotifAtMs is old then).
                    val notifDue = !screenOff() ||
                        System.currentTimeMillis() -
                        lastNotifAtMs >= 30_000
                    if (notifDue &&
                        generation == connectGeneration &&
                        VpnState.state.value ==
                        ConnectionState.CONNECTED &&
                        !VpnState.info.value.reconnecting
                    ) {
                        lastNotifAtMs =
                            System.currentTimeMillis()
                        updateSpeedNotification(
                            upBps = VpnState.info.value.upBps,
                            downBps = VpnState.info.value.downBps,
                            totalUp = totalUp, totalDown = totalDown,
                        )
                    }
                } catch (e: CancellationException) {
                    throw e
                } catch (_: Throwable) {
                }
            }
        }
    }

    // ------------------------------------------------------------- stop

    private fun stopTunnel(userInitiated: Boolean) {
        if (userInitiated) {
            stopBlockingTun()
            userStopped.set(true)
            // User stop ends the persisted session
            // (v0.7.8): a later sticky/always-on restart
            // must not resurrect what the user turned off.
            Prefs.clearPersistedSession()
        }
        if (VpnState.state.value != ConnectionState.DISCONNECTED) {
            DiagLog.log(if (userInitiated) "disconnect tapped" else "connection stopped")
        }
        if (userInitiated) {
            reconnectLoopActive = false
            reconnectEpoch++
            // Learned Iran-domain answers are session
            // memory only; forget them with the session.
            IranRoutes.clearLearned()
            try { networkKeepJob?.cancel() } catch (_: Throwable) {}
            try { networkCheckJob?.cancel() } catch (_: Throwable) {}
            try { reconnectJob?.cancel() } catch (_: Throwable) {}
        }
        // Inside a reconnect loop, a failed attempt only
        // tears the tunnel down; the loop (and foreground
        // service) survives for the next attempt.
        teardownConnection(
            stopService = userInitiated || !reconnectLoopActive,
        )
        if (userInitiated) {
            // v0.7.20 audit: DNS helper (DoQ keepalive
            // 15s) must not idle forever after disconnect.
            try {
                app.wallweb.vpn.dns.DnsHelperProcess.stop()
            } catch (_: Throwable) {}
        }
    }

    /** Run core stops in parallel on daemon threads;
     *  [onDone] fires once after all finish. A sequential
     *  teardown stacked every core's stop wait behind the
     *  slowest unrelated core. */
    private fun runParallelStops(
        stops: List<() -> Unit>,
        onDone: (() -> Unit)? = null,
    ) {
        if (stops.isEmpty()) {
            onDone?.invoke()
            return
        }
        val latch = java.util.concurrent.CountDownLatch(stops.size)
        stops.forEach { stop ->
            Thread({
                try {
                    stop()
                } catch (_: Throwable) {
                } finally {
                    latch.countDown()
                }
            }, "wallweb-core-stop").apply { isDaemon = true }.start()
        }
        if (onDone != null) {
            Thread({
                try {
                    latch.await()
                } catch (_: Throwable) {
                }
                onDone()
            }, "wallweb-teardown").apply { isDaemon = true }.start()
        }
    }

    /**
     * Tear the tunnel down. With stopService=false the foreground service
     * stays alive so a network-change reconnect can start immediately.
     */
    private fun teardownConnection(stopService: Boolean) {
        // Atomic vs TUN establishment (see beginGeneration).
        synchronized(blockingLock) { ++connectGeneration }
        teardownInFlight.incrementAndGet()
        // Cancel EVERY outstanding generation: their flags
        // are never reset, so superseded blocking loops
        // (proof/Tor/ByeDPI) abort instead of reviving
        // under the successor starter.
        generationCancelled.values.forEach { it.set(true) }
        cancelled.set(true)
        try { choiceDeferred?.cancel() } catch (_: Throwable) {}
        choiceDeferred = null
        try { connectJob?.cancel() } catch (_: Throwable) {}
        connectJob = null
        try { monitorJob?.cancel() } catch (_: Throwable) {}
        monitorJob = null
        try { statsJob?.cancel() } catch (_: Throwable) {}
        statsJob = null
        // Fold BEFORE the forwarder/core stops (v0.7.3):
        // a reconnect keeps the session totals, the new
        // core's counters then add on top of the base.
        foldSessionTraffic()
        // The segment ended with this teardown (final
        // stop, switch or reconnect gap alike): record
        // it now, while the folded totals are exact and
        // before the stopService base reset below. A
        // successor segment opens in startStats.
        finalizeHistorySegment()
        try { tun2Socks?.stop() } catch (_: Throwable) {}
        tun2Socks = null
        try { dnsForwarder?.stop() } catch (_: Throwable) {}
        dnsForwarder = null
        try { tunFd?.close() } catch (_: Throwable) {}
        tunFd = null
        torProven = false
        torOverWarp = false
        // Core stops can block (process wait, Tor control
        // SHUTDOWN) and teardown may run on the main thread:
        // stop cores async, IN PARALLEL. TUN is already
        // closed above, so user traffic stops immediately
        // (placeholder re-arms in the gate/reconnect).
        // Every stop is token/identity-guarded and runs
        // UNCONDITIONALLY (instant-switch audit): the old
        // connectGeneration-equality check skipped stops
        // once a successor generation began, leaking the
        // old Tor/OpenVPN/SSTP/SoftEther/Xray core forever
        // when the successor never touched that singleton
        // (switch to DNS-only/config). Token atomicity is
        // the real guard: a successor start bumps the
        // route token, so stopIfCurrent(old) no-ops; a
        // successor that has not started that route yet
        // simply finds it stopped. Sequential stops also
        // stacked Tor 3 s + OpenVPN 3 s + Xray 4 s behind
        // each other, delaying the one core a same-core
        // switch actually waits on.
        val byeToStop = byeDpi
        byeDpi = null
        val torToStop = if (::torEngine.isInitialized) torEngine else null
        val openVpnToStop =
            if (::openVpnRoute.isInitialized) openVpnRoute else null
        val sstpToStop = if (::sstpRoute.isInitialized) sstpRoute else null
        val softEtherToStop =
            if (::softEtherRoute.isInitialized) softEtherRoute else null
        val xrayToStop =
            if (::xrayProcess.isInitialized) xrayProcess else null
        val torToken = torToStop?.sessionToken
        val openVpnToken = openVpnToStop?.sessionToken
        val sstpToken = sstpToStop?.sessionToken
        val softEtherToken = softEtherToStop?.sessionToken
        val xrayToken = xrayToStop?.sessionToken
        if (::aether.isInitialized) aether.stopAsync()
        if (::amneziaWg.isInitialized) amneziaWg.stopAsync()
        runParallelStops(
            listOf(
                {
                    if (torToken != null) {
                        torToStop?.stopIfCurrent(torToken)
                    }
                },
                {
                    if (openVpnToken != null) {
                        openVpnToStop?.stopIfCurrent(
                            openVpnToken, waitMs = 3_000,
                        )
                    }
                },
                {
                    if (sstpToken != null) {
                        sstpToStop?.stopIfCurrentToken(sstpToken)
                    }
                },
                {
                    if (softEtherToken != null) {
                        softEtherToStop?.stopIfCurrentToken(
                            softEtherToken,
                        )
                    }
                },
                {
                    if (xrayToken != null) {
                        xrayToStop?.stopIfCurrent(xrayToken)
                    }
                },
                { byeToStop?.stop() },
            ),
        ) {
            teardownInFlight.decrementAndGet()
        }
        activeCandidate = null
        if (stopService && !reconnectLoopActive) {
            // Final teardown drops the kill-switch
            // placeholder (cores audit PART A): a failed
            // first connect / final failure used to leave
            // it armed while state said DISCONNECTED and
            // the service stopped. Reconnect exhaustion
            // keeps it on purpose (no teardown there);
            // user Disconnect already dropped it above.
            stopBlockingTun()
            clearSessionSnapshots()
        }
        if (stopService) {
            // DNS helper stop in teardown (v0.7.23):
            // final teardown only — reconnect gaps keep
            // it for bootstrap/encrypted DNS.
            try {
                app.wallweb.vpn.dns.DnsHelperProcess.stop()
            } catch (_: Throwable) {}
        }
        if (stopService) activeConfig = null
        activeByeDpi = false
        activeByeDpiStrategy = null
        if (stopService) {
            synchronized(trafficLock) {
                sessionBaseUp = 0L
                sessionBaseDown = 0L
                sessionLastUp = -1L
                sessionLastDown = -1L
                sessionTrafficActive = false
            }
            lastNotifText = null
        }
        // State honesty (v0.7.23): a teardown inside a
        // switch/reconnect is CONNECTING (blocking TUN
        // or the next attempt owns traffic), never a
        // DISCONNECTED flash that reads as "direct now".
        VpnState.set(
            if (stopService) {
                ConnectionState.DISCONNECTED
            } else {
                ConnectionState.CONNECTING
            },
        )
        if (stopService) {
            try { stopForeground(STOP_FOREGROUND_REMOVE) } catch (_: Throwable) {}
            try { stopSelf() } catch (_: Throwable) {}
        }
    }

    // ------------------------------------------------------- config section

    // ------------------------------------------- config/chain methods

    private data class ConfigTryResult(
        val probe: TunnelProbe?,
        val failureReasonRes: Int? = null,
        val hopUp: Boolean = false,
        /** Proven exit even on country mismatch, so the
         *  catalog learns the row's real exit country. */
        val exitCountry: String? = null,
        /** Xray log proved a deterministic handshake
         *  failure (TLS cert verify, REALITY auth, WS
         *  upgrade rejected): endpoint evidence for the
         *  blacklist, but NOT a network proof timeout —
         *  it must not count toward consecutive-timeout
         *  refresh triggers or be retried as transient. */
        val deterministicFailure: Boolean = false,
        /** Exact cores this try started (instant-switch
         *  cleanup stops only these, never a successor's). */
        val xrayToken: Int? = null,
        val hopAetherToken: Any? = null,
        val hopAmneziaToken: Any? = null,
    )

    private fun normalizeCountry(code: String?): String? =
        code?.uppercase()?.let { if (it == "UK") "GB" else it }

    /**
     * Chain first hop: MASQUE h2 -> MASQUE h3 ->
     * WireGuard (MASQUE priority, v0.7.58; WG is only
     * the fallback carrier). Same carrier exception as
     * the ladders: on a network where h3 is proven and
     * h2 is not (or h2 just failed), h3 leads. Hop
     * budgets are the trimmed ladder caps, and a hop
     * that failed minutes ago on this network gets the
     * recent-fail leash instead of re-burning its full
     * budget on every chain reconnect. Leaves Aether
     * running on success. IO.
     */
    private suspend fun startChainFirstHop(
        generation: Int,
        deadlineMs: Long =
            System.currentTimeMillis() + 240_000,
        masqueOnly: Boolean = false,
    ): ProbeResult? {
        // Hop only needs nearest WARP (v1.0.2 CA log:
        // h3 hop held the chain ~1 min): proven hops
        // land in seconds, cached ring faster.
        val allHops = if (masqueH3Preferred(generation)) {
            listOf(
                Candidates.masqueH3 to 20_000L,
                Candidates.masqueH2 to 20_000L,
                Candidates.wireGuard to 25_000L,
            )
        } else {
            listOf(
                Candidates.masqueH2 to 20_000L,
                Candidates.masqueH3 to 20_000L,
                Candidates.wireGuard to 25_000L,
            )
        }
        // Explicit chain = MASQUE first hop, no
        // WireGuard substitution.
        val hops = if (masqueOnly) {
            allHops.filter {
                it.first.id != Candidates.wireGuard.id
            }
        } else {
            allHops
        }
        for ((hopIndex, hopPair) in hops.withIndex()) {
            val (hopCandidate, nominalBudget) = hopPair
            if (stale(generation)) return null
            // The h3 hop already fell back to h2 inside
            // tryCandidate and both failed: do not burn
            // the h2 hop budget re-proving it.
            if (hopCandidate.id == Candidates.masqueH2.id &&
                masqueH2FailedGeneration == generation &&
                System.currentTimeMillis() -
                masqueH2FailedAtMs < 120_000
            ) {
                DiagLog.log(
                    "chain hop masque_h2 skipped",
                    "already failed this generation",
                )
                continue
            }
            // Cap by remaining, reserving time for the
            // config proof after the hop (v0.6.6).
            val remaining = deadlineMs -
                System.currentTimeMillis()
            val leashed = if (
                hopIndex < hops.lastIndex &&
                recentlyFailed(hopCandidate.id)
            ) {
                minOf(nominalBudget, RECENT_FAIL_BUDGET_MS)
            } else {
                nominalBudget
            }
            val budget = minOf(
                leashed, remaining - 20_000,
            )
            if (budget < 5_000) {
                DiagLog.log(
                    "chain stage first-hop deadline",
                    "remaining=${remaining}ms",
                )
                return null
            }
            DiagLog.log(
                "chain stage first-hop trying",
                "hop=${hopCandidate.id} budget=${budget}ms",
            )
            val hop = captureCoreTokens(
                tryCandidate(hopCandidate, budget, generation),
                generation,
            )
            if (stale(generation)) {
                // Superseded hop: teardown's token stops
                // own the exact core; never stop whatever
                // core the successor started meanwhile.
                return null
            }
            if (hop.success) clearRouteFailure(hop.candidate.id)
            val hopCoreRunning =
                (hop.aetherToken != null &&
                    aether.processToken === hop.aetherToken &&
                    aether.isRunning) ||
                    (hop.amneziaToken != null &&
                        amneziaWg.processToken ===
                            hop.amneziaToken &&
                        amneziaWg.isRunning)
            if (hop.success && hopCoreRunning) {
                DiagLog.log(
                    "chain stage first-hop ok",
                    "hop=${hopCandidate.id} ping=${hop.latencyMs}ms " +
                        "exit=${hop.exitCountry}",
                )
                return hop
            }
            markRouteFailed(hopCandidate.id)
            DiagLog.log(
                "chain stage first-hop failed",
                "hop=${hopCandidate.id} reason=${hop.failureReasonRes}",
            )
            // Exact-core cleanup (a WG hop must not leave
            // AmneziaWG running nor stop a successor Aether).
            stopRoute(hop)
        }
        return null
    }

    /**
     * One config connect attempt (direct or chain), proof
     * before TUN: HTTPS through Xray SOCKS + exit country must
     * match the expected/config country (mismatch = reject,
     * never fake). DNS inside Xray routes via the proxy
     * outbound (builder dns tag), or via the chain hop in
     * chain mode (DoH through the hop; routing it through
     * the config outbound is circular — see builder).
     * Leaves cores running on success.
     * IO dispatcher.
     */
    private suspend fun tryConfigOnce(
        item: CheckedConfig?,
        config: V2RayConfig,
        chain: Boolean,
        generation: Int,
        expectedCountry: String?,
        hopAlreadyUp: Boolean,
        deadlineMs: Long =
            System.currentTimeMillis() + 240_000,
        proofBudgetMs: Long = 25_000,
        // Per-probe cap inside the proof budget: a dead
        // endpoint hangs the trace for the whole cap, so
        // direct failover probes cap at 3 s (a working
        // config proves in ~2 s even cold); chain keeps
        // 4 s for the extra hop.
        probeTimeoutMs: Long = 4_000,
    ): ConfigTryResult {
        if (!xrayProcess.binaryPresent()) {
            DiagLog.log("config stage failed", "xray binary missing")
            return ConfigTryResult(null, R.string.probe_fail_core)
        }
        var hopUp = hopAlreadyUp &&
            (aether.isRunning || amneziaWg.isRunning)
        var hopAetherToken: Any? = null
        var hopAmneziaToken: Any? = null
        if (chain && !hopUp) {
            val hop = startChainFirstHop(
                generation, deadlineMs,
                // Explicit chain (methods list OR Configs
                // toggle) is MASQUE-first only (1.1): no
                // WireGuard hop substitution.
                masqueOnly = true,
            )
            if (hop == null) {
                return ConfigTryResult(
                    null, R.string.probe_fail_chain_hop,
                )
            }
            hopUp = true
            hopAetherToken = hop.aetherToken
            hopAmneziaToken = hop.amneziaToken
        } else if (chain && hopUp) {
            hopAetherToken = aether.processToken
            hopAmneziaToken = amneziaWg.processToken
        }
        // Deadline-threaded resolve (v0.7.4): capped
        // at 6 s and always leaving 4 s of the
        // caller's budget for the Xray proof below —
        // an unbounded resolve could eat the whole
        // method budget before Xray even started.
        // (Catalog rows normally carry a resolved IP;
        // this path is the rare unresolved row, and a
        // DoH race that has not answered in 6 s is a
        // dead name for failover purposes.)
        // DIRECT mode + null = FAIL the try (core audit
        // P1): Xray would hand the hostname to the Go
        // system dialer = Android's local/filtered
        // resolver (leak + poisoned answer + private-IP
        // rebinding past the non-public check). The
        // builder's DoH section does not resolve the
        // proxy server's own name. Chain mode is safe:
        // the name is resolved by Aether inside WARP.
        // v0.7.31: chain mode must NOT resolve locally at
        // all (leak + wasted budget); Aether resolves the
        // hostname inside WARP.
        val serverIp = if (chain) {
            item?.serverIp
        } else {
            item?.serverIp
                ?: app.wallweb.vpn.configs.IpInfoLookup
                    .resolveServerIp(
                    this, config.server,
                    deadlineMs = minOf(
                        deadlineMs - 4_000,
                        System.currentTimeMillis() + 6_000,
                    ),
                )
        }
        if (!chain && serverIp == null) {
            DiagLog.log(
                "config stage resolve failed",
                "name=${config.name} server=${config.server} " +
                    "direct mode refuses system-resolver fallback",
            )
            return ConfigTryResult(
                null, R.string.probe_fail_dns_resolve, hopUp,
            )
        }
        DiagLog.log(
            "config stage resolved",
            "name=${config.name} protocol=${config.protocol} " +
                "network=${config.network} " +
                "security=${config.security} " +
                "server=${config.server}:${config.port} " +
                "serverIp=$serverIp chain=$chain " +
                "expectedCountry=${expectedCountry ?: "best-any-non-IR"}",
        )
        // Per-candidate builder failure (v0.7.26): one
        // poisoned row must skip, not kill all 10 tries.
        val json = try {
            XrayConfigBuilder.build(
            config, Config.XRAY_SOCKS_PORT,
            // Chain dials by hostname (v0.7.26): Aether
            // resolves inside WARP; a locally-resolved IP
            // is anycast-wrong-country and leaks the name
            // to the local resolver path.
            serverIpOverride = if (chain) null else serverIp,
            chainSocksPort = if (chain) {
                Config.AETHER_SOCKS_PORT
            } else {
                null
            },
            dnsDohUrl = dnsService().dohUrl?.let {
                // Xray dials DoH by name through the
                // outbound; use IP-literal form when the
                // service has one to avoid a DNS bootstrap.
                val ip = dnsService().dohIp
                if (ip != null) {
                    "https://$ip/dns-query"
                } else it
            },
            dnsPrimary = dnsService().primary,
            )
        } catch (t: Throwable) {
            DiagLog.log(
                "config stage builder failed",
                "name=${config.name} error=$t",
            )
            return ConfigTryResult(
                null, R.string.probe_fail_core, hopUp,
            )
        }
        val xrayStarted = startCoreIfCurrent(generation) {
            xrayProcess.start(json)
        }
        if (xrayStarted != true) {
            DiagLog.log(
                "config stage xray-start-failed",
                "name=${config.name} tail=${xrayProcess.logTail().takeLast(3)}",
            )
            return ConfigTryResult(
                null,
                if (stale(generation)) {
                    R.string.probe_fail_timeout
                } else {
                    R.string.probe_fail_core
                },
                hopUp,
                xrayToken = xrayProcess.sessionToken,
                hopAetherToken = hopAetherToken,
                hopAmneziaToken = hopAmneziaToken,
            )
        }
        val xrayToken = xrayProcess.sessionToken
        DiagLog.log(
            "config stage xray-started",
            "name=${config.name} proving through SOCKS chain=$chain",
        )
        // Proof loop bounded by the caller's deadline
        // (v0.6.6), each probe capped by what remains.
        val deadline = minOf(
            System.currentTimeMillis() + proofBudgetMs, deadlineMs,
        )
        var result: TunnelProbe? = null
        while (System.currentTimeMillis() < deadline &&
            !stale(generation)
        ) {
            val remaining = deadline -
                System.currentTimeMillis()
            val attempt = TunnelProber.probeOnce(
                timeoutMs = minOf(probeTimeoutMs, remaining)
                    .coerceAtLeast(500).toInt(),
                port = Config.XRAY_SOCKS_PORT,
                fastAccept = true,
                configProof = true,
            )
            if (attempt.success) {
                result = attempt
                break
            }
            if (!xrayProcess.isRunning) break
            val delayMs = minOf(
                50L,
                deadline - System.currentTimeMillis(),
            )
            if (delayMs <= 0) break
            delay(delayMs)
        }
        if (result == null || !result.success) {
            val tail = xrayProcess.logTail()
            DiagLog.log(
                "config stage proof failed",
                app.wallweb.vpn.ErrorCodes.tag(
                    app.wallweb.vpn.ErrorCodes.PROOF_FAILED,
                ) + " name=${config.name} chain=$chain " +
                    "tail=${tail.takeLast(3)}",
            )
            val coreDied = !xrayProcess.isRunning
            // Deterministic handshake failures read in
            // the core log (cert mismatch on WS/TLS rows
            // was the v0.7.63 pattern): the endpoint can
            // never prove as configured, whatever the
            // network does. Classify it so the caller
            // blacklists/marks the row without counting
            // a network proof timeout.
            val tailText = tail.joinToString("\n").lowercase()
            val deterministic = !coreDied && (
                "certificate" in tailText ||
                    "failed to verify" in tailText ||
                    "tls handshake" in tailText ||
                    "reality" in tailText &&
                    ("handshake" in tailText ||
                        "authentication" in tailText) ||
                    "websocket" in tailText &&
                    ("403" in tailText || "404" in tailText ||
                        "bad handshake" in tailText)
                )
            xrayProcess.stopIfCurrent(xrayToken)
            return ConfigTryResult(
                null,
                if (coreDied) {
                    R.string.probe_fail_core
                } else {
                    R.string.probe_fail_timeout
                },
                hopUp,
                deterministicFailure = deterministic,
                xrayToken = xrayToken,
                hopAetherToken = hopAetherToken,
                hopAmneziaToken = hopAmneziaToken,
            )
        }
        if (!xrayProcess.isRunning || (chain && !aether.isRunning)) {
            DiagLog.log(
                "config stage proof rejected",
                "xrayRunning=${xrayProcess.isRunning} chain=$chain",
            )
            xrayProcess.stopIfCurrent(xrayToken)
            return ConfigTryResult(
                null, R.string.probe_fail_core, hopUp,
                xrayToken = xrayToken,
                hopAetherToken = hopAetherToken,
                hopAmneziaToken = hopAmneziaToken,
            )
        }
        // Exit proof (v0.6.5): a PINNED country must match the
        // real exit exactly; Best/Auto (no pin) accepts any
        // non-IR exit — the catalog country is where the server
        // IP geolocates, anycast/CDN exits legitimately differ,
        // and rejecting them killed working best configs.
        // IR exit is never a foreign config success.
        val expected = normalizeCountry(expectedCountry)
        val exit = normalizeCountry(result.exitCountry)
        if (exit == null || exit == "IR" ||
            ExitPolicy.isExcluded(exit) ||
            (expected != null && exit != expected)
        ) {
            DiagLog.log(
                "config stage exit mismatch",
                "name=${config.name} expected=$expected " +
                    "exit=$exit exitIp=${result?.exitIp} chain=$chain",
            )
            xrayProcess.stopIfCurrent(xrayToken)
            return ConfigTryResult(
                null,
                if (exit == "IR") {
                    R.string.probe_fail_exit_ir
                } else {
                    R.string.probe_fail_exit_mismatch
                },
                hopUp,
                exitCountry = exit,
                xrayToken = xrayToken,
                hopAetherToken = hopAetherToken,
                hopAmneziaToken = hopAmneziaToken,
            )
        }
        // Ping = median HTTPS real delay, measured now
        // that proof+exit passed (proof was fast-accept:
        // its cold duration is not ping). ~800 ms cap on
        // the connect path: proof already passed, ping
        // must not hold CONNECTED/TUN — an unmeasured
        // ping (—) is filled by the monitor's first
        // cycle. Ask mode keeps 2.5 s (ping is the
        // user's pick data). Bounded by the caller's
        // hard deadline either way.
        val pingCapMs = if (sessionAskAfterTest) {
            2_500L
        } else {
            300L
        }
        val measureDeadline = minOf(
            deadlineMs,
            System.currentTimeMillis() + pingCapMs,
        )
        if (measureDeadline - System.currentTimeMillis() >= 250 &&
            !stale(generation)
        ) {
            TunnelProber.measureRealDelayMs(
                port = Config.XRAY_SOCKS_PORT,
                deadlineMs = measureDeadline,
            )?.let { delay ->
                result = result.copy(
                    latencyMs = delay.ms,
                    measuredAtMs = delay.measuredAtMs,
                    samples = delay.samples,
                )
            }
        }
        DiagLog.log(
            "config stage final exit ok",
            "name=${config.name} ping=" +
                "${result?.latencyMs?.takeIf { result.pingMeasured } ?: -1}ms " +
                "exit=$exit exitIp=${result?.exitIp} chain=$chain",
        )
        return ConfigTryResult(
            result, null, hopUp,
            xrayToken = xrayToken,
            hopAetherToken = hopAetherToken,
            hopAmneziaToken = hopAmneziaToken,
        )
    }

    /**
     * Config transport shape rank for connect tries
     * (ACTIONABLE rank 1): TCP/443 shapes first —
     * Reality+Vision, then Reality/XHTTP-TLS, then
     * WS/httpupgrade/gRPC-TLS, then plain TCP-TLS, then
     * other TCP — and UDP transports (Hysteria2/KCP) last,
     * whatever their ping: UDP/QUIC is what filtering
     * kills first. Port 443 wins inside a shape. Stable
     * sort over the catalog ranking, so speed/reputation
     * order (rank 2) still decides inside a shape.
     */
    private fun configTransportRank(config: V2RayConfig): Int {
        // Shape 5 (x2 below): after every TCP shape.
        if (config.isUdpTransport) return 10
        val network = config.network.lowercase()
        val security = config.security.lowercase()
        val shape = when {
            security == "reality" &&
                config.flow.lowercase()
                    .contains("xtls-rprx-vision") -> 0
            security == "reality" ||
                (network in setOf("xhttp", "splithttp") &&
                    security == "tls") -> 1
            network in setOf(
                "ws", "websocket", "httpupgrade", "grpc",
            ) && security == "tls" -> 2
            security == "tls" -> 3
            else -> 4
        }
        val base = shape * 2 + if (config.port == 443) 0 else 1
        // Autopilot: transport shape that proved on this
        // network moves one step up (ordering only).
        val preferred = activeSnapshot?.let {
            app.wallweb.vpn.NetworkAutopilot
                .preferredConfigTransport(this, it)
        }
        val key = app.wallweb.vpn.NetworkAutopilot
            .configTransportKey(
                config.protocol, network, security,
                config.port,
            )
        return if (preferred == key) {
            (base - 1).coerceAtLeast(0)
        } else {
            base
        }
    }

    /**
     * Catalog pool re-ordered TCP/443-shape first, with
     * proof-retry diversity. The plain transport sort
     * undid candidatesFor's diversity cap: the first
     * tries could all share one server IP / SNI / source
     * (same provider, same burnt name) as long as they
     * shared the best shape, so one dead provider burned
     * the whole tries cap. Now the head is greedy over
     * the shape-sorted pool with caps of 1 per server IP,
     * 1 per SNI/host, 2 per /24 and 2 per source;
     * [alreadyTried] seeds the counts, because the pool
     * is re-read between attempts and a fresh greedy pass
     * would happily pick the same IP again under a
     * different endpoint. Deferred rows keep their shape
     * order in the tail — diversity reorders the head,
     * it never drops a candidate.
     */
    private fun tcpFirstPool(
        pool: List<CheckedConfig>,
        alreadyTried: List<CheckedConfig> = emptyList(),
    ): List<CheckedConfig> {
        val sorted = pool.sortedBy {
            configTransportRank(it.config)
        }
        fun ipKey(item: CheckedConfig): String =
            item.serverIp ?: item.config.server.lowercase()
        fun subnetKey(item: CheckedConfig): String {
            val ip = item.serverIp ?: return ipKey(item)
            val parts = ip.split(".")
            return if (parts.size == 4) {
                parts.take(3).joinToString(".")
            } else {
                ip
            }
        }
        fun sniKey(item: CheckedConfig): String =
            item.config.sni.lowercase()
                .ifEmpty {
                    item.config.host.lowercase()
                        .ifEmpty {
                            item.config.server.lowercase()
                        }
                }
        val perIp = mutableMapOf<String, Int>()
        val perSubnet = mutableMapOf<String, Int>()
        val perSni = mutableMapOf<String, Int>()
        val perSource = mutableMapOf<String, Int>()
        fun bump(item: CheckedConfig) {
            perIp[ipKey(item)] =
                (perIp[ipKey(item)] ?: 0) + 1
            perSubnet[subnetKey(item)] =
                (perSubnet[subnetKey(item)] ?: 0) + 1
            perSni[sniKey(item)] =
                (perSni[sniKey(item)] ?: 0) + 1
            perSource[item.config.source] =
                (perSource[item.config.source] ?: 0) + 1
        }
        alreadyTried.forEach { bump(it) }
        val head = mutableListOf<CheckedConfig>()
        val tail = mutableListOf<CheckedConfig>()
        for (item in sorted) {
            val crowded = (perIp[ipKey(item)] ?: 0) >= 1 ||
                (perSni[sniKey(item)] ?: 0) >= 1 ||
                (perSubnet[subnetKey(item)] ?: 0) >= 2 ||
                (perSource[item.config.source] ?: 0) >= 2
            if (head.size < 10 && crowded) {
                tail += item
            } else {
                head += item
                bump(item)
            }
        }
        return head + tail
    }

    /**
     * «اتصال کانفیگ» / «پروکسی زنجیره‌ای» method probe
     * (v0.6.4): shared catalog -> picked country (or best
     * overall) -> real-ping the untested head -> connect best
     * first, next config of the same country on failure
     * (bounded 5 tries / budget). Leaves the winner running.
     * IO dispatcher.
     */
    private suspend fun probeConfigMethod(
        candidate: Candidate,
        budgetMs: Long,
        generation: Int,
    ): ProbeResult {
        val startedAt = System.currentTimeMillis()
        val deadline = startedAt + budgetMs
        val chain = candidate.kind == CandidateKind.XRAY_CHAIN
        val country = if (chain) {
            sessionChainCountry
        } else {
            sessionConfigCountry
        }
        // Effective country: target-country mode pins
        // candidate.targetCountry, but an EXPLICIT
        // config/chain pick carries its country only
        // in the session pin above (candidates are
        // built from sessionTargetCountry alone).
        // The proof race + risk ranking below keyed
        // off targetCountry only, so explicit
        // config/chain + country proved configs one
        // by one sequentially while target mode raced
        // 16 in parallel. Key them off the effective
        // country; exit proof already enforces
        // [country] exactly either way.
        val effectiveCountry =
            candidate.targetCountry ?: country
        // Country-pinned: config tries run in
        // IP-risk order (lowest risk first, ping
        // tiebreak, unknown last), so the first proven
        // config is the lowest-risk proven config —
        // not whichever config happened to lead the
        // throughput ranking. Unpinned (best-any)
        // keeps the catalog order untouched.
        fun riskRanked(
            pool: List<CheckedConfig>,
        ): List<CheckedConfig> =
            if (effectiveCountry == null) {
                pool
            } else {
                pool.withIndex().sortedWith(
                    // Feasibility band first: lowest-risk
                    // PROVEN is the goal, but a known-risk
                    // tcpPing>900 row cannot pass proof
                    // inside any budget and must not lead
                    // the race ahead of feasible rows
                    // (unknown risk ranks last only inside
                    // the feasible band). Transport shape
                    // breaks risk ties before ping: the
                    // pool re-read + risk re-sort used to
                    // undo tcpFirstPool's shape/diversity
                    // order entirely.
                    compareBy<IndexedValue<CheckedConfig>> {
                        if (app.wallweb.vpn.configs
                                .ConfigRanking.proofFeasible(
                                    it.value,
                                    System.currentTimeMillis(),
                                )
                        ) 0 else 1
                    }.thenBy {
                        // Proven exit in the target country
                        // leads (v1.0.4): the 1.0.3 chain
                        // log ignored 6 just-proven CA rows
                        // (risk unknown = last) and burned
                        // 10 sequential tries on hint-only
                        // rows that all failed.
                        if (it.value.provenExitCountry
                                ?.equals(
                                    effectiveCountry,
                                    ignoreCase = true,
                                ) == true
                        ) 0 else 1
                    }.thenBy {
                        it.value.ipInfo?.riskScore
                            ?.takeIf { r -> r >= 0 }
                            ?: Int.MAX_VALUE
                    }.thenBy {
                        configTransportRank(it.value.config)
                    }.thenBy {
                        it.value.freshRealDelayMs()
                            ?: it.value.freshTcpPingMs()
                            ?: Long.MAX_VALUE
                    }.thenBy { it.index },
                ).map { it.value }
            }
        // Chain -> direct fallback (ACTIONABLE rank 1):
        // the WARP first hop is the fragile link (UDP/TCP
        // to Cloudflare under filtering). If it died on
        // this network recently, connect the config DIRECT
        // from the start; if it dies during this connect,
        // chainEffective flips below and the same pool
        // continues direct. The winner is then reported
        // as config_direct, never dressed as chain.
        var chainEffective = chain
        // Explicit chain pick is never substituted
        // with direct config (Farham rule).
        val explicitChain =
            chain && sessionLocationId == "chain"
        if (chain && !explicitChain &&
            chainHopDeadNetwork == activeNetworkKey &&
            System.currentTimeMillis() - chainHopDeadAtMs <
            600_000
        ) {
            chainEffective = false
            DiagLog.log(
                "chain hop recently dead, direct config",
                "network=$activeNetworkKey " +
                    "deadAgoMs=${System.currentTimeMillis() - chainHopDeadAtMs}",
            )
        }
        DiagLog.log(
            "config method start",
            "method=${candidate.id} chain=$chain " +
                "chainEffective=$chainEffective " +
                "country=${country ?: "best"} budget=${budgetMs}ms",
        )
        if (!xrayProcess.binaryPresent() ||
            (chainEffective && !aether.binaryFile().exists())
        ) {
            // Non-arm64 (core audit P1): never burn the
            // catalog/real-ping budget for a core that
            // cannot start on this device.
            return ProbeResult(
                candidate, success = false,
                failureReasonRes = R.string.probe_fail_core,
                connectDurationMs =
                    System.currentTimeMillis() - startedAt,
            )
        }
        // Chain first hop CONCURRENT with catalog load
        // (v0.7.13 speed): sequential hop+catalog wasted
        // the hop's whole connect time.
        val hopDeferred = if (chainEffective) {
            scope.async(Dispatchers.IO) {
                startChainFirstHop(
                    generation, deadline,
                    masqueOnly = explicitChain,
                )
            }
        } else null
        // Warm catalog first (v0.7.14): phone log burned
        // ~70 s waiting for the full check+country
        // pipeline although hundreds of alive, grouped
        // configs were already published. If enough
        // candidates for the picked country exist NOW,
        // connect from them and let the load finish in
        // the background; only a thin/empty pool waits.
        fun warmEnough(): Boolean {
            val pool = ConfigCatalog.candidatesFor(
                country,
                scope = if (chainEffective) "chain" else "direct",
            )
            // v0.7.16 (phone log SG): >=3 for a pinned
            // country never warmed when only 2 SG configs
            // were alive, so first connect waited 69 s for
            // the full pipeline then tried just those 2.
            // One alive candidate is enough to start; the
            // load keeps publishing and the try loop below
            // re-reads the pool between attempts.
            return if (country != null) {
                pool.size >= 1
            } else {
                pool.size >= 6
            }
        }
        if (!warmEnough()) {
            val waitDeadline = minOf(deadline, startedAt + 30_000)
            while (ConfigCatalog.loading &&
                !ConfigCatalog.loadComplete &&
                !warmEnough() &&
                System.currentTimeMillis() < waitDeadline &&
                !stale(generation)
            ) {
                delay(100)
            }
        }
        if (!warmEnough() &&
            (!ConfigCatalog.loadComplete ||
                ConfigCatalog.checked.isEmpty()) &&
            !stale(generation)
        ) {
            ConfigCatalog.ensureLoadedBlocking(this, deadline)
        }
        if (stale(generation)) {
            // Chain hop orphan guard (v0.7.23): the
            // concurrent first hop must not outlive a
            // cancelled/superseded connect.
            hopDeferred?.cancel()
            // Teardown token stops own the hop core.
            return ProbeResult(
                candidate, success = false,
                failureReasonRes = R.string.probe_fail_skipped,
                connectDurationMs =
                    System.currentTimeMillis() - startedAt,
            )
        }
        DiagLog.log(
            "config method catalog wait",
            "warm=${warmEnough()} complete=" +
                "${ConfigCatalog.loadComplete} waitedMs=" +
                "${System.currentTimeMillis() - startedAt}",
        )
        DiagLog.log(
            "config method catalog",
            ConfigCatalog.counters.logLine(),
        )
        // Stale-pool policy: a catalog restored from disk
        // with an old savedAt (or aged in memory) gets a
        // SHORT first phase, then one force-refresh and a
        // fresh phase inside the same method budget —
        // instead of burning the full tries cap on rotten
        // rows and failing every reconnect the same way.
        val staleCatalog = ConfigCatalog.isStaleForConnect()
        val veryStaleCatalog =
            ConfigCatalog.isVeryStaleForConnect()
        var catalogRefreshed = false
        // Concurrent connect refresh (v0.7.58 field log:
        // 110 s = 4 stale proof fails, THEN a ~53 s full
        // refresh, then more fails — all sequential).
        // The refresh now starts in the background while
        // the stale head is tried, its pipeline is the
        // connect-fast one (stage-capped, target-first),
        // and partial publishes join the pool between
        // attempts. One refresh per connect; it is left
        // to finish even on success/failure (bounded by
        // its own deadline) so the next connect starts
        // from a fresh catalog instead of replaying this.
        var refreshDeferred: Deferred<Boolean>? = null
        // True once the current try phase is the
        // post-refresh-launch phase (wider tries/cap);
        // phase 1 on a stale catalog stays short even
        // though the refresh is already running.
        var refreshPhaseArmed = false
        fun launchConnectRefresh(reason: String): Boolean {
            // Refresh is catalog-only network work; it
            // does not touch the Aether hop, so a live
            // chain hop no longer blocks it (v0.7.62:
            // stale chain pools never refreshed).
            if (catalogRefreshed || stale(generation)) {
                return false
            }
            val remainingMs =
                deadline - System.currentTimeMillis()
            // Stale+all-dead catalog must still
            // refresh (code 130, Taha log: 7.3 h stale,
            // 48/48 proof-dead, refresh skipped every
            // time at remaining<40 s): 18 s is enough
            // for a partial publish to land.
            if (remainingMs < 18_000) {
                DiagLog.log(
                    "config method refresh skipped",
                    "reason=$reason remainingMs=$remainingMs",
                )
                return false
            }
            catalogRefreshed = true
            DiagLog.log(
                "config method refresh launch",
                "reason=$reason stale=$staleCatalog " +
                    "ageMs=${ConfigCatalog.catalogAgeMs()} " +
                    "remainingMs=$remainingMs",
            )
            refreshDeferred = scope.async(Dispatchers.IO) {
                ConfigCatalog.refreshForConnectBlocking(
                    this@WallWebVpnService,
                    deadlineMs = minOf(
                        deadline - 8_000,
                        System.currentTimeMillis() + 32_000,
                    ),
                    reason = reason,
                    targetCountry = country,
                )
            }
            return true
        }
        DiagLog.log(
            "config method catalog age",
            "ageMs=${ConfigCatalog.catalogAgeMs()} " +
                "stale=$staleCatalog veryStale=$veryStaleCatalog " +
                "fromCache=${ConfigCatalog.counters.fromCache}",
        )
        var candidates = tcpFirstPool(
            ConfigCatalog.candidatesFor(
                country,
                scope = if (chainEffective) "chain" else "direct",
                includeReserve = country != null &&
                    !chainEffective,
            ),
        )
        if (candidates.isEmpty() &&
            !stale(generation) &&
            deadline - System.currentTimeMillis() >= 40_000
        ) {
            // Empty pool is not a verdict when the catalog
            // may simply be old/thin: refresh once, then
            // judge. Poll the pool while the
            // refresh runs: partial publishes (checked +
            // country-merged rows) are connectable long
            // before the whole pipeline returns, so the
            // first usable pool starts tries instead of
            // waiting out the refresh.
            if (launchConnectRefresh("empty-pool")) {
                refreshPhaseArmed = true
                while (candidates.isEmpty() &&
                    refreshDeferred?.isCompleted == false &&
                    System.currentTimeMillis() <
                    deadline - 20_000 &&
                    !stale(generation)
                ) {
                    delay(100)
                    candidates = tcpFirstPool(
                        ConfigCatalog.candidatesFor(
                            country,
                            scope = if (chainEffective) {
                                "chain"
                            } else {
                                "direct"
                            },
                        ),
                    )
                }
                if (candidates.isEmpty() &&
                    refreshDeferred?.isCompleted == true
                ) {
                    candidates = tcpFirstPool(
                        ConfigCatalog.candidatesFor(
                            country,
                            scope = if (chainEffective) {
                                "chain"
                            } else {
                                "direct"
                            },
                        ),
                    )
                }
                DiagLog.log(
                    "config method empty-pool refresh",
                    "pool=${candidates.size} " +
                        "refreshDone=" +
                        "${refreshDeferred?.isCompleted} " +
                        "elapsedMs=" +
                        "${System.currentTimeMillis() - startedAt}",
                )
            }
        }
        if (candidates.isEmpty()) {
            hopDeferred?.cancel()
            if (chain && !stale(generation)) {
                val aetherToken = aether.processToken
                val amneziaToken = amneziaWg.processToken
                runParallelStops(listOf(
                    { aether.stopIfProcess(aetherToken) },
                    { amneziaWg.stopIfProcess(amneziaToken) },
                ))
            }
            return ProbeResult(
                candidate, success = false,
                failureReasonRes = if (country != null) {
                    R.string.probe_fail_no_country_configs
                } else {
                    R.string.probe_fail_no_configs
                },
                connectDurationMs =
                    System.currentTimeMillis() - startedAt,
            )
        }
        // Hop verdict before pool/head selection: a dead
        // WARP hop flips the whole method to direct config
        // (ACTIONABLE rank 1) instead of failing it — the
        // config pool, country pin and exit proof are the
        // same, only the first hop is gone.
        val hopResult = hopDeferred?.await()
        var hopUp = hopResult != null &&
            ((hopResult.aetherToken != null &&
                aether.processToken ===
                    hopResult.aetherToken &&
                aether.isRunning) ||
                (hopResult.amneziaToken != null &&
                    amneziaWg.processToken ===
                        hopResult.amneziaToken &&
                    amneziaWg.isRunning))
        if (chainEffective && !hopUp && explicitChain &&
            !stale(generation)
        ) {
            DiagLog.log(
                "explicit chain hop dead, no direct substitute",
                "country=${country ?: "best"}",
            )
            return ProbeResult(
                candidate, success = false,
                failureReasonRes = R.string.probe_fail_chain_hop,
                connectDurationMs =
                    System.currentTimeMillis() - startedAt,
            )
        }
        if (chainEffective && !hopUp && !stale(generation)) {
            chainEffective = false
            chainHopDeadAtMs = System.currentTimeMillis()
            chainHopDeadNetwork = activeNetworkKey
            DiagLog.log(
                "chain hop dead, falling back to direct config",
                "country=${country ?: "best"}",
            )
            val directPool = tcpFirstPool(
                ConfigCatalog.candidatesFor(
                    country, scope = "direct",
                ),
            )
            // Direct pool empty but chain pool has rows:
            // try those direct anyway (proof decides; the
            // TCP-dead classification may be stale).
            if (directPool.isNotEmpty()) {
                candidates = directPool
            }
        }
        // Choose-a-location: fill unknown IP risk for
        // the country pool (bounded) and rank by it
        // before any try, so risk order is real data,
        // not unknown-last guesswork.
        if (candidate.targetCountry != null &&
            !stale(generation) &&
            deadline - System.currentTimeMillis() > 25_000
        ) {
            withContext(Dispatchers.IO) {
                // 5 s cap (v0.7.63): the log burned the
                // full 12 s to learn 4 risks before the
                // first proof; unknown risk ranks last
                // honestly and the background fill keeps
                // going for the tab.
                ConfigCatalog.fillRiskForItems(
                    this@WallWebVpnService,
                    candidates.take(16),
                    deadlineMs = minOf(
                        deadline - 20_000,
                        // v1.0.8: 1.5 s, not 5 — risk
                        // order must not front-load the
                        // race; background fill continues.
                        System.currentTimeMillis() + 1_500,
                    ),
                )
            }
            val refreshed = tcpFirstPool(
                ConfigCatalog.candidatesFor(
                    country,
                    scope = if (chainEffective) {
                        "chain"
                    } else {
                        "direct"
                    },
                    includeReserve = country != null &&
                        !chainEffective,
                ),
            )
            if (refreshed.isNotEmpty()) {
                candidates = refreshed
            }
            DiagLog.log(
                "location config risk order",
                "country=$country order=" +
                    riskRanked(candidates).take(8)
                        .joinToString(",") {
                            "${it.config.name}:" +
                                "risk=${it.ipInfo?.riskScore}"
                        },
            )
        }
        // Parallel proof race state (target country):
        // endpointKey -> proven exit, plus every endpoint
        // a wave actually tested. Sequential tries spend
        // themselves ONLY on race-proven matching rows
        // (best risk first) or never-tested rows;
        // race-failed and wrong-exit rows are NEVER
        // retried sequentially in this connect — a 3.5 s
        // sequential proof is a strictly weaker test
        // than the 7.5 s parallel one they just failed,
        // and the v0.7.63 log burned 18 sequential tries
        // re-proving exactly those rows. Instead the
        // next WAVE races the next 16 untested rows
        // (reserve/hinted/post-refresh pool included).
        // Race failures stay connect-local (never
        // persisted as realDelayFailed: parallel tunnels
        // can congest each other); proven EXITS are
        // persisted via recordProvenExits.
        val raceProven =
            mutableMapOf<String, TunnelProber.RealDelay>()
        val raceFailed = mutableSetOf<String>()
        val raceTested = mutableSetOf<String>()
        // Declared here (was phase section): race waves
        // must not re-test endpoints already tried.
        val triedEndpoints = mutableSetOf<String>()
        // Server-level dedupe (code 130, Taha log:
        // same GB server retried 1/4,2/4,3/4 with
        // identical TLS failure — endpointKey differs
        // by path/SNI, but a dead server:port is dead
        // for every config behind it).
        val failedServers = mutableSetOf<String>()
        fun serverKeyOf(item: app.wallweb.vpn.configs.CheckedConfig): String =
            (item.serverIp ?: item.config.server.lowercase()) +
                ":" + item.config.port
        val triedItems = mutableListOf<CheckedConfig>()
        fun matchingProvenCount(): Int =
            raceProven.values.count { delay ->
                country == null ||
                    delay.exitCountry == null ||
                    delay.exitCountry.equals(
                        country, ignoreCase = true,
                    )
            }
        // One proof wave over the best untested feasible
        // rows of [candidates]. Returns rows actually
        // tested (omitted = untested, 0 = no wave ran).
        suspend fun raceWave(
            candidates: List<CheckedConfig>,
            label: String,
        ): Int {
            // Chain races too (v1.0.4): batch outbounds
            // dial through the live hop. Excluding chain
            // here forced 10 sequential 8 s proofs.
            // Effective country: explicit config/chain
            // + country races too, not only target mode.
            // Best-any races too (v1.0.8): explicit
            // direct/chain without a country was pure
            // sequential dead-row roulette.
            if (System.currentTimeMillis() >= deadline - 15_000 ||
                stale(generation)
            ) {
                return 0
            }
            val nowMs = System.currentTimeMillis()
            val rankedPool = riskRanked(candidates).filter {
                it.endpointKey !in raceTested &&
                    it.endpointKey !in triedEndpoints &&
                    // Chain: direct TCP RTT says nothing
                    // about the MASQUE-first path, and a
                    // direct-failed config kept for the
                    // chain must still race — traffic
                    // through the hop is the verdict,
                    // not direct ping (Farham).
                    (chainEffective ||
                        app.wallweb.vpn.configs.ConfigRanking
                            .proofFeasible(it, nowMs))
            }
            // Chain wave reserves slots for configs
            // kept for chain (direct real-delay
            // failed): direct-alive ranking is the
            // wrong metric through MASQUE, and 16
            // alive rows used to starve them out.
            val racePool = if (chainEffective) {
                val head = rankedPool.take(12)
                val kept = rankedPool.filter {
                    it.realDelayFailed &&
                        it !in head
                }.take(4)
                (head + kept).take(16)
            } else {
                rankedPool.take(16)
            }
            if (racePool.isEmpty()) return 0
            DiagLog.log(
                "config method proof race",
                "country=$country testing=${racePool.size} " +
                    "wave=$label",
            )
            val raceStartedAt = System.currentTimeMillis()
            val raceResults = withContext(Dispatchers.IO) {
                app.wallweb.vpn.configs.ConfigChecker
                    .realDelayBatch(
                        this@WallWebVpnService, racePool,
                        deadlineMs = minOf(
                            deadline - 10_000,
                            raceStartedAt +
                                if (chainEffective) {
                                    8_000
                                } else {
                                    6_500
                                },
                        ),
                        fastProof = true,
                        chainSocksPort = if (chainEffective) {
                            Config.AETHER_SOCKS_PORT
                        } else {
                            null
                        },
                    )
            }
            var tested = 0
            val exits = mutableMapOf<String, String>()
            for (item in racePool) {
                if (item.config.dedupeKey !in raceResults) {
                    continue // omitted = untested
                }
                tested++
                raceTested += item.endpointKey
                val delay =
                    raceResults[item.config.dedupeKey]
                if (delay != null) {
                    raceProven[item.endpointKey] = delay
                    delay.exitCountry?.let { exit ->
                        exits[item.config.dedupeKey] = exit
                    }
                } else {
                    raceFailed += item.endpointKey
                }
            }
            if (exits.isNotEmpty()) {
                ConfigCatalog.recordProvenExits(exits)
            }
            DiagLog.log(
                "config method proof race done",
                "country=$country wave=$label " +
                    "proven=${raceProven.size} " +
                    "matching=${matchingProvenCount()} " +
                    "failed=${raceFailed.size} " +
                    "omitted=${racePool.size - raceResults.size} " +
                    "elapsedMs=" +
                    "${System.currentTimeMillis() - raceStartedAt} " +
                    "provenOrder=" +
                    riskRanked(racePool)
                        .filter {
                            it.endpointKey in raceProven
                        }
                        .joinToString(",") {
                            "${it.config.name}:" +
                                "risk=${it.ipInfo?.riskScore}" +
                                ":exit=" +
                                "${raceProven[it.endpointKey]?.exitCountry}"
                        },
            )
            return tested
        }
        // Best = best REAL ping: test the untested head (top 8)
        // when none of the head has a real result yet.
        val head = riskRanked(candidates).take(8)
        // Stale catalogs skip the head race entirely:
        // batch-proving rotten rows before the first
        // real try is pure delay when a refresh is
        // about to replace the pool anyway. Post-refresh
        // waves in the try loop race the fresh pool.
        if (!staleCatalog &&
            !catalogRefreshed &&
            System.currentTimeMillis() < deadline - 20_000 &&
            !stale(generation)
        ) {
            raceWave(candidates, "initial")
            if (!chainEffective &&
                matchingProvenCount() == 0 &&
                raceTested.size >= 8
            ) {
                // Whole head dead/wrong-exit: refresh
                // NOW, in parallel with wave 2 / tries,
                // instead of after 3 sequential timeouts.
                launchConnectRefresh("proof-race-empty")
            }
        } else if (!chainEffective && !staleCatalog &&
            !catalogRefreshed &&
            head.none { it.freshThroughputKbps() != null } &&
            head.none { it.freshRealDelayMs() != null } &&
            System.currentTimeMillis() < deadline - 30_000 &&
            !stale(generation)
        ) {
            DiagLog.log(
                "config method real-ping head",
                "country=${country ?: "best"} testing=${head.size}",
            )
            ConfigCatalog.realPingBlocking(
                this, head,
                deadlineMs = minOf(
                    deadline - 25_000,
                    // Proof + download sample head race.
                    System.currentTimeMillis() + 12_000,
                ),
            )
            val refreshed = tcpFirstPool(
                ConfigCatalog.candidatesFor(
                    country, scope = "direct",
                ),
            )
            if (refreshed.isNotEmpty()) {
                candidates = refreshed
            }
        }
        // Stale catalog: start the refresh NOW, in
        // parallel with the short stale phase below —
        // sequential fail-then-refresh was the 110 s log.
        if (!chainEffective && staleCatalog) {
            launchConnectRefresh("stale-catalog")
        }
        var lastFailure: Int? = null
        var lastXrayToken: Int? = null
        var lastHopAetherToken: Any? =
            hopResult?.aetherToken
        var lastHopAmneziaToken: Any? =
            hopResult?.amneziaToken
        // Tries run in phases (pool re-read between
        // attempts, v0.7.16). Phase 1 on the current
        // catalog: 10 tries / 36 s when fresh, but only
        // 4 / 16 s when stale and 2 / 10 s when very
        // stale — a rotten pool must fail over to the
        // (already running) refresh, not eat the method
        // budget. Post-refresh phase: 8 tries / 30 s on
        // the fresh/partial pool. Chain keeps 10 tries
        // inside the method budget (hop startup is part
        // of it) and never refreshes under a live hop; a
        // chain->direct flip re-arms the direct phase.
        fun directPhaseTries(): Int = when {
            // 6 (was 8): with the proof race up front,
            // long sequential tails only re-prove a dead
            // pool (log: phases of 8+8+5 all failed).
            refreshPhaseArmed -> 6
            veryStaleCatalog -> 2
            staleCatalog -> 4
            else -> 10
        }
        fun directPhaseCapMs(): Long = when {
            refreshPhaseArmed -> 20_000L
            veryStaleCatalog -> 10_000L
            staleCatalog -> 16_000L
            else -> 36_000L
        }
        var phaseTryLimit = if (chainEffective) {
            // Race waves cover the pool; sequential
            // chain tries are only the proven tail.
            6
        } else {
            directPhaseTries()
        }
        var phaseCapMs = directPhaseCapMs()
        var phaseAttempts = 0
        var maxTries = phaseTryLimit
        // Tries dedupe by ENDPOINT (triedEndpoints /
        // triedItems declared with the race state above).
        var phaseStartedAt = System.currentTimeMillis()
        var attemptCount = 0
        var directProofFailures = 0
        var consecutiveProofTimeouts = 0

        var postRefreshPhaseUsed = false
        // A phase was already armed while the refresh
        // was still running: re-arming again on the
        // same pool is how 6+6+6 sequential tries
        // happened (v0.7.63). The next arm waits for
        // the refresh to actually land.
        var runningPhaseArmed = false
        var tinyWaveWaited = false
        var chainRefreshWaited = false
        fun armRefreshPhase() {
            refreshPhaseArmed = true
            phaseStartedAt = System.currentTimeMillis()
            phaseAttempts = 0
            phaseTryLimit = directPhaseTries()
            phaseCapMs = directPhaseCapMs()
            maxTries = attemptCount + phaseTryLimit
            consecutiveProofTimeouts = 0
        }

        /**
         * One catalog refresh per connect, running
         * CONCURRENTLY with tries. Triggers: stale
         * catalog (launched before phase 1), >=2 direct
         * proof failures (all-fail evidence even on a
         * fresh catalog), 3 consecutive proof timeouts
         * (early launch, see failure handling), or an
         * exhausted/empty pool. Arming a phase never
         * blocks on the whole pipeline: untried rows and
         * partial publishes are tried while it runs, and
         * only an exhausted phase/pool waits — in a
         * bounded slice — for it to land. One final
         * phase is armed after completion so a refresh
         * that lands late still gets fresh-pool tries.
         * Returns true when a new phase was armed.
         */
        suspend fun tryRefreshCatalog(
            reason: String,
        ): Boolean {
            if (chainEffective || stale(generation)) {
                return false
            }
            if (refreshDeferred == null) {
                if (!staleCatalog &&
                    directProofFailures < 2 &&
                    reason != "pool-exhausted"
                ) {
                    return false
                }
                if (!launchConnectRefresh(reason)) {
                    return false
                }
                armRefreshPhase()
                return true
            }
            if (refreshDeferred?.isCompleted == true) {
                if (postRefreshPhaseUsed ||
                    deadline - System.currentTimeMillis() <
                    18_000
                ) {
                    return false
                }
                postRefreshPhaseUsed = true
                DiagLog.log(
                    "config method post-refresh phase",
                    "reason=$reason tries=$attemptCount " +
                        "ageMs=${ConfigCatalog.catalogAgeMs()}",
                )
                armRefreshPhase()
                return true
            }
            // Refresh still running: first time, wait
            // one bounded slice (reserving 18 s of
            // tries), then arm a phase on whatever pool
            // exists — partial publishes included. A
            // SECOND arm while it still runs would just
            // re-try the same pool in another 6-try
            // phase, so it waits for completion instead
            // (still reserving 18 s of tries).
            val waitMs = if (runningPhaseArmed) {
                deadline - System.currentTimeMillis() -
                    18_000
            } else {
                minOf(
                    6_000L,
                    deadline - System.currentTimeMillis() -
                        18_000,
                )
            }
            if (waitMs < 2_000) return false
            val waitStartedAt = System.currentTimeMillis()
            while (refreshDeferred?.isCompleted == false &&
                System.currentTimeMillis() - waitStartedAt <
                waitMs &&
                !stale(generation)
            ) {
                delay(100)
            }
            if (stale(generation)) return false
            if (refreshDeferred?.isCompleted == true) {
                if (postRefreshPhaseUsed) return false
                postRefreshPhaseUsed = true
            } else if (runningPhaseArmed) {
                // Still running after the long wait: no
                // new pool, no new phase.
                return false
            } else {
                runningPhaseArmed = true
            }
            DiagLog.log(
                "config method refresh phase",
                "reason=$reason tries=$attemptCount " +
                    "refreshDone=" +
                    "${refreshDeferred?.isCompleted} " +
                    "waitedMs=" +
                    "${System.currentTimeMillis() - waitStartedAt}",
            )
            armRefreshPhase()
            return true
        }

        while (true) {
            if (stale(generation)) break
            val nowMs = System.currentTimeMillis()
            if (nowMs >= deadline - 4_000) break
            // Never start a try the phase cap would
            // truncate mid-proof: a cut-off proof is not
            // evidence against the endpoint.
            val phaseExhausted =
                phaseAttempts >= phaseTryLimit ||
                    (!chainEffective &&
                        phaseCapMs -
                        (nowMs - phaseStartedAt) < 4_000)
            if (phaseExhausted) {
                DiagLog.log(
                    "config method tries cap",
                    "method=${candidate.id} tries=$attemptCount " +
                        "phaseAttempts=$phaseAttempts/" +
                        "$phaseTryLimit elapsedMs=" +
                        "${nowMs - phaseStartedAt} " +
                        "refreshed=$catalogRefreshed",
                )
                if (!tryRefreshCatalog(
                        if (staleCatalog) {
                            "stale-phase-exhausted"
                        } else {
                            "all-fail"
                        },
                    )
                ) {
                    break
                }
                continue
            }
            var poolNow = tcpFirstPool(
                ConfigCatalog.candidatesFor(
                    country,
                    scope = if (chainEffective) {
                        "chain"
                    } else {
                        "direct"
                    },
                    includeReserve = country != null &&
                        !chainEffective,
                ),
                alreadyTried = triedItems,
            )
            if (poolNow.isEmpty() && chain && !chainEffective) {
                // Direct fallback with an empty direct
                // pool: chain-scope rows tried direct as
                // a last resort (proof decides).
                poolNow = tcpFirstPool(
                    ConfigCatalog.candidatesFor(
                        country, scope = "chain",
                    ),
                    alreadyTried = triedItems,
                )
            }
            // Effective pool, not raw size: 20 pinned
            // rows with 16 race-dead + 1 wrong-exit is a
            // pool of 3, and the old size<3 gate never
            // admitted hint-grouped rows to rescue it.
            // Hint rows join whenever untried, non-race-
            // failed rows run thin — exit proof still
            // enforces the country, and waves test them
            // in parallel before any sequential try.
            val effectivePool = poolNow.count {
                it.endpointKey !in triedEndpoints &&
                    it.endpointKey !in raceFailed &&
                    it.endpointKey !in raceProven
            }
            if (effectivePool < 6 &&
                !chainEffective && country != null
            ) {
                val hinted = tcpFirstPool(
                    ConfigCatalog.candidatesFor(
                        null, scope = "direct",
                        includeReserve = true,
                    ).filter {
                        it.groupCountryCode.equals(
                            country, ignoreCase = true,
                        )
                    },
                    alreadyTried = triedItems,
                )
                poolNow = (poolNow + hinted)
                    .distinctBy { it.endpointKey }
            }
            val orderedPool = riskRanked(poolNow).filter {
                it.endpointKey !in triedEndpoints &&
                    serverKeyOf(it) !in failedServers
            }
            // Best risk among PROVEN matching first.
            val provenItem = orderedPool.firstOrNull {
                val proven = raceProven[it.endpointKey]
                proven != null &&
                    !ExitPolicy.isExcluded(
                        proven.exitCountry,
                    ) &&
                    (country == null ||
                        proven.exitCountry == null ||
                        proven.exitCountry.equals(
                            country, ignoreCase = true,
                        ))
            }
            // Tiny leftover wave while a refresh runs
            // (v1.0.4): the 1.0.3 CA log burned two
            // ~7.8 s waves on 2 then 3 stale rows while
            // the fresh pool was loading. Wait for the
            // refresh (bounded) and race the fresh pool
            // once instead.
            val untestedCount = orderedPool.count {
                it.endpointKey !in raceTested &&
                    it.endpointKey !in raceFailed
            }
            if (provenItem == null &&
                !chainEffective &&
                candidate.targetCountry != null &&
                untestedCount in 1..5 &&
                !tinyWaveWaited &&
                refreshDeferred?.isCompleted == false &&
                deadline - System.currentTimeMillis() > 25_000
            ) {
                tinyWaveWaited = true
                val waitUntil = minOf(
                    deadline - 15_000,
                    System.currentTimeMillis() + 14_000,
                )
                while (refreshDeferred?.isCompleted == false &&
                    System.currentTimeMillis() < waitUntil &&
                    !stale(generation)
                ) {
                    delay(100)
                }
                continue
            }
            if (provenItem == null &&
                deadline - System.currentTimeMillis() > 15_000 &&
                orderedPool.any {
                    it.endpointKey !in raceTested
                }
            ) {
                // No proven row yet but untested rows
                // remain (reserve / hinted / post-refresh
                // pool): race the next wave in parallel
                // instead of sequential-proving them one
                // by one. A wave that tested nothing
                // (omitted/core) falls through to the
                // sequential pick below, never loops.
                val tested = raceWave(orderedPool, "wave")
                if (tested > 0) {
                    // Wave time is not try-phase time:
                    // proven rows get a fresh phase cap.
                    phaseStartedAt =
                        System.currentTimeMillis()
                    if (matchingProvenCount() == 0 &&
                        raceTested.size >= 8
                    ) {
                        launchConnectRefresh(
                            "proof-race-empty",
                        )
                    }
                    continue
                }
            }
            // Then never-race-tested rows only.
            // Race-failed and wrong-exit proven rows are
            // never sequential-retried in this connect
            // (see race state): when nothing else
            // remains the pool is exhausted and the
            // refresh phase decides, not another lap
            // over rows that just failed a stronger test.
            val item = provenItem ?: orderedPool.firstOrNull {
                it.endpointKey !in raceFailed &&
                    it.endpointKey !in raceProven
            }
            if (item == null) {
                // Chain pool exhausted but a catalog
                // refresh is running: wait once for the
                // fresh pool instead of failing the
                // method on stale rows (v1.0.4).
                if (chainEffective && !chainRefreshWaited &&
                    refreshDeferred?.isCompleted == false &&
                    deadline - System.currentTimeMillis() >
                    25_000
                ) {
                    chainRefreshWaited = true
                    val waitUntil = minOf(
                        deadline - 15_000,
                        System.currentTimeMillis() + 14_000,
                    )
                    while (refreshDeferred?.isCompleted ==
                        false &&
                        System.currentTimeMillis() <
                        waitUntil &&
                        !stale(generation)
                    ) {
                        delay(100)
                    }
                    continue
                }
                if (!tryRefreshCatalog("pool-exhausted")) {
                    break
                }
                continue
            }
            triedEndpoints += item.endpointKey
            triedItems += item
            phaseAttempts++
            // Last-resort pick (already proof-failed):
            // its failure must NOT refresh the 24 h
            // timestamp, or a thin country stays
            // blacklisted forever (v0.7.23).
            val wasProofFailed = Prefs.isProofFailed(
                item.endpointKeys,
                if (chainEffective) "chain" else "direct",
            )
            val index = attemptCount
            attemptCount++
            DiagLog.log(
                "config method trying",
                "method=${candidate.id} attempt=${index + 1}/$maxTries " +
                    "name=${item.config.name} country=${item.countryCode} " +
                    "throughput=${item.throughputKbps}kbps " +
                    "realPing=${item.realDelayMs} tcpPing=${item.tcpPingMs}",
            )
            // Proof budget scales with the row's own
            // RTT: TLS + upgrade + inner trace is ~5
            // RTTs, so a fixed 3.5 s budget arithmetically
            // fails a tcpPing=900 row that could prove
            // in 7 s — and the per-probe cap must be the
            // whole budget (one full attempt), not 2.5 s
            // slices that restart the endpoint shares.
            val tcpPing = item.freshTcpPingMs()
            val proofBudgetMs = when {
                // Race-proven rows prove again in
                // ~1-2 s; a shorter cap fails over
                // to the next proven row sooner.
                item.endpointKey in raceProven -> 2_500L
                // Untested chain row: 6 s, not 8 (the
                // race already covers the pool in
                // parallel; sequential is the tail).
                chainEffective -> 6_000L
                tcpPing != null && tcpPing > 600 ->
                    minOf(8_000L, 3_000L + 4L * tcpPing)
                index == 0 -> 5_000L
                consecutiveProofTimeouts >= 2 -> 3_000L
                else -> 3_500L
            }
            val outcome = tryConfigOnce(
                item = item,
                config = item.config,
                chain = chainEffective,
                generation = generation,
                expectedCountry = country,
                hopAlreadyUp = hopUp,
                // Direct phase cap is a HARD deadline
                // (v0.7.23): it used to be checked only
                // between attempts, so resolve+proof of
                // the last try ran far past the cap.
                deadlineMs = if (chainEffective) {
                    deadline
                } else {
                    minOf(
                        deadline, phaseStartedAt + phaseCapMs,
                    )
                },
                proofBudgetMs = proofBudgetMs,
                probeTimeoutMs = if (chainEffective) {
                    4_000
                } else {
                    proofBudgetMs
                },
            )
            hopUp = outcome.hopUp
            lastXrayToken = outcome.xrayToken
            outcome.hopAetherToken?.let {
                lastHopAetherToken = it
            }
            outcome.hopAmneziaToken?.let {
                lastHopAmneziaToken = it
            }
            val probe = outcome.probe
            if (probe != null && probe.success &&
                !stale(generation)
            ) {
                Prefs.clearProofFailedEndpoints(
                    item.endpointKeys,
                )
                Prefs.clearBurntKeys(item.reputationKeys)
                Prefs.recordEndpointUse(item.reputationKeys)
                Prefs.recordConfigOutcome(
                    item.endpointKey, probe.exitCountry
                        ?: item.countryCode,
                    item.config.protocol, true, probe.latencyMs,
                )
                probe.exitCountry?.let { exit ->
                    ConfigCatalog.recordProvenExits(
                        mapOf(item.config.dedupeKey to exit),
                    )
                }
                // Chain that fell back to direct wins as
                // config_direct everywhere (UI, learning,
                // monitor): never dressed as chain.
                val effectiveCandidate =
                    if (chain && !chainEffective) {
                        // Keep the target-country pin on
                        // the renamed winner (restart/
                        // failover proof reads it).
                        Candidates.configDirect.copy(
                            targetCountry =
                                candidate.targetCountry,
                            foreignExit =
                                candidate.foreignExit,
                        )
                    } else {
                        candidate
                    }
                activeConfig = item.config
                activeConfigChain = chainEffective
                activeConfigCountry = country
                activeConfigMethodId = effectiveCandidate.id
                DiagLog.log(
                    "config method connected",
                    "method=${effectiveCandidate.id} name=${item.config.name} " +
                        "ping=${probe.latencyMs}ms exit=${probe.exitCountry} " +
                        "tries=$attemptCount " +
                        "elapsedMs=${System.currentTimeMillis() - startedAt} " +
                        "refreshRunning=" +
                        "${refreshDeferred?.isCompleted == false}" +
                        if (effectiveCandidate.id != candidate.id) {
                            " (chain hop dead, direct fallback)"
                        } else {
                            ""
                        },
                )
                return ProbeResult(
                    candidate = effectiveCandidate,
                    success = true,
                    latencyMs = probe.latencyMs,
                    pingMeasuredAtMs = probe.measuredAtMs,
                    pingSamples = probe.samples,
                    exitCountry = probe.exitCountry,
                    exitIp = probe.exitIp,
                    // Catalog risk is for the server IP;
                    // it is the exit risk only when the
                    // proven exit IP is that same IP.
                    ipRiskScore = item.ipInfo?.riskScore
                        ?.takeIf {
                            it >= 0 &&
                                probe.exitIp != null &&
                                probe.exitIp.equals(
                                    item.serverIp,
                                    ignoreCase = true,
                                )
                        },
                    connectDurationMs =
                        System.currentTimeMillis() - startedAt,
                    aetherToken = outcome.hopAetherToken,
                    amneziaToken = outcome.hopAmneziaToken,
                    xrayToken = outcome.xrayToken,
                )
            }
            lastFailure = outcome.failureReasonRes ?: lastFailure
            // Remember the proof-dead endpoint for 24 h
            // (v0.7.22) so retry/reopen skips it — but
            // ONLY on in-tunnel proof evidence (v0.7.23):
            // proof timeout or IR exit. Core death, DNS
            // resolve failure, chain-hop failure and
            // country mismatch say nothing about the
            // endpoint itself. A stale generation (user
            // disconnect/switch) is not evidence either,
            // and a last-resort re-failure does not
            // refresh the timestamp.
            // Hop death during the try is not endpoint
            // evidence either: the proof timed out because
            // the first hop died, not because the config
            // is dead direct.
            val hopDiedThisTry = chainEffective &&
                !aether.isRunning && !amneziaWg.isRunning
            val proofEvidence = !stale(generation) &&
                !hopDiedThisTry &&
                (outcome.failureReasonRes ==
                    R.string.probe_fail_timeout ||
                    outcome.failureReasonRes ==
                    R.string.probe_fail_exit_ir)
            // Country mismatch is a WORKING row with a
            // learned exit: record it (regroups out of
            // the pin, backfills) and never blacklist it
            // as proof-dead. Deterministic handshake
            // failure IS endpoint evidence (proofEvidence
            // via the timeout reason) but not a network
            // timeout for refresh-trigger counting.
            outcome.exitCountry?.let { exit ->
                ConfigCatalog.recordProvenExits(
                    mapOf(item.config.dedupeKey to exit),
                )
                raceProven[item.endpointKey] =
                    TunnelProber.RealDelay(
                        ms = 1,
                        measuredAtMs =
                            System.currentTimeMillis(),
                        samples = 1,
                        exitCountry = exit,
                    )
                raceTested += item.endpointKey
            }
            if (outcome.failureReasonRes ==
                R.string.probe_fail_timeout &&
                !outcome.deterministicFailure
            ) {
                consecutiveProofTimeouts++
            } else {
                consecutiveProofTimeouts = 0
            }
            if (proofEvidence) {
                failedServers += serverKeyOf(item)
            }
            if (proofEvidence && !chainEffective) {
                directProofFailures++
                // Dead marking: drop the row from the
                // catalog now (reserve backfills its
                // slot) instead of leaving it "alive"
                // with a stale ping to lead the next
                // pool. Even a last-resort re-failure
                // marks the catalog row — only the 24 h
                // endpoint memory keeps its no-refresh
                // rule below.
                ConfigCatalog.markConnectProofFailed(item)
            }
            if (proofEvidence && !wasProofFailed) {
                Prefs.recordProofFailedEndpoints(
                    item.endpointKeys,
                    if (chainEffective) "chain" else "direct",
                )
                Prefs.recordConfigOutcome(
                    item.endpointKey, item.countryCode,
                    item.config.protocol, false, 0,
                )
                Prefs.recordBurntStrikes(
                    if (chainEffective) {
                        item.reputationKeys.filter {
                            !it.startsWith("ip|")
                        }
                    } else {
                        item.reputationKeys
                    },
                )
            }
            // Hop died with the config: remaining tries go
            // DIRECT (ACTIONABLE rank 1) instead of
            // rebuilding the fragile hop per try.
            if (hopDiedThisTry && explicitChain &&
                !stale(generation)
            ) {
                // Keep chain: next try rebuilds the
                // MASQUE hop instead of going direct.
                hopUp = false
                DiagLog.log(
                    "explicit chain hop died, rebuild hop",
                    "attempt=${index + 1}/$maxTries",
                )
            } else if (hopDiedThisTry && !stale(generation)) {
                chainEffective = false
                hopUp = false
                phaseStartedAt = System.currentTimeMillis()
                chainHopDeadAtMs = phaseStartedAt
                chainHopDeadNetwork = activeNetworkKey
                // Fresh direct phase (stale-aware limits,
                // refresh still available on all-fail).
                phaseAttempts = 0
                phaseTryLimit = directPhaseTries()
                phaseCapMs = directPhaseCapMs()
                maxTries = attemptCount + phaseTryLimit
                consecutiveProofTimeouts = 0
                DiagLog.log(
                    "chain hop died mid-try, direct fallback",
                    "attempt=${index + 1}/$maxTries",
                )
                // Direct now: a stale catalog gets its
                // concurrent refresh like a direct start.
                if (staleCatalog) {
                    launchConnectRefresh("chain-flip-stale")
                }
            }
            // Early refresh launch on a fresh catalog:
            // 3 proof timeouts in a row is all-fail
            // evidence — start the refresh NOW and keep
            // trying untried rows while it runs, instead
            // of discovering the need at phase exhaustion
            // and only then starting a ~30 s pipeline.
            if (!chainEffective &&
                refreshDeferred == null &&
                consecutiveProofTimeouts >= 3 &&
                !stale(generation)
            ) {
                launchConnectRefresh("proof-timeouts")
            }
        }
        runParallelStops(listOfNotNull(
            lastXrayToken?.let { token ->
                { xrayProcess.stopIfCurrent(token) }
            },
            if (chain) {
                { aether.stopIfProcess(lastHopAetherToken) }
            } else {
                null
            },
            if (chain) {
                {
                    amneziaWg.stopIfProcess(
                        lastHopAmneziaToken,
                    )
                }
            } else {
                null
            },
        ))
        DiagLog.log(
            "config method failed",
            "method=${candidate.id} country=${country ?: "best"} " +
                "tries=$attemptCount reason=$lastFailure " +
                "proofFailures=$directProofFailures " +
                "refreshed=$catalogRefreshed " +
                "catalogAgeMs=${ConfigCatalog.catalogAgeMs()}",
        )
        return ProbeResult(
            candidate, success = false,
            failureReasonRes = lastFailure
                ?: R.string.probe_fail_timeout,
            connectDurationMs = System.currentTimeMillis() - startedAt,
        )
    }

    /**
     * VPNBook WireGuard probe (2026-12-12): the user's
     * imported 7-day config(s) for the picked country
     * (or any), plain WireGuard in the AmneziaWG core,
     * UDP port ladder 443/123/80/25018, exit proof must
     * show the server's country. No config / expired
     * config skips fast with an honest reason so the
     * ladder moves to Outline/OpenVPN. IO dispatcher.
     */
    private suspend fun probeVpnBookWg(
        candidate: Candidate,
        budgetMs: Long,
        generation: Int = connectGeneration,
    ): ProbeResult {
        val startedAt = System.currentTimeMillis()
        val deadline = startedAt + budgetMs
        fun fail(reasonRes: Int) = ProbeResult(
            candidate, success = false,
            failureReasonRes = reasonRes,
            connectDurationMs =
                System.currentTimeMillis() - startedAt,
        )
        val country = sessionVpnBookCountry?.uppercase()
        val stored = VpnBookWireGuard.stored(this)
            .filter { country == null || it.countryCode == country }
        if (stored.isEmpty()) {
            DiagLog.log(
                "vpnbook wg skipped",
                "no config country=${country ?: "any"}",
            )
            return fail(R.string.probe_fail_vpnbook_wg_none)
        }
        val usable = stored.filter { !it.isExpired() }
        if (usable.isEmpty()) {
            DiagLog.log(
                "vpnbook wg skipped",
                "all configs expired hosts=" +
                    stored.map { it.hostName },
            )
            return fail(R.string.probe_fail_vpnbook_wg_expired)
        }
        if (!amneziaWg.binaryFile().exists()) {
            return fail(R.string.probe_fail_core)
        }
        var lastFailure: Int = R.string.probe_fail_timeout
        val wgConfigs = usable.take(3)
        for ((configIndex, config) in wgConfigs.withIndex()) {
            if (stale(generation) ||
                System.currentTimeMillis() >= deadline - 5_000
            ) {
                break
            }
            val ip = app.wallweb.vpn.configs.IpInfoLookup
                .resolveServerIp(
                    this, config.hostName,
                    deadlineMs = minOf(
                        deadline - 8_000,
                        System.currentTimeMillis() + 12_000,
                    ),
                )
            if (ip == null) {
                DiagLog.log(
                    "vpnbook wg resolve failed",
                    "host=${config.hostName}",
                )
                lastFailure = R.string.probe_fail_dns_resolve
                continue
            }
            // Config's own port first, then the site ladder.
            val ports = (listOf(config.endpointPort) +
                VpnBookWireGuard.PORTS).distinct()
            val endpoints = ports.map { "$ip:$it" }
            val predecessorToken = aether.processToken
            val wgStarted = startCoreIfCurrent(generation) {
                aether.stopIfProcess(predecessorToken)
                amneziaWg.startVpnBookWg(config, endpoints)
            }
            if (wgStarted != true) {
                lastFailure = R.string.probe_fail_core
                continue
            }
            val coreToken = amneziaWg.processToken
            val remaining = deadline -
                System.currentTimeMillis()
            // Per-config cap (v0.7.62): config #1
            // blackholing ate the whole budget and
            // configs #2/#3 were unreachable.
            val perConfigMs = minOf(
                25_000L,
                remaining / (wgConfigs.size - configIndex),
            ).coerceAtLeast(1_000)
            val probe = TunnelProber.awaitReady(
                perConfigMs,
                stillAlive = { amneziaWg.isRunning },
                cancelledFor(generation),
            )
            if (!probe.success ||
                !amneziaWg.isRunning ||
                amneziaWg.processToken !== coreToken ||
                stale(generation)
            ) {
                DiagLog.log(
                    "vpnbook wg proof failed",
                    "host=${config.hostName} " +
                        "tail=${amneziaWg.logTail().takeLast(2)}",
                )
                amneziaWg.stopIfProcess(coreToken)
                lastFailure = if (amneziaWg.isRunning) {
                    R.string.probe_fail_timeout
                } else {
                    R.string.probe_fail_core
                }
                continue
            }
            val exit = normalizeCountry(probe.exitCountry)
            if (exit == null || exit == "IR" ||
                exit != config.countryCode
            ) {
                DiagLog.log(
                    "vpnbook wg exit mismatch",
                    "host=${config.hostName} " +
                        "expected=${config.countryCode} exit=$exit",
                )
                amneziaWg.stopIfProcess(coreToken)
                lastFailure = if (exit == "IR") {
                    R.string.probe_fail_exit_ir
                } else {
                    R.string.probe_fail_exit_mismatch
                }
                continue
            }
            DiagLog.log(
                "vpnbook wg connected",
                "host=${config.hostName} " +
                    "ping=${probe.latencyMs}ms exit=$exit",
            )
            return ProbeResult(
                candidate = candidate,
                success = true,
                latencyMs = probe.latencyMs,
                pingMeasuredAtMs = probe.measuredAtMs,
                pingSamples = probe.samples,
                exitCountry = exit,
                exitIp = probe.exitIp,
                connectDurationMs =
                    System.currentTimeMillis() - startedAt,
                amneziaToken = coreToken,
            )
        }
        return fail(lastFailure)
    }

    /**
     * VPNBook Outline probe (2026-12-12): ss:// keys for
     * PL/CA fetched from the page at runtime (cache
     * fallback), run through Xray like a config, exit
     * must match the key's country. Picked country with
     * no Outline server skips fast to OpenVPN.
     */
    private suspend fun probeVpnBookOutline(
        candidate: Candidate,
        budgetMs: Long,
        generation: Int = connectGeneration,
    ): ProbeResult {
        val startedAt = System.currentTimeMillis()
        val deadline = startedAt + budgetMs
        fun fail(reasonRes: Int) = ProbeResult(
            candidate, success = false,
            failureReasonRes = reasonRes,
            connectDurationMs =
                System.currentTimeMillis() - startedAt,
        )
        val country = sessionVpnBookCountry?.uppercase()
        if (country != null &&
            VpnBookFeed.OUTLINE_SERVERS.none {
                it.countryCode == country
            }
        ) {
            return fail(
                R.string.probe_fail_vpnbook_outline_none,
            )
        }
        if (!xrayProcess.binaryPresent()) {
            return fail(R.string.probe_fail_core)
        }
        val keys = VpnBookFeed.fetchOutlineKeys(
            this,
            deadlineMs = minOf(
                deadline - 10_000,
                System.currentTimeMillis() + 25_000,
            ),
        ).filter {
            country == null ||
                it.server.countryCode == country
        }
        if (keys.isEmpty()) {
            DiagLog.log(
                "vpnbook outline no keys",
                "country=${country ?: "any"}",
            )
            return fail(R.string.probe_fail_vpnbook_page)
        }
        var lastFailure: Int = R.string.probe_fail_timeout
        var lastXrayToken: Int? = null
        for (key in keys) {
            if (stale(generation) ||
                System.currentTimeMillis() >= deadline - 5_000
            ) {
                break
            }
            val config = V2RayConfigParser.parse(
                key.link, "VPNBook Outline",
            )
            if (config == null || config.protocol != "ss") {
                DiagLog.log(
                    "vpnbook outline key unparseable",
                    "host=${key.server.hostName}",
                )
                lastFailure = R.string.probe_fail_vpnbook_page
                continue
            }
            DiagLog.log(
                "vpnbook outline trying",
                "host=${key.server.hostName} " +
                    "country=${key.server.countryCode} " +
                    "cached=${key.fromCache}",
            )
            val outcome = tryConfigOnce(
                item = null,
                config = config,
                chain = false,
                generation = generation,
                expectedCountry = key.server.countryCode,
                hopAlreadyUp = false,
                deadlineMs = deadline,
                proofBudgetMs = 12_000,
            )
            lastXrayToken = outcome.xrayToken
            val probe = outcome.probe
            if (probe != null && probe.success &&
                !stale(generation)
            ) {
                activeConfig = config
                activeConfigChain = false
                activeConfigCountry = key.server.countryCode
                activeConfigMethodId = candidate.id
                DiagLog.log(
                    "vpnbook outline connected",
                    "host=${key.server.hostName} " +
                        "ping=${probe.latencyMs}ms " +
                        "exit=${probe.exitCountry}",
                )
                return ProbeResult(
                    candidate = candidate,
                    success = true,
                    latencyMs = probe.latencyMs,
                    pingMeasuredAtMs = probe.measuredAtMs,
                    pingSamples = probe.samples,
                    exitCountry = probe.exitCountry,
                    exitIp = probe.exitIp,
                    connectDurationMs =
                        System.currentTimeMillis() - startedAt,
                    xrayToken = outcome.xrayToken,
                )
            }
            lastFailure = outcome.failureReasonRes ?: lastFailure
        }
        lastXrayToken?.let { token ->
            runParallelStops(listOf(
                { xrayProcess.stopIfCurrent(token) },
            ))
        }
        return fail(lastFailure)
    }

    /**
     * VPNBook probe (v0.6.4, hardened v0.6.5): runtime page
     * parse (servers + shared password, never bundled),
     * profile per server/protocol from the site endpoint,
     * foreign-exit proof with TUN counters moving and exit
     * country matching the server country. Explicit-only
     * route (never Auto/Foreign). Budget is a hard deadline:
     * page/profile fetches are deadline-aware and remaining
     * time is rechecked after the profile fetch. Attempts are
     * protocol-major — TCP443 across the whole country-diverse
     * pool first, then TCP80, then UDP53 — so one dead server
     * cannot eat the budget on three protocols. AUTH_FAIL does
     * not kill the probe: the feed is refreshed once (password
     * rotation) and retried; with unchanged credentials other
     * servers still get their turn (bounded auth fails).
     * IO dispatcher.
     */
    private fun probeVpnBook(
        candidate: Candidate,
        budgetMs: Long,
        keepConnected: Boolean,
        generation: Int = connectGeneration,
        excludeHost: String? = null,
    ): ProbeResult {
        val blockingWasActive = blockingActive
        val startedAt = System.currentTimeMillis()
        val deadline = startedAt + budgetMs
        DiagLog.log(
            "trying route ${candidate.id}",
            "budget=${budgetMs}ms keep=$keepConnected",
        )
        fun fail(reasonRes: Int): ProbeResult = ProbeResult(
            candidate, success = false,
            failureReasonRes = reasonRes,
            connectDurationMs =
                System.currentTimeMillis() - startedAt,
        )
        if (!OpenVpnRoute.coreAvailable()) {
            return fail(R.string.probe_fail_core)
        }
        var data = VpnBookFeed.fetch(this, deadline)
            ?.takeIf { it.servers.isNotEmpty() }
            ?: run {
                DiagLog.log("vpnbook no data", "page+cache empty")
                return fail(R.string.probe_fail_vpnbook_page)
            }
        // Country pin only for the explicit VPNBook method.
        val country = if (sessionLocationId == "vpnbook") {
            sessionVpnBookCountry
        } else {
            null
        }
        // Proven host: in-memory, else persisted (v0.6.5).
        val provenHost = lastVpnBookHost ?: Prefs.vpnBookProvenHost

        fun buildPool(
            servers: List<app.wallweb.vpn.vpnbook.VpnBookServer>,
        ): List<app.wallweb.vpn.vpnbook.VpnBookServer> {
            var pool = servers.filter {
                it.hostName != excludeHost &&
                    (country == null ||
                        normalizeCountry(it.countryCode) ==
                        normalizeCountry(country))
            }
            if (candidate.foreignExit) {
                pool = pool.filterNot {
                    it.countryCode.equals("IR", ignoreCase = true)
                }
            }
            // Country diversity: round-robin across countries
            // so the head of the pool is not five servers in
            // one blocked country. Proven host still first.
            val byCountry = LinkedHashMap<
                String,
                ArrayDeque<app.wallweb.vpn.vpnbook.VpnBookServer>,
                >()
            for (server in pool) {
                byCountry.getOrPut(
                    normalizeCountry(server.countryCode) ?: "?",
                ) { ArrayDeque() }.addLast(server)
            }
            val diverse = mutableListOf<
                app.wallweb.vpn.vpnbook.VpnBookServer>()
            while (byCountry.values.any { it.isNotEmpty() }) {
                for (queue in byCountry.values) {
                    if (queue.isNotEmpty()) {
                        diverse += queue.removeFirst()
                    }
                }
            }
            return diverse.sortedByDescending {
                it.hostName == provenHost
            }.take(6)
        }

        var pool = buildPool(data.servers)
        DiagLog.log(
            "vpnbook pool",
            "servers=${pool.size} country=${country ?: "any"} " +
                "fromCache=${data.fromCache} proven=$provenHost",
        )
        if (pool.isEmpty()) {
            return fail(R.string.probe_fail_no_country_configs)
        }
        var lastFailure: Int? = null
        var authRefreshed = false
        var authFails = 0
        // Protocol-major attempt list, rebuilt after a
        // credential refresh.
        fun attempts(): List<Pair<
            app.wallweb.vpn.vpnbook.VpnBookServer, String>> =
            VpnBookFeed.PROTOCOLS.flatMap { protocol ->
                pool.map { server -> server to protocol }
            }
        var queue = ArrayDeque(attempts())
        while (queue.isNotEmpty()) {
            if (stale(generation)) break
            val (server, protocol) = queue.removeFirst()
            val remainingBeforeProfile =
                deadline - System.currentTimeMillis()
            if (remainingBeforeProfile < MIN_ROUTE_BUDGET_MS) break
            val profile = VpnBookFeed.profile(
                this, server, protocol, deadline,
            )
            if (profile == null) {
                lastFailure = R.string.probe_fail_vpnbook_page
                DiagLog.log(
                    "vpnbook profile missing",
                    "server=${server.hostName} protocol=$protocol",
                )
                continue
            }
            // Recheck remaining after the profile fetch: the
            // fetch may have eaten most of the budget.
            val remaining = deadline - System.currentTimeMillis()
            if (remaining < MIN_ROUTE_BUDGET_MS) {
                DiagLog.log(
                    "vpnbook budget spent on profile fetch",
                    "server=${server.hostName} remaining=${remaining}ms",
                )
                break
            }
            val perAttemptMs = remaining.coerceIn(
                MIN_ROUTE_BUDGET_MS, 25_000L,
            )
            DiagLog.log(
                "vpnbook trying",
                "server=${server.hostName} " +
                    "country=${server.countryCode} " +
                    "protocol=$protocol budget=${perAttemptMs}ms",
            )
            val connected = try {
                openVpnRoute.connectProfile(
                    configText = profile,
                    username = data.username,
                    password = data.password,
                    hostLabel = server.hostName,
                    countryShort = server.countryCode,
                    usesUdp = protocol.startsWith("udp"),
                    timeoutMs = perAttemptMs,
                    probeOnly = !keepConnected,
                    stillWanted = { !stale(generation) },
                )
            } catch (t: Throwable) {
                Log.e(TAG, "vpnbook connect threw", t)
                CrashLog.record("probeVpnBook", t)
                false
            }
            val attemptToken = openVpnRoute.sessionToken
            var authFailedNow = false
            if (connected && !stale(generation)) {
                // Stability + proof, same bar as VPN Gate.
                val stableDeadline = minOf(
                    deadline, System.currentTimeMillis() + 20_000,
                )
                while (!stale(generation) &&
                    System.currentTimeMillis() < stableDeadline
                ) {
                    if (openVpnRoute.authFailed ||
                        openVpnRoute.decryptFailed ||
                        !openVpnRoute.isRunning
                    ) {
                        break
                    }
                    if (openVpnRoute.isConnected &&
                        System.currentTimeMillis() -
                        openVpnRoute.lastConnectedAtMs >= 1_000
                    ) {
                        break
                    }
                    Thread.sleep(100)
                }
                dropPlaceholderBeforeProof("vpnbook", generation)
                val statsBefore = openVpnRoute.stats()
                var probe = TunnelProber.probeDirect(
                    timeoutMs = 6_000, deadlineMs = deadline,
                    context = this,
                    // Ping cap: proof landed, median
                    // must not hold CONNECTED (ask
                    // mode keeps the full measure).
                    pingCapMs = if (sessionAskAfterTest) {
                        null
                    } else {
                        300L
                    },
                )
                fun proofValid(p: TunnelProbe): Boolean {
                    val after = openVpnRoute.stats()
                    val moved = (((after?.tunBytesIn ?: 0) -
                        (statsBefore?.tunBytesIn ?: 0))
                        .coerceAtLeast(0)) > 0 &&
                        (((after?.tunBytesOut ?: 0) -
                            (statsBefore?.tunBytesOut ?: 0))
                            .coerceAtLeast(0)) > 0
                    val exit = normalizeCountry(p.exitCountry)
                    return p.success &&
                        openVpnRoute.isConnected && moved &&
                        exit != null && exit != "IR" &&
                        exit == normalizeCountry(
                            server.countryCode,
                        )
                }
                var tries = 0
                while (!proofValid(probe) && tries < 1 &&
                    !stale(generation) &&
                    openVpnRoute.isConnected &&
                    openVpnRoute.disconnectedSinceMs == 0L &&
                    !openVpnRoute.authFailed &&
                    !openVpnRoute.decryptFailed &&
                    System.currentTimeMillis() < deadline
                ) {
                    // Sleep capped by the deadline too.
                    Thread.sleep(
                        minOf(
                            500L,
                            (deadline -
                                System.currentTimeMillis())
                                .coerceAtLeast(0),
                        ),
                    )
                    probe = TunnelProber.probeDirect(
                        timeoutMs = 6_000, deadlineMs = deadline,
                        context = this,
                        // Ping cap: proof landed, median
                        // must not hold CONNECTED (ask
                        // mode keeps the full measure).
                        pingCapMs = if (sessionAskAfterTest) {
                            null
                        } else {
                            300L
                        },
                    )
                    tries++
                }
                if (proofValid(probe)) {
                    lastVpnBookHost = server.hostName
                    Prefs.vpnBookProvenHost = server.hostName
                    DiagLog.log(
                        "vpnbook connected",
                        "server=${server.hostName} " +
                            "protocol=$protocol " +
                            "ping=${probe.latencyMs}ms " +
                            "exit=${probe.exitCountry} " +
                            "exitIp=${probe.exitIp}",
                    )
                    if (!keepConnected) {
                        openVpnRoute.stopIfCurrent(
                            attemptToken, waitMs = 3_000,
                        )
                        // Re-arm placeholder (v0.7.23):
                        // VPNBook ask-probe was the one
                        // route that dropped it.
                        if (blockingWasActive) {
                            establishBlockingTun(
                                "after vpnbook probe",
                                force = true,
                                generation = generation,
                            )
                        }
                    }
                    return ProbeResult(
                        candidate = candidate,
                        success = true,
                        latencyMs = probe.latencyMs,
                        pingMeasuredAtMs = probe.measuredAtMs,
                        pingSamples = probe.samples,
                        exitCountry = probe.exitCountry,
                        exitIp = probe.exitIp,
                        connectDurationMs =
                            System.currentTimeMillis() - startedAt,
                    )
                }
                authFailedNow = openVpnRoute.authFailed
                lastFailure = when {
                    probe.success && probe.exitCountry
                        .equals("IR", ignoreCase = true) ->
                        R.string.probe_fail_exit_ir
                    probe.success && probe.exitCountry != null ->
                        R.string.probe_fail_exit_mismatch
                    authFailedNow ->
                        R.string.probe_fail_vpnbook_auth
                    else -> R.string.probe_fail_timeout
                }
                DiagLog.log(
                    "vpnbook proof failed",
                    "server=${server.hostName} " +
                        "protocol=$protocol " +
                        "exit=${probe.exitCountry} " +
                        "auth=$authFailedNow",
                )
            } else if (openVpnRoute.authFailed) {
                authFailedNow = true
                lastFailure = R.string.probe_fail_vpnbook_auth
                DiagLog.log(
                    "vpnbook auth failed",
                    "server=${server.hostName} protocol=$protocol",
                )
            }
            if (openVpnRoute.pollTimedOut || openVpnRoute.tlsFailed || openVpnRoute.decryptFailed) {
                queue.removeAll { it.first.hostName == server.hostName }
            }
            openVpnRoute.stopIfCurrent(
                attemptToken, waitMs = 1_500,
            )
            if (authFailedNow && !stale(generation)) {
                authFails++
                // Password may have rotated (or the cached page
                // was stale): refresh the feed ONCE and retry
                // with fresh credentials instead of dying on
                // the first AUTH_FAIL (v0.6.5 P0).
                if (!authRefreshed &&
                    deadline - System.currentTimeMillis() >
                    MIN_ROUTE_BUDGET_MS
                ) {
                    authRefreshed = true
                    val refreshed = VpnBookFeed.fetch(this, deadline)
                    if (refreshed != null &&
                        (refreshed.username != data.username ||
                            refreshed.password != data.password)
                    ) {
                        DiagLog.log(
                            "vpnbook credentials refreshed after auth fail",
                            "servers=${refreshed.servers.size} " +
                                "fromCache=${refreshed.fromCache}",
                        )
                        data = refreshed
                        pool = buildPool(data.servers)
                        queue = ArrayDeque(attempts())
                        authFails = 0
                        continue
                    }
                    DiagLog.log(
                        "vpnbook auth refresh: credentials unchanged",
                        "trying other servers",
                    )
                }
                // Same credentials: other servers may still
                // accept (one bad host must not kill the
                // probe), but bound repeated auth fails.
                if (authFails >= 3) {
                    DiagLog.log(
                        "vpnbook auth failed on $authFails servers, stopping",
                    )
                    break
                }
                queue.removeAll { it.first.hostName == server.hostName }
            }
        }
        // Failed probe replaced the placeholder with its
        // own TUN attempts: re-arm it (cores audit PART A;
        // this return was the one route that never did).
        if (blockingWasActive) {
            establishBlockingTun(
                "after vpnbook probe failed", force = true,
                generation = generation,
            )
        }
        return fail(lastFailure ?: R.string.probe_fail_timeout)
    }

    /**
     * Connect one public V2Ray config via Xray core (config section).
     * Proof before TUN: real HTTPS through Xray SOCKS5 + exit country.
     * Public server, unknown operator — UI warns; never fake-connected.
     */
    private fun startConfigTunnel(
        config: V2RayConfig,
        chain: Boolean = activeConfigChain,
        internal: Boolean = false,
    ) {
        if (!internal && gateSwitch {
                startConfigTunnel(config, chain, internal = true)
            }
        ) return
        if (!internal) clearShutdownCache()
        if (reconnectJob?.isActive != true) userStopped.set(false)
        val generation = beginGeneration()
        // Session snapshot for the config route too
        // (v0.7.23): a fresh tap snapshots DNS/ask/etc;
        // a reconnect-loop restart reuses the session's.
        if (reconnectJob?.isActive != true) {
            captureSessionSnapshot()
        }
        activeConfig = config
        activeConfigChain = chain
        activeConfigCountry = null
        activeConfigMethodId = null
        Prefs.savePersistedSession(
            Prefs.PersistedSession(
                kind = "config",
                configKey = config.dedupeKey,
                chain = chain,
            ),
        )
        VpnState.clearError()
        VpnState.set(ConnectionState.CONNECTING)
        VpnState.updateInfo {
            it.copy(
                stage = ConnectStage.CONNECTING,
                attemptMethodRes = if (chain) {
                    R.string.method_config_chain
                } else {
                    R.string.method_xray
                },
                attemptIndex = 1, attemptTotal = 1,
                probeResults = emptyList(), awaitingChoice = false,
            )
        }
        if (!xrayProcess.binaryPresent() ||
            (chain && !aether.binaryFile().exists())
        ) {
            VpnState.updateInfo {
                it.copy(errorRes = R.string.error_core_missing)
            }
            stopTunnel(userInitiated = false)
            return
        }
        // Kill-switch first connect, config/chain too
        // (cores audit PART A): proof-before-TUN used to
        // leave app traffic direct for the whole config
        // search/proof. Winner TUN replaces it; failure
        // teardown drops it.
        establishBlockingTun("first config connect")
        DiagLog.log(
            "config connect tapped",
            "name=${config.name} protocol=${config.protocol} " +
                "server=${config.server}:${config.port} " +
                "source=${config.source} chain=$chain",
        )
        val snapshot = NetworkIdentity.snapshot(this)
        activeNetworkKey = snapshot.key
        activeNetworkLabel = snapshot.label
        calibrateAutopilotAsync(snapshot)
        connectJob = scope.launch {
            try {
                val (outcome, chainEffective) =
                    withContext(Dispatchers.IO) {
                    // Tab-picked config: expected country from the
                    // catalog entry when known (exit must match).
                    val snap = ConfigCatalog.snapshot()
                    val item = (snap.checked +
                        snap.chainReserve).firstOrNull {
                        it.config.dedupeKey == config.dedupeKey
                    }
                    // Chain -> direct fallback (ACTIONABLE
                    // rank 1), tab-picked config too: hop
                    // recently dead on this network = direct
                    // from the start; hop dies now = same
                    // config direct. Reported as direct.
                    // Chain-held / real-delay-failed rows
                    // must stay chain: direct is exactly
                    // what already failed for them, and
                    // explicit chain never becomes direct.
                    // Explicit chain (toggle or chain-held
                    // row) NEVER falls back to direct
                    // (Farham rule; pass-2 P1): the user
                    // agreed to reach this public config
                    // only through WARP. Hop dead = honest
                    // chain failure, not a direct connect.
                    var effective = chain
                    if (chain && !effective) {
                        DiagLog.log(
                            "chain hop recently dead, direct config",
                            "name=${config.name}",
                        )
                    }
                    var result = tryConfigOnce(
                        item = item,
                        config = config,
                        chain = effective,
                        generation = generation,
                        // Verified catalog country must match
                        // exit (v0.7.26 manual tap honesty).
                        expectedCountry = item?.countryCode,
                        hopAlreadyUp = false,
                        deadlineMs = System.currentTimeMillis() +
                            if (effective) 210_000 else 60_000,
                        // v0.7.16: direct proof capped ~10 s
                        // (phone log: 25 s per dead config).
                        proofBudgetMs = if (effective) {
                            12_000
                        } else {
                            10_000
                        },
                    )
                    if (effective &&
                        result.probe?.success != true &&
                        (result.failureReasonRes ==
                            R.string.probe_fail_chain_hop ||
                            !aether.isRunning)
                    ) {
                        chainHopDeadAtMs =
                            System.currentTimeMillis()
                        chainHopDeadNetwork = activeNetworkKey
                        DiagLog.log(
                            "chain hop dead, chain fails honestly",
                            "name=${config.name}",
                        )
                    }
                    result to effective
                }
                if (stale(generation)) return@launch
                activeConfigChain = chainEffective
                val probe = outcome.probe
                if (probe != null && probe.success &&
                    (!xrayProcess.isRunning ||
                        (chainEffective && !aether.isRunning))
                ) {
                    // Answered by a leftover core on the same port,
                    // or the core died right after proof.
                    DiagLog.log(
                        "config proof rejected",
                        "xrayRunning=${xrayProcess.isRunning} chain=$chainEffective",
                    )
                    outcome.xrayToken?.let { token ->
                        withContext(Dispatchers.IO) {
                            xrayProcess.stopIfCurrent(token)
                        }
                    }
                    if (stale(generation)) return@launch
                    VpnState.updateInfo {
                        it.copy(errorRes = R.string.error_config_failed)
                    }
                    activeConfig = null
                    stopTunnel(userInitiated = false)
                    return@launch
                }
                if (probe == null || !probe.success) {
                    // Manual tap proof failure also feeds
                    // the 24 h endpoint memory (v0.7.22) —
                    // both canonical forms, route-scoped,
                    // proof evidence only (v0.7.23).
                    if (outcome.failureReasonRes ==
                        R.string.probe_fail_timeout ||
                        outcome.failureReasonRes ==
                        R.string.probe_fail_exit_ir
                    ) {
                        val item = ConfigCatalog.checked
                            .firstOrNull {
                                it.config.dedupeKey ==
                                    config.dedupeKey
                            }
                        Prefs.recordProofFailedEndpoints(
                            item?.endpointKeys
                                ?: listOf(config.endpointKey),
                            if (chainEffective) "chain" else "direct",
                        )
                        Prefs.recordBurntStrikes(
                            (item?.reputationKeys
                                ?: config.reputationKeys(null))
                                .filter {
                                    !chainEffective ||
                                        !it.startsWith("ip|")
                                },
                        )
                    }
                    DiagLog.log(
                        "config connect failed",
                        "name=${config.name} tail=${xrayProcess.logTail().takeLast(3)}",
                    )
                    outcome.xrayToken?.let { token ->
                        withContext(Dispatchers.IO) {
                            xrayProcess.stopIfCurrent(token)
                        }
                    }
                    if (stale(generation)) return@launch
                    VpnState.updateInfo {
                        it.copy(errorRes = R.string.error_config_failed)
                    }
                    activeConfig = null
                    stopTunnel(userInitiated = false)
                    return@launch
                }
                val manualItem = ConfigCatalog.checked
                    .firstOrNull {
                        it.config.dedupeKey ==
                            config.dedupeKey
                    }
                Prefs.clearProofFailedEndpoints(
                    manualItem?.endpointKeys
                        ?: listOf(config.endpointKey),
                )
                Prefs.clearBurntKeys(
                    manualItem?.reputationKeys
                        ?: config.reputationKeys(null),
                )
                Prefs.recordEndpointUse(
                    manualItem?.reputationKeys
                        ?: config.reputationKeys(null),
                )
                if (!establishTun(
                        Config.XRAY_SOCKS_PORT, generation,
                        iranBypassAllowed = true,
                    )) {
                    if (stale(generation)) return@launch
                    VpnState.updateInfo {
                        it.copy(errorRes = R.string.error_tun_failed)
                    }
                    activeConfig = null
                    stopTunnel(userInitiated = false)
                    return@launch
                }
                activeCandidate = if (chainEffective) {
                    Candidates.configChain
                } else {
                    Candidates.xrayConfig
                }
                activeFellBack = false
                recordAutopilotSuccess(
                    if (chainEffective) {
                        Candidates.configChain.id
                    } else {
                        Candidates.xrayConfig.id
                    },
                )
                Prefs.recordSuccess(
                    activeNetworkKey, activeNetworkLabel,
                    if (chainEffective) "config_chain" else "xray_config",
                    "configs", probe.latencyMs, 0, probe.exitCountry,
                )
                VpnState.updateInfo {
                    it.copy(
                        methodNameRes = if (chainEffective) {
                            R.string.method_config_chain
                        } else {
                            R.string.method_xray
                        },
                        ping = PingState.of(
                            probe.latencyMs,
                            probe.measuredAtMs, probe.samples,
                        ),
                        stage = ConnectStage.NONE,
                        attemptMethodRes = null,
                        exitCountry = probe.exitCountry,
                        noticeRes = R.string.notice_config_public,
                    )
                }
                VpnState.set(ConnectionState.CONNECTED)
                DiagLog.log(
                    "connected",
                    connectedDetail(
                        activeCandidate, probe.exitCountry,
                        "protocol=${config.protocol} " +
                            "transport=${config.network} " +
                            "security=${config.security} " +
                            "${pingLabel(probe.latencyMs)}",
                    ),
                )
                logRoutePath(
                    activeCandidate, probe.exitCountry,
                )
                startForegroundSafe(connected = true)
                startMonitor(listOf(activeCandidate!!))
                startStats()
                runForwarderSelfTestAsync(Config.XRAY_SOCKS_PORT)
            } catch (e: CancellationException) {
                throw e
            } catch (t: Throwable) {
                Log.e(TAG, "config connect failed", t)
                CrashLog.record("startConfigTunnel", t)
                if (!stale(generation)) {
                    VpnState.updateInfo {
                        it.copy(errorRes = R.string.error_config_failed)
                    }
                    activeConfig = null
                    stopTunnel(userInitiated = false)
                }
            }
        }
    }

    /** Restart the same public config with backoff (never ladder). */
    private fun scheduleConfigReconnect() {
        val config = activeConfig ?: return
        if (reconnectJob?.isActive == true) return
        reconnectLoopActive = true
        reconnectNetworkChanged = false
        val epoch = ++reconnectEpoch
        reconnectJob = scope.launch {
            // Fewer attempts screen-off (rank 7), same
            // as the ladder reconnect.
            val backoffsMs = if (screenOff() ||
                batteryConstrainedCached()
            ) {
                longArrayOf(400, 15_000, 60_000)
            } else {
                longArrayOf(400, 5_000, 15_000, 30_000, 60_000)
            }
            try {
                // Rank 3 gate, same as scheduleReconnect.
                val initialVerdict = shutdownVerdict()
                if (initialVerdict !=
                    app.wallweb.vpn.ShutdownDetector
                        .Verdict.NONE
                ) {
                    val lifted = awaitShutdownLift(
                        epoch, initialVerdict,
                    ) ?: return@launch
                    if (lifted !=
                        app.wallweb.vpn.ShutdownDetector
                            .Verdict.NONE
                    ) {
                        finishShutdownStop(lifted)
                        return@launch
                    }
                    activeConfig = config
                }
                for ((attempt, backoff) in backoffsMs.withIndex()) {
                    teardownConnection(stopService = false)
                    // Kill-switch placeholder across the
                    // backoff gap (v0.7.23): config
                    // reconnect used to sit direct for
                    // up to 60 s between attempts.
                    establishBlockingTun(
                        "config reconnect attempt " +
                            "${attempt + 1}",
                    )
                    activeConfig = config
                    VpnState.set(ConnectionState.CONNECTING)
                    VpnState.updateInfo {
                        it.copy(
                            noticeRes = R.string.notice_quality_switching,
                            reconnecting = true,
                            reconnectAttempt = attempt + 1,
                            reconnectTotal = backoffsMs.size,
                        )
                    }
                    updateReconnectNotification(attempt + 1, backoffsMs.size)
                    if (waitReconnectDelay(
                            backoff + (backoff / 5).let { j ->
                                if (j > 0) {
                                    kotlin.random.Random.nextLong(j)
                                } else {
                                    0L
                                }
                            },
                        )
                    ) {
                        DiagLog.log(
                            "reconnect backoff woken " +
                                "by network change",
                        )
                    }
                    if (userStopped.get() || epoch != reconnectEpoch) return@launch
                    // No teardown wait (see scheduleReconnect).
                    DiagLog.log(
                        "config auto-reconnect attempt",
                        "attempt=${attempt + 1}/${backoffsMs.size} name=${config.name}",
                    )
                    startConfigTunnel(config, internal = true)
                    connectJob?.join()
                    if (userStopped.get() || epoch != reconnectEpoch) return@launch
                    if (VpnState.state.value == ConnectionState.CONNECTED) {
                        reconnectLoopActive = false
                        VpnState.updateInfo { it.copy(reconnecting = false) }
                        return@launch
                    }
                    if (userStopped.get()) return@launch
                    if (attempt < backoffsMs.lastIndex) {
                        val verdict = shutdownVerdict()
                        if (verdict !=
                            app.wallweb.vpn.ShutdownDetector
                                .Verdict.NONE
                        ) {
                            val lifted = awaitShutdownLift(
                                epoch, verdict,
                            ) ?: return@launch
                            if (lifted !=
                                app.wallweb.vpn
                                    .ShutdownDetector
                                    .Verdict.NONE
                            ) {
                                finishShutdownStop(lifted)
                                return@launch
                            }
                            activeConfig = config
                            continue
                        }
                    }
                    VpnState.set(ConnectionState.CONNECTING)
                    VpnState.updateInfo { it.copy(errorRes = null) }
                }
                reconnectLoopActive = false
                // Drop placeholder (v0.7.26): exhaustion
                // left a zombie blocking TUN with no
                // Disconnect affordance.
                stopBlockingTun()
                DiagLog.log("config auto-reconnect exhausted")
                VpnState.updateInfo {
                    it.copy(errorRes = R.string.error_config_failed)
                }
                activeConfig = null
                stopTunnel(userInitiated = false)
            } catch (e: CancellationException) {
                throw e
            } catch (t: Throwable) {
                reconnectLoopActive = false
                CrashLog.record("scheduleConfigReconnect", t)
                activeConfig = null
                stopTunnel(userInitiated = false)
            }
        }
    }

    // ------------------------------------------------------------- DNS only

    /** In-tunnel resolver: Iranian anti-sanction DNS only works direct
     *  from Iran, so inside a foreign-exit tunnel it falls back to
     *  Cloudflare instead of returning unreachable proxy IPs.
     *  Encrypted-only services (DoQ/DNSCrypt) fall back too: the
     *  in-tunnel DNS path speaks DoH/plain to the resolver IP and
     *  must not silently downgrade an encrypted pick to plain. */
    private fun dnsService() = DnsServices.inTunnel(
        DnsServices.effective(
            sessionDnsServiceId, sessionDnsAutoPickedId,
        ),
    )

    /** DNS-only mode resolver: the selected service exactly as picked. */
    private fun dnsOnlyService() =
        DnsServices.effective(
            sessionDnsServiceId, sessionDnsAutoPickedId,
        )

    /**
     * Lightweight DNS-only mode: TUN routes only the resolver IPs, queries
     * are forwarded directly. No Aether, no full tunnel — for gaming and
     * sanction-blocked services that only need a different resolver.
     */
    private fun startDnsOnly(internal: Boolean = false) {
        if (!internal && gateSwitch { startDnsOnly(internal = true) }) return
        // Instant switch: predecessor cores are already
        // stopping via teardown's parallel token stops;
        // the DNS TUN establishes NOW and replaces the
        // placeholder interface. A still-stopping core
        // holds no TUN and its next start reaps it; it
        // must not delay DNS-only by its stop wait.
        if (coresRunning()) {
            DiagLog.log(
                "dns-only start",
                "predecessor cores still stopping (not waited)",
            )
        }
        userStopped.set(false)
        activeConfig = null
        activeCandidate = null
        val generation = beginGeneration()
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
        captureSessionSnapshot()
        Prefs.savePersistedSession(
            Prefs.PersistedSession(kind = "dns"),
        )
        VpnState.clearError()
        VpnState.set(ConnectionState.CONNECTING)
        val service = dnsOnlyService()
        // Encrypted-only service without the helper binary
        // (non-arm64 build): fail honestly before any TUN,
        // never silently downgrade to plain DNS. The
        // helper itself starts lazily on the probe (IO).
        if (service.encryptedGroup != null &&
            !app.wallweb.vpn.dns.DnsHelperProcess.available()
        ) {
            DiagLog.log(
                "dns-only encrypted helper missing",
                "service=${service.name}",
            )
            VpnState.updateInfo {
                it.copy(errorRes = R.string.error_dns_helper_missing)
            }
            VpnState.set(ConnectionState.DISCONNECTED)
            stopSelf()
            return
        }
        // Private DNS (DoT) detection (v0.7.13): Android
        // Private DNS bypasses the chosen resolver for
        // system queries; warn honestly. Well-known
        // resolver /32s are routed into the TUN and
        // answered from the CHOSEN service, so apps with
        // hardcoded DNS still get the chosen resolver.
        val privateDnsActive = try {
            val cm = getSystemService(
                ConnectivityManager::class.java,
            )
            val net = cm?.activeNetwork
            val lp = net?.let { cm.getLinkProperties(it) }
            lp?.isPrivateDnsActive == true
        } catch (_: Throwable) { false }
        if (privateDnsActive) {
            DiagLog.log("dns-only private DNS active")
            VpnState.updateInfo {
                it.copy(
                    noticeRes = R.string.notice_private_dns,
                )
            }
        }
        val builder = Builder()
            .setSession(getString(R.string.app_name))
            .setMtu(TUN_MTU)
            .addAddress(TUN_ADDRESS, 32)
            .addRoute(service.primary, 32)
            .addRoute(service.secondary, 32)
        listOf(
            "1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4",
            "9.9.9.9", "149.112.112.112", "94.140.14.14",
            "94.140.15.15", "208.67.222.222",
            "208.67.220.220", "185.111.188.46",
        ).forEach { ip ->
            try { builder.addRoute(ip, 32) } catch (_: Throwable) {}
        }
        builder
            // IPv6 into the TUN and dropped (v0.7.11 audit):
            // without it, dual-stack networks leaked DNS to
            // the ISP's v6 resolver while DNS-only claimed
            // CONNECTED. Apps fall back to IPv4.
            .addAddress("fd00::2", 128)
            .addRoute("::", 0)
            .addDnsServer(service.primary)
            .addDnsServer(service.secondary)
            .setBlocking(true)
        // Split tunneling + own exclusion: our resolver
        // sockets must never loop into the DNS TUN.
        if (!SplitTunnel.apply(
                builder, packageName,
                ownRidesTunnel = false, route = "dns-only",
            )
        ) {
            CrashLog.record(
                "startDnsOnly split-tunnel own exclusion",
                IllegalStateException("own package not found"),
            )
            VpnState.updateInfo { it.copy(errorRes = R.string.error_tun_failed) }
            VpnState.set(ConnectionState.DISCONNECTED)
            stopSelf()
            return
        }
        val fd = synchronized(blockingLock) {
            if (generation != connectGeneration) {
                null
            } else {
                try {
                    builder.establish()
                } catch (t: Throwable) {
                    Log.e(TAG, "DNS-only establish failed", t)
                    CrashLog.record(
                        "startDnsOnly establish", t,
                    )
                    null
                }
            }
        }
        if (generation != connectGeneration) {
            try { fd?.close() } catch (_: Throwable) {}
            return
        }
        if (fd == null) {
            VpnState.updateInfo { it.copy(errorRes = R.string.error_tun_failed) }
            VpnState.set(ConnectionState.DISCONNECTED)
            stopSelf()
            return
        }
        // DNS TUN replaced the switch placeholder
        // interface; drop its fd/forwarder.
        stopBlockingTun()
        tunFd = fd
        val forwarder = try {
            DnsOnlyForwarder(
                fd, service.primary, service.secondary,
                service.dohUrl, service.dohIp ?: service.primary,
                encryptedGroup = service.encryptedGroup,
            ).also { it.start() }
        } catch (t: Throwable) {
            Log.e(TAG, "DNS-only forwarder failed", t)
            CrashLog.record("startDnsOnly forwarder", t)
            VpnState.updateInfo { it.copy(errorRes = R.string.error_tun_failed) }
            stopTunnel(userInitiated = false)
            return
        }
        dnsForwarder = forwarder
        // Validated probe before CONNECTED (audit: DNS-only claimed
        // connected with a dead/filtered resolver). Async so the
        // main thread never blocks on resolver timeouts; state
        // stays CONNECTING until the probe answers.
        connectJob = scope.launch {
            val ok = withContext(Dispatchers.IO) {
                try {
                    forwarder.probe()
                } catch (_: Throwable) {
                    false
                }
            }
            if (stale(generation)) return@launch
            if (!ok) {
                DiagLog.log("DNS-only probe failed", "service=${service.name}")
                VpnState.updateInfo {
                    it.copy(errorRes = R.string.error_dns_only_failed)
                }
                stopTunnel(userInitiated = false)
                return@launch
            }
            VpnState.setInfo(
                ConnectionInfo(
                    methodNameRes = R.string.method_dns,
                    dnsOnly = true,
                    dnsServiceName = service.name,
                    connectedSinceMs = System.currentTimeMillis(),
                    noticeRes = if (sessionPrivateDns) {
                        R.string.notice_private_dns
                    } else {
                        null
                    },
                )
            )
            VpnState.set(ConnectionState.CONNECTED)
            DiagLog.log("connected", "method=dns_only service=${service.name} probe=ok")
            logRoutePath(null, null, dnsOnly = true)
            startForegroundSafe(connected = true, dnsOnly = true)
            startDnsOnlyMonitor(forwarder, generation)
        }
    }

    /**
     * DNS-only monitor (core audit P2): CONNECTED used to be
     * permanent after the one validated probe — resolver
     * death / network change never surfaced. Re-probe every
     * 30 s; two consecutive failures demote honestly with
     * the DNS-only error instead of a fake connected state.
     */
    private fun startDnsOnlyMonitor(
        forwarder: DnsOnlyForwarder, generation: Int,
    ) {
        monitorJob?.cancel()
        monitorJob = scope.launch {
            var failures = 0
            while (isActive && !cancelled.get() &&
                generation == connectGeneration &&
                !userStopped.get()
            ) {
                // 60 s idle cadence (v0.7.19, was 30 s);
                // after a failure confirm in 15 s so a
                // dead resolver still surfaces in ~75 s.
                // Screen-off (idle audit): 180 s — the
                // probe is a real upstream query (and
                // keeps the DNS helper's DoQ conn warm);
                // a dead resolver still surfaces within
                // ~3 min + the 15 s confirm, and real
                // queries fail visibly to apps meanwhile
                // either way.
                delay(
                    when {
                        failures > 0 -> 15_000
                        screenOff() -> 180_000
                        else -> 60_000
                    },
                )
                if (generation != connectGeneration ||
                    VpnState.state.value !=
                    ConnectionState.CONNECTED ||
                    !VpnState.info.value.dnsOnly
                ) {
                    break
                }
                // Reader death = blackholed DNS even if
                // direct probe passes (v0.7.32).
                val ok = forwarder.isReaderAlive() &&
                    withContext(Dispatchers.IO) {
                        try {
                            forwarder.probe()
                        } catch (_: Throwable) {
                            false
                        }
                    }
                if (generation != connectGeneration) break
                if (ok) {
                    failures = 0
                } else {
                    failures++
                    DiagLog.log(
                        "dns-only monitor probe failed",
                        "failures=$failures",
                    )
                    if (failures >= 2) {
                        VpnState.updateInfo {
                            it.copy(
                                errorRes =
                                    R.string.error_dns_only_failed,
                            )
                        }
                        stopTunnel(userInitiated = false)
                        break
                    }
                }
            }
        }
    }

    override fun onRevoke() {
        // System revoked the VPN (another VPN took over / user
        // removed permission): treat as a user stop so the
        // auto-reconnect loop does not fight to come back (audit).
        stopTunnel(userInitiated = true)
        super.onRevoke()
    }

    override fun onDestroy() {
        generationCancelled.values.forEach { it.set(true) }
        cancelled.set(true)
        clearSessionSnapshots()
        try {
            val cm = getSystemService(ConnectivityManager::class.java)
            networkCallback?.let { cm?.unregisterNetworkCallback(it) }
        } catch (_: Throwable) {}
        networkCallback = null
        reconnectEpoch++
        userStopped.set(true)
        try { networkCheckJob?.cancel() } catch (_: Throwable) {}
        try { reconnectJob?.cancel() } catch (_: Throwable) {}
        try { connectJob?.cancel() } catch (_: Throwable) {}
        try { monitorJob?.cancel() } catch (_: Throwable) {}
        try { statsJob?.cancel() } catch (_: Throwable) {}
        // TUN close synchronously first (traffic stops
        // now); core stops off the main thread (v0.7.13:
        // onDestroy blocked main on process waits).
        try { blockingForwarder?.stop() } catch (_: Throwable) {}
        try { blockingTunFd?.close() } catch (_: Throwable) {}
        blockingActive = false
        try {
            app.wallweb.vpn.dns.DnsHelperProcess.stop()
        } catch (_: Throwable) {}
        try { tun2Socks?.stop() } catch (_: Throwable) {}
        try { dnsForwarder?.stop() } catch (_: Throwable) {}
        try { tunFd?.close() } catch (_: Throwable) {}
        val bye = byeDpi
        byeDpi = null
        // Parallel token/identity stops: a successor
        // service instance may already own fresh cores.
        val aetherToken =
            if (::aether.isInitialized) aether.processToken else null
        val amneziaToken = if (::amneziaWg.isInitialized) {
            amneziaWg.processToken
        } else {
            null
        }
        val torToken =
            if (::torEngine.isInitialized) torEngine.sessionToken else null
        val openVpnToken = if (::openVpnRoute.isInitialized) {
            openVpnRoute.sessionToken
        } else {
            null
        }
        val sstpToken =
            if (::sstpRoute.isInitialized) sstpRoute.sessionToken else null
        val softEtherToken = if (::softEtherRoute.isInitialized) {
            softEtherRoute.sessionToken
        } else {
            null
        }
        val xrayToken = if (::xrayProcess.isInitialized) {
            xrayProcess.sessionToken
        } else {
            null
        }
        runParallelStops(
            listOf(
                {
                    if (::aether.isInitialized) {
                        aether.stopIfProcess(aetherToken)
                    }
                },
                {
                    if (::amneziaWg.isInitialized) {
                        amneziaWg.stopIfProcess(amneziaToken)
                    }
                },
                {
                    if (torToken != null &&
                        ::torEngine.isInitialized
                    ) {
                        torEngine.stopIfCurrent(torToken)
                    }
                },
                {
                    if (openVpnToken != null &&
                        ::openVpnRoute.isInitialized
                    ) {
                        openVpnRoute.stopIfCurrent(
                            openVpnToken, waitMs = 3_000,
                        )
                    }
                },
                {
                    if (sstpToken != null &&
                        ::sstpRoute.isInitialized
                    ) {
                        sstpRoute.stopIfCurrentToken(sstpToken)
                    }
                },
                {
                    if (softEtherToken != null &&
                        ::softEtherRoute.isInitialized
                    ) {
                        softEtherRoute.stopIfCurrentToken(
                            softEtherToken,
                        )
                    }
                },
                {
                    if (xrayToken != null &&
                        ::xrayProcess.isInitialized
                    ) {
                        xrayProcess.stopIfCurrent(xrayToken)
                    }
                },
                { bye?.stop() },
            ),
        )
        try { choiceDeferred?.cancel() } catch (_: Throwable) {}
        choiceDeferred = null
        try { scope.coroutineContext[kotlinx.coroutines.Job]?.cancel() } catch (_: Throwable) {}
        if (VpnState.state.value != ConnectionState.DISCONNECTED) {
            VpnState.set(ConnectionState.DISCONNECTED)
        }
        // The scope (and its tile-refresh collector) is
        // already cancelled above, so nudge the tile
        // explicitly or it keeps the pre-destroy state.
        app.wallweb.vpn.WallWebTileService.requestRefresh(this)
        try { stopForeground(STOP_FOREGROUND_REMOVE) } catch (_: Throwable) {}
        super.onDestroy()
    }

    // ------------------------------------------------------------- helpers

    private fun appLocale(): java.util.Locale = try {
        resources.configuration.locales[0]
    } catch (_: Throwable) {
        java.util.Locale.getDefault()
    }

    private fun faDigits(text: String): String {
        if (appLocale().language != "fa") return text
        val fa = "۰۱۲۳۴۵۶۷۸۹"
        return text.map { c ->
            when {
                c in '0'..'9' -> fa[c - '0']
                c == '.' -> '٫'
                else -> c
            }
        }.joinToString("")
    }

    private fun formatSpeed(bytesPerSec: Long): String = faDigits(
        when {
            bytesPerSec < 1024 -> "${bytesPerSec} B/s"
            bytesPerSec < 1024 * 1024 ->
                String.format(java.util.Locale.US, "%.0f KB/s", bytesPerSec / 1024.0)
            bytesPerSec < 1024L * 1024 * 1024 ->
                String.format(java.util.Locale.US, "%.1f MB/s", bytesPerSec / 1048576.0)
            else ->
                String.format(java.util.Locale.US, "%.2f GB/s", bytesPerSec / 1073741824.0)
        },
    )

    private fun formatBytes(bytes: Long): String = faDigits(
        when {
            bytes < 1024 -> "${bytes} B"
            bytes < 1024 * 1024 ->
                String.format(java.util.Locale.US, "%.0f KB", bytes / 1024.0)
            bytes < 1024L * 1024 * 1024 ->
                String.format(java.util.Locale.US, "%.1f MB", bytes / 1048576.0)
            else ->
                String.format(java.util.Locale.US, "%.2f GB", bytes / 1073741824.0)
        },
    )

    /** Localized exit country name + flag (never a bare code, never T1). */
    private fun exitLabel(code: String?): String? {
        val cc = code?.uppercase()?.takeUnless { it == "T1" || it.length != 2 }
            ?: return null
        val name = app.wallweb.vpn.CountryNames
            .shortName(cc, appLocale())
        val flag = cc.map { c ->
            Character.toChars(0x1F1E6 + (c - 'A')).concatToString()
        }.joinToString("")
        return "$flag $name"
    }

    /** Refresh the ongoing notification: live speed, totals, ping, exit. */
    private fun updateSpeedNotification(
        upBps: Long, downBps: Long, totalUp: Long, totalDown: Long,
    ) {
        // Re-checked here, not only by the stats caller:
        // failover may have started between its check
        // and this write.
        if (VpnState.state.value !=
            ConnectionState.CONNECTED ||
            VpnState.info.value.reconnecting
        ) {
            return
        }
        synchronized(notifLock) {
            updateSpeedNotificationLocked(
                upBps, downBps, totalUp, totalDown,
            )
        }
    }

    private fun updateSpeedNotificationLocked(
        upBps: Long, downBps: Long, totalUp: Long, totalDown: Long,
    ) {
        // Re-checked under notifLock: the caller's check
        // ran before the lock, so a failover that set
        // reconnecting and posted its notification while
        // this write waited could be overwritten by the
        // stale connected/speed text.
        if (VpnState.state.value !=
            ConnectionState.CONNECTED ||
            VpnState.info.value.reconnecting
        ) {
            return
        }
        try {
            val info = VpnState.info.value
            val method = info.methodNameRes?.let {
                try { getString(it) } catch (_: Throwable) { null }
            }
            val exit = exitLabel(info.exitCountry)
            // System header already names the app; the
            // title carries status + exit only.
            val title = listOfNotNull(
                getString(R.string.status_connected), exit,
            ).joinToString(" • ")
            // Same PingState as home; freshMs() expires a
            // stale value to no-ping instead of freezing it
            // in the notification. Age shown once it is no
            // longer a just-now measurement.
            val ping = info.pingMs?.let { ms ->
                getString(R.string.notif_ping, faDigits(ms.toString())) +
                    if (info.ping.ageMs() > 45_000) {
                        " (" + getString(
                            R.string.method_status_age_minutes,
                            (info.ping.ageMs() / 60_000)
                                .coerceAtLeast(1).toInt(),
                        ) + ")"
                    } else {
                        ""
                    }
            }
            // Bidi isolates keep ↓/↑ segments ordered in RTL text.
            val text = "⁦↓ ${formatSpeed(downBps)}⁩  ⁦↑ ${formatSpeed(upBps)}⁩" +
                (ping?.let { "  •  $it" } ?: "")
            val big = buildString {
                append("⁦↓ ${formatSpeed(downBps)}⁩ • ")
                append(getString(R.string.notif_total_down, formatBytes(totalDown)))
                append("\n⁦↑ ${formatSpeed(upBps)}⁩ • ")
                append(getString(R.string.notif_total_up, formatBytes(totalUp)))
                // Exit is already in the title; the
                // expanded meta line adds method + ping.
                val meta = listOfNotNull(method, ping)
                    .joinToString(" • ")
                if (meta.isNotEmpty()) append("\n").append(meta)
            }
            val key = "$title|$text|$big"
            if (key == lastNotifText) return // no flicker, no waste
            lastNotifText = key
            val manager = getSystemService(NotificationManager::class.java)
            manager?.notify(
                NOTIF_ID,
                buildNotification(
                    connected = true, titleOverride = title,
                    textOverride = text, bigText = big,
                    sinceMs = info.connectedSinceMs,
                ),
            )
        } catch (_: Throwable) {
        }
    }

    /** Reconnecting/failover notification (never frozen stale speeds). */
    private fun updateReconnectNotification(attempt: Int, total: Int) {
        synchronized(notifLock) {
            updateReconnectNotificationLocked(attempt, total)
        }
    }

    private fun updateReconnectNotificationLocked(
        attempt: Int, total: Int,
    ) {
        // A stale reconnect write must not overwrite the
        // live connected notification — but in-place
        // failover keeps state CONNECTED with
        // reconnecting=true, and the old CONNECTED guard
        // dropped exactly that write: the notification
        // froze on Connected + stale speed/ping while
        // Home showed reconnecting (stats writes are
        // suppressed while reconnecting). Checked under
        // notifLock so a recovery that already landed
        // (reconnecting=false) wins the race.
        val inPlaceFailover = VpnState.state.value ==
            ConnectionState.CONNECTED &&
            VpnState.info.value.reconnecting
        if (VpnState.state.value ==
            ConnectionState.CONNECTED && !inPlaceFailover
        ) {
            return
        }
        try {
            lastNotifText = null
            val text = if (attempt > 0 && total > 0) {
                getString(
                    R.string.notif_reconnecting_attempt,
                    faDigits(attempt.toString()),
                    faDigits(total.toString()),
                )
            } else {
                getString(R.string.notif_reconnecting)
            }
            val manager = getSystemService(NotificationManager::class.java)
            manager?.notify(
                NOTIF_ID,
                buildNotification(
                    // In-place failover: Disconnect label,
                    // matching Home's button for the same
                    // CONNECTED state; ladder reconnect
                    // (CONNECTING) keeps Cancel.
                    connected = inPlaceFailover,
                    // No stale exit in the title: the old
                    // tunnel is down, its country is history.
                    titleOverride = if (inPlaceFailover) {
                        getString(R.string.app_name)
                    } else {
                        null
                    },
                    textOverride = text,
                    progress = true,
                ),
            )
        } catch (_: Throwable) {
        }
    }

    private fun buildNotification(
        connected: Boolean,
        dnsOnly: Boolean = false,
        titleOverride: String? = null,
        textOverride: String? = null,
        bigText: String? = null,
        subText: String? = null,
        sinceMs: Long = 0,
        progress: Boolean = false,
    ): Notification {
        val manager = getSystemService(NotificationManager::class.java)
        if (manager != null && Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val channel = NotificationChannel(
                CHANNEL_ID,
                getString(R.string.notif_channel_name),
                NotificationManager.IMPORTANCE_LOW,
            ).apply {
                description = getString(R.string.notif_channel_desc)
                setShowBadge(false)
            }
            try { manager.createNotificationChannel(channel) } catch (_: Throwable) {}
        }
        val openIntent = PendingIntent.getActivity(
            this, 0,
            Intent(this, MainActivity::class.java).addFlags(
                Intent.FLAG_ACTIVITY_NEW_TASK or
                    Intent.FLAG_ACTIVITY_CLEAR_TOP or
                    Intent.FLAG_ACTIVITY_SINGLE_TOP,
            ),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        val stopIntent = PendingIntent.getService(
            this, 1,
            Intent(this, WallWebVpnService::class.java).setAction(ACTION_STOP),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        val info = VpnState.info.value
        val defaultTitle = when {
            connected && dnsOnly -> listOfNotNull(
                getString(R.string.method_dns), info.dnsServiceName,
            ).joinToString(" • ")
            connected -> listOfNotNull(
                getString(R.string.status_connected),
                exitLabel(info.exitCountry),
            ).joinToString(" • ")
            else -> getString(R.string.app_name)
        }
        val builder = NotificationCompat.Builder(this, CHANNEL_ID)
            .setContentTitle(titleOverride ?: defaultTitle)
            .setContentText(
                textOverride ?: getString(
                    when {
                        connected && dnsOnly -> R.string.notif_dns_connected
                        connected -> R.string.notif_connected
                        info.reconnecting -> R.string.notif_reconnecting
                        else -> R.string.notif_connecting
                    }
                )
            )
            .setOnlyAlertOnce(true)
            .setSilent(true)
            .setCategory(NotificationCompat.CATEGORY_SERVICE)
            .setPriority(NotificationCompat.PRIORITY_LOW)
            .setColor(0xFFFF7A00.toInt())
            .setSmallIcon(R.drawable.ic_power)
            .setContentIntent(openIntent)
            // No Open action: tapping the notification
            // opens the app, and a third action truncated
            // Disconnect/Reconnect labels in FA.
            .addAction(
                0,
                getString(
                    if (connected) R.string.disconnect
                    else R.string.cancel,
                ),
                stopIntent,
            )
        // Reconnect only when idle/failed — during an
        // active attempt it is a confusing dead action
        // (v0.7.28).
        if (!connected && !info.reconnecting && !progress &&
            VpnState.state.value == ConnectionState.DISCONNECTED
        ) {
            val reconnectIntent = PendingIntent.getService(
                this, 2,
                Intent(this, WallWebVpnService::class.java)
                    .setAction(ACTION_START)
                    .putExtra(EXTRA_ONLY_IF_DISCONNECTED, true),
                PendingIntent.FLAG_IMMUTABLE or
                    PendingIntent.FLAG_UPDATE_CURRENT,
            )
            builder.addAction(
                0, getString(R.string.notif_reconnect),
                reconnectIntent,
            )
        }
        builder.setOngoing(true)
        if (subText != null) builder.setSubText(subText)
        if (bigText != null) {
            builder.setStyle(NotificationCompat.BigTextStyle().bigText(bigText))
        }
        if (progress || (!connected && info.reconnecting)) {
            builder.setProgress(0, 0, true)
        }
        if (sinceMs > 0) {
            builder.setWhen(sinceMs).setShowWhen(true).setUsesChronometer(true)
        } else {
            builder.setShowWhen(false)
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            builder.setForegroundServiceBehavior(
                NotificationCompat.FOREGROUND_SERVICE_IMMEDIATE,
            )
        }
        return builder.build()
    }

    companion object {
        const val ACTION_START = "app.wallweb.vpn.START"
        const val ACTION_STOP = "app.wallweb.vpn.STOP"
        const val ACTION_START_DNS = "app.wallweb.vpn.START_DNS"
        const val ACTION_CHOOSE_ROUTE = "app.wallweb.vpn.CHOOSE_ROUTE"
        const val ACTION_START_CONFIG = "app.wallweb.vpn.START_CONFIG"
        const val EXTRA_CANDIDATE_ID = "candidate_id"
        const val EXTRA_ONLY_IF_DISCONNECTED =
            "only_if_disconnected"
        const val EXTRA_CONFIG_LINK = "config_link"
        const val EXTRA_CONFIG_SOURCE = "config_source"
        const val EXTRA_CONFIG_CHAIN = "config_chain"
        private const val TAG = "WallWebVpnService"
        private const val CHANNEL_ID = "vpn_status"
        private const val NOTIF_ID = 1
        private const val TUN_ADDRESS = "10.10.10.2"
        private const val TUN_ADDRESS_V6 = "fd00::2"
        private const val TUN_MTU = 1400
        private const val MONITOR_INTERVAL_MS = 10_000L
        /** Explicit-Tor reserve for the Tor-over-WARP
         *  fallback: hop (~20 s) + Tor bootstrap/proof. */
        private const val TOR_OVER_WARP_RESERVE_MS = 60_000L
        private const val MONITOR_INTERVAL_BATTERY_MS = 30_000L
        // v0.7.19 stable stretch: 6 clean cycles (~1 min
        // at fast cadence) -> 30 s cycle (60 s screen-off
        // or battery-constrained).
        private const val MONITOR_INTERVAL_STABLE_MS = 60_000L // v0.7.32 battery/data
        private const val MONITOR_STABLE_STREAK = 6
        /** Death-poll chunk inside long monitor waits:
         *  core/reader death breaks the wait within one
         *  chunk instead of the whole 60-120 s. */
        private const val MONITOR_DEATH_POLL_MS = 10_000L
        private const val MONITOR_DEATH_POLL_SCREEN_OFF_MS =
            30_000L
        /** Longest screen-off probe skip: one real probe
         *  at least this often bounds live-core
         *  blackhole detection screen-off. */
        private const val MONITOR_SCREEN_OFF_PROBE_MAX_MS =
            240_000L
        /** Battery-profile screen-off probe cap: the
         *  user traded slower blackhole detection for
         *  fewer wakeups; death poll unchanged. */
        private const val
            MONITOR_SCREEN_OFF_PROBE_PROFILE_MAX_MS =
            600_000L
        private const val NETWORK_DEBOUNCE_MS = 2_500L
        private const val SWITCH_COOLDOWN_MS = 60_000L
        private const val RESTART_BUDGET_MS = 45_000L
        private const val MIN_ROUTE_BUDGET_MS = 8_000L
        private const val OPENVPN_RECONNECT_GRACE_MS = 90_000L
        private const val OPENVPN_MAX_SERVERS = 8
        private const val OPENVPN_PER_SERVER_MS = 10_000L
        private const val SSTP_PER_SERVER_MS = 10_000L
        // SoftEther adds DHCP + ARP inside the tunnel.
        private const val SOFTETHER_PER_SERVER_MS = 12_000L
        // Rank 3: shutdown/whitelist re-probe cadence —
        // one ~4 s probe per 15 min, max ~2 h, instead
        // of ladder attempts burning battery.
        private const val SHUTDOWN_RECHECK_MS = 900_000L
        private const val SHUTDOWN_MAX_RECHECKS = 8
        /** Total in-place Aether failover cap (v0.7.7). */
        private const val FAILOVER_TOTAL_MS = 60_000L

        /** Foreign-exit failover cap (cores audit
         *  PART A): two full foreign budgets. */
        private const val FAILOVER_FOREIGN_TOTAL_MS = 120_000L
        /** Recent-failure leash window (see
         *  recentRouteFailures). */
        private const val RECENT_FAIL_WINDOW_MS = 240_000L
        private const val RECENT_FAIL_BUDGET_MS = 12_000L
        private val PLAIN_WARP_IDS = setOf(
            "masque_h2", "masque_h3", "masque_foreign",
            "wg", "amneziawg", "warp_scan",
        )
        private val MASQUE_IDS = setOf(
            "masque_h2", "masque_h3", "masque_foreign",
        )
    }
}
