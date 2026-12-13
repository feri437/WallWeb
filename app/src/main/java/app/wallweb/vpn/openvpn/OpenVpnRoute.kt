package app.wallweb.vpn.openvpn

import android.net.VpnService
import android.util.Log
import app.wallweb.vpn.DiagLog
import app.wallweb.vpn.vpngate.VpnGateServer
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

/**
 * One OpenVPN (VPN Gate) session: owns the engine + its blocking connect
 * thread. The core establishes the TUN itself (see [VpnServiceOpenVpnHost]),
 * so "connected" here means the TUN is up and user traffic already flows
 * through the volunteer server — there is no separate establish step and
 * no Tun2Socks hop on this route.
 *
 * Probe semantics (auto-best): a probe is a real connect. The service
 * stops the session after measuring unless OpenVPN is the chosen winner,
 * in which case the winner is reconnected (bounded, next-server failover)
 * — same stop/restart pattern as the Aether candidates, so a TUN is never
 * held while other methods are tested or while the user picks.
 */
class OpenVpnRoute(
    private val service: VpnService,
    /** DNS used when the server pushes none (selected DNS service). */
    private val fallbackDns: () -> List<String>,
    /** Kill-switch hooks (PART C audit): winner-session TUN
     *  down/up, so the service can arm/drop its blocking
     *  placeholder immediately instead of at the next
     *  monitor cycle. Probe sessions never fire these. */
    private val onTunDown: () -> Unit = {},
    private val onTunUp: () -> Unit = {},
) {
    @Volatile private var engine: OpenVpnEngine? = null
    @Volatile private var thread: Thread? = null
    // Session generation: stale threads/events from a previous session
    // must not corrupt the new session's state (audit V5).
    private val generation = java.util.concurrent.atomic.AtomicInteger(0)
    // Session token + serialize lock (v0.7.13, PtController
    // pattern): stop(token) only stops its own session;
    // connect/stop state transitions are atomic.
    private val stateLock = Any()
    val sessionToken: Int get() = generation.get()
    private val everConnected = AtomicBoolean(false)
    /** Last core-log line forwarded (flood cap). */
    @Volatile private var lastCoreLogMs = 0L

    /** True after the core reported CONNECTED and before final teardown. */
    @Volatile
    var isConnected: Boolean = false
        private set

    /** Last core event name (CONNECTING/CONNECTED/AUTH_FAILED/...). */
    @Volatile
    var lastEvent: String = ""
        private set

    /** Latched AUTH_FAILED: a following DISCONNECTED must not erase it
     *  before the service records the bad host (v0.3.8 audit). */
    @Volatile
    var authFailed: Boolean = false
        private set

    /**
     * Latched DECRYPT_ERROR from the core log (v0.4.1, field log
     * 2026-12-12: CONNECTED -> "Session invalidated: DECRYPT_ERROR"
     * -> RECONNECTING loop, no TUN bytes). The data channel cipher
     * disagrees with the server; retrying the same host only loops.
     * The service treats it like AUTH_FAILED: skip host fast,
     * remember it bad, try the next server.
     */
    @Volatile
    var decryptFailed: Boolean = false
        private set

    /**
     * Latched when the core never reached CONNECTING (v0.4.2 field
     * log: public-vpn-* JP accepted TCP, then "Server poll timeout"
     * after 10 s on every attempt — payload-filtered /24). We abort
     * the wait early instead of burning the full per-server budget;
     * the service records the host dead and moves on.
     */
    @Volatile
    var pollTimedOut: Boolean = false
        private set

    /**
     * Latched fatal TLS/certificate failure (v0.7.28 phone log:
     * every VPN Gate server failed mbedTLS "Attempt to verify a
     * certificate without an expected hostname" and the core
     * RECONNECTING-looped, burning the whole 90 s route budget).
     * A cert-verify failure will not heal by reconnecting to the
     * same host, and a classic-profile retry presents the same
     * certificate — abort the wait at once and let the service
     * record the host dead and move to the next server.
     */
    @Volatile
    var tlsFailed: Boolean = false
        private set

    /** True once CONNECTING/GET_CONFIG arrived this session. */
    @Volatile
    private var sawConnecting: Boolean = false

    /**
     * True once the SERVER answered (GET_CONFIG/ASSIGN_IP/
     * CONNECTED). CONNECTING/WAIT/AUTH are local core
     * states — a payload-filtered volunteer that accepts
     * TCP then never speaks still emits CONNECTING, so
     * keying the silent-server abort on CONNECTING (the
     * old sawConnecting check) never fired for exactly
     * the hosts it existed for.
     */
    @Volatile
    private var sawServerResponse: Boolean = false

    /** True once AUTH arrived (TLS done, auth reply pending). */
    @Volatile
    private var sawAuth: Boolean = false

    /**
     * Profile actually used by the last VPN Gate attempt
     * (always classic since v0.7.45 phone log). The
     * service's same-host classic requeue after a
     * CONNECTED->DECRYPT must check this: requeueing
     * forceClassic=true now repeats the identical
     * profile that just decrypt-failed.
     */
    @Volatile
    var usedClassicProfile: Boolean = false
        private set

    /** When CONNECTED last arrived (0 = never this session). */
    @Volatile
    var lastConnectedAtMs: Long = 0
        private set

    /**
     * When the session last left CONNECTED (RECONNECTING/DISCONNECTED/
     * fatal) after having connected; 0 while connected. The monitor
     * uses this to give the core's internal reconnect a grace window
     * instead of declaring the tunnel dead mid-renegotiation.
     */
    @Volatile
    var disconnectedSinceMs: Long = 0
        private set

    /** RECONNECTING events this session (loop detection). */
    @Volatile
    var reconnectCount: Int = 0
        private set

    /** True while the core is renegotiating/reconnecting internally. */
    val isReconnecting: Boolean
        get() = isRunning && !isConnected && everConnected.get()

    /** Server this session connected (or is connecting) to. */
    @Volatile
    var server: VpnGateServer? = null
        private set

    /** Host label of the current session (VPN Gate or VPNBook). */
    @Volatile
    var hostLabel: String? = null
        private set

    /** Country of the current session, when known. */
    @Volatile
    var countryShort: String? = null
        private set

    /**
     * Start connecting to [server] on a dedicated thread and wait up to
     * [timeoutMs] for the CONNECTED event. Blocking — IO dispatcher.
     * Returns true if CONNECTED arrived in time. On false the caller
     * should [stop] before trying the next server.
     */
    fun connect(
        server: VpnGateServer,
        timeoutMs: Long,
        forceClassic: Boolean = false,
        probeOnly: Boolean = false,
        stillWanted: () -> Boolean = { true },
    ): Boolean {
        // CLASSIC-FIRST, one profile per host (phone log
        // v0.7.45, SamanTel): SoftEther does no NCP — it
        // speaks exactly the generated AES-128-CBC/SHA1.
        // The AEAD-first profile advertised CHACHA20-
        // POLY1305, the clone "negotiated" it, CONNECTED,
        // then DECRYPT_ERROR immediately (it still
        // encrypted CBC); the same-host classic retry
        // then AUTH_FAILED (~8 s wasted) — a rapid second
        // vpn/vpn login while the first session was still
        // registered on the volunteer. So: classic is the
        // first and only profile tried per host; a
        // decrypt/auth/tls failure sinks the host and the
        // budget goes to the NEXT server, never to a
        // second profile on this one. [forceClassic] is
        // kept for API compatibility and is now a no-op
        // (classic is always used for VPN Gate).
        if (!forceClassic) {
            DiagLog.log(
                "openvpn classic-first",
                "server=${server.hostName} (no AEAD, " +
                    "no same-host profile retry)",
            )
        }
        val startedAt = System.currentTimeMillis()
        val first = connectOnce(
            server.configText, "vpn", "vpn", server.hostName,
            server.countryShort, server.usesUdp, timeoutMs,
            classicProfile = true, genericProfile = false,
            vpnGateServer = server, probeOnly = probeOnly,
            stillWanted = stillWanted,
        )
        if (first || !authFailed || lastConnectedAtMs != 0L) {
            return first
        }
        // AUTH_FAILED before any CONNECTED (v0.7.46 log:
        // GET_CONFIG/PUSH_REQUEST -> AUTH_FAILED on the
        // classic profile): SoftEther evaluates auth only
        // at PUSH_REQUEST and a bare username lands on
        // the server's DEFAULT hub. Volunteers whose
        // OpenVPN clone default hub is not the VPN Gate
        // hub reject vpn/vpn there even though the same
        // creds are valid on the VPNGATE hub — the
        // hub-qualified form addresses it directly
        // (SoftEther user@hub syntax). One bounded retry
        // with the remaining budget; a full hub simply
        // AUTH_FAILEDs again fast and the host sinks.
        // Never after a CONNECTED session (plain vpn
        // already proved itself; a rapid re-login only
        // trips the volunteer's session limit).
        val remaining = timeoutMs -
            (System.currentTimeMillis() - startedAt)
        if (remaining < 6_000L) return false
        DiagLog.log(
            "openvpn auth retry hub-qualified",
            "server=${server.hostName} user=vpn@VPNGATE " +
                "budget=${remaining}ms",
        )
        return connectOnce(
            server.configText, "vpn@VPNGATE", "vpn",
            server.hostName, server.countryShort,
            server.usesUdp, remaining,
            classicProfile = true, genericProfile = false,
            vpnGateServer = server, probeOnly = probeOnly,
            stillWanted = stillWanted,
        )
    }

    /**
     * Generic-profile connect (VPNBook, v0.6.4): caller supplies
     * the .ovpn text + credentials fetched at runtime. Same
     * latch/silent-server semantics as the VPN Gate path.
     * Blocking — IO dispatcher.
     */
    fun connectProfile(
        configText: String,
        username: String,
        password: String,
        hostLabel: String,
        countryShort: String?,
        usesUdp: Boolean,
        timeoutMs: Long,
        probeOnly: Boolean = false,
        stillWanted: () -> Boolean = { true },
    ): Boolean = connectOnce(
        configText, username, password, hostLabel, countryShort,
        usesUdp, timeoutMs, classicProfile = false,
        genericProfile = true, vpnGateServer = null,
        probeOnly = probeOnly, stillWanted = stillWanted,
    )

    private fun connectOnce(
        configText: String,
        username: String,
        password: String,
        hostLabel: String,
        countryShort: String?,
        usesUdp: Boolean,
        timeoutMs: Long,
        classicProfile: Boolean,
        genericProfile: Boolean,
        vpnGateServer: VpnGateServer?,
        probeOnly: Boolean = false,
        stillWanted: () -> Boolean = { true },
    ): Boolean {
        // Superseded before start: touch nothing (a
        // successor session may already own this route).
        if (!stillWanted()) return false
        stop(waitMs = 3_000)
        if (thread?.isAlive == true) {
            // Old core thread did not die inside the stop wait:
            // starting a second core would fight over the TUN and
            // the transport socket. Fail this attempt honestly; the
            // references are kept so the next stop()/connect() can
            // join the old thread once it finally exits (audit).
            DiagLog.log(
                "openvpn start aborted",
                "previous core thread still alive server=$hostLabel",
            )
            return false
        }
        // Bump under stateLock (all-cores audit): stop's
        // token-check + capture holds the same lock.
        val gen = synchronized(stateLock) {
            generation.incrementAndGet()
        }
        this.server = vpnGateServer
        this.hostLabel = hostLabel
        this.countryShort = countryShort
        isConnected = false
        lastConnectedAtMs = 0
        disconnectedSinceMs = 0
        reconnectCount = 0
        everConnected.set(false)
        lastEvent = ""
        authFailed = false
        decryptFailed = false
        pollTimedOut = false
        tlsFailed = false
        sawConnecting = false
        sawServerResponse = false
        sawAuth = false
        usedClassicProfile = classicProfile && !genericProfile
        val latch = CountDownLatch(1)
        val host = VpnServiceOpenVpnHost(
            service = service,
            probeOnly = probeOnly,
            // Disconnect race (v0.7.45): stop() bumps the
            // generation, but a core thread that outlives
            // the stop join could still call tunEstablish
            // and replace the next route's / placeholder
            // TUN, or re-establish after user disconnect.
            // The host refuses TUN work for a stale gen.
            isCurrent = { gen == generation.get() && stillWanted() },
            fallbackDns = try {
                fallbackDns()
            } catch (_: Throwable) {
                listOf("1.1.1.1", "8.8.8.8")
            },
            onEvent = { name, info, error, fatal ->
                if (gen == generation.get()) {
                lastEvent = name
                if (name == "AUTH_FAILED") {
                    // Release the wait NOW (v0.7.45 phone
                    // log: auth-failed hosts burned ~8 s
                    // each). The latch used to count down
                    // only on CONNECTED/DISCONNECTED/fatal,
                    // so an AUTH_FAILED followed by a core
                    // RECONNECTING loop held connect()
                    // until the reconnect-loop abort or
                    // the full per-server budget. Fixed
                    // credentials will not heal on retry —
                    // sink the host, next server.
                    if (!authFailed) {
                        DiagLog.log(
                            "openvpn auth failed, aborting wait",
                            "server=$hostLabel info=$info",
                        )
                    }
                    authFailed = true
                    if (everConnected.get() &&
                        disconnectedSinceMs == 0L
                    ) {
                        disconnectedSinceMs =
                            System.currentTimeMillis()
                    }
                    isConnected = false
                    latch.countDown()
                }
                if (name == "CERT_VERIFY_FAIL") {
                    tlsFailed = true
                    isConnected = false
                    latch.countDown()
                }
                if (name == "AUTH") sawAuth = true
                if (name == "GET_CONFIG" ||
                    name == "ASSIGN_IP" || name == "CONNECTED"
                ) {
                    sawServerResponse = true
                }
                if (name == "CONNECTING" || name == "GET_CONFIG" ||
                    name == "ASSIGN_IP" || name == "CONNECTED"
                ) {
                    sawConnecting = true
                }
                DiagLog.log(
                    "openvpn event $name",
                    "server=$hostLabel info=$info error=$error fatal=$fatal",
                )
                Log.i(TAG, "event $name $info (error=$error fatal=$fatal)")
                when (name) {
                    "CONNECTED" -> {
                        isConnected = true
                        everConnected.set(true)
                        lastConnectedAtMs = System.currentTimeMillis()
                        disconnectedSinceMs = 0
                        latch.countDown()
                    }
                    "DISCONNECTED" -> {
                        if (isConnected || everConnected.get()) {
                            disconnectedSinceMs = System.currentTimeMillis()
                        }
                        isConnected = false
                        latch.countDown()
                    }
                    // RECONNECTING and friends: the core is renegotiating
                    // internally (tunPersist=false rebuilds the TUN).
                    // Not death — the monitor waits out a grace window.
                    else -> {
                        if (everConnected.get() && disconnectedSinceMs == 0L) {
                            disconnectedSinceMs = System.currentTimeMillis()
                        }
                        if (name == "RECONNECTING") {
                            isConnected = false
                            reconnectCount++
                        }
                        if (fatal) latch.countDown()
                    }
                }
                }
            },
            onLog = { text ->
                val line = text.trim()
                if (line.isNotEmpty()) {
                    if (gen == generation.get() &&
                        ("DECRYPT_ERROR" in line || "decrypt error" in line.lowercase())
                    ) {
                        if (!decryptFailed) {
                            decryptFailed = true
                            isConnected = false
                            DiagLog.log(
                                "openvpn decrypt error",
                                "server=$hostLabel (data-channel cipher mismatch; skipping host)",
                            )
                        }
                        // Captured latch, inside the generation
                        // check: a stale session's DECRYPT_ERROR must
                        // not release the new session's wait (audit).
                        latch.countDown()
                    }
                    // Fatal TLS/cert failure in the core log
                    // (the event may lag or, on an unpatched
                    // core, never classify as CERT_VERIFY_FAIL
                    // — the core just RECONNECTING-loops).
                    // Abort the wait fast; next server.
                    if (gen == generation.get() && !tlsFailed &&
                        listOf(
                            "attempt to verify a certificate",
                            "certificate verification failed",
                            "cert_verify_fail",
                            "verify fail",
                        ).any { it in line.lowercase() }
                    ) {
                        tlsFailed = true
                        isConnected = false
                        DiagLog.log(
                            "openvpn tls cert failure",
                            "server=$hostLabel (fatal; skipping host)",
                        )
                        latch.countDown()
                    }
                    // Log flood cap (PART C audit): a hostile
                    // or broken volunteer can make the core
                    // log per-packet errors; unbounded Log.i
                    // + DiagLog burned CPU/IO on the connect
                    // thread. Cap length, rate-limit DiagLog
                    // to 4/s (error/auth lines always pass).
                    val low = line.lowercase()
                    val important = listOf(
                        "error", "auth", "failed", "decrypt",
                    ).any { it in low }
                    val nowMs = System.currentTimeMillis()
                    if (important ||
                        nowMs - lastCoreLogMs >= 250
                    ) {
                        lastCoreLogMs = nowMs
                        Log.i(TAG, line.take(220))
                        // Core reason lines into the diagnostic
                        // report: v0.3.6 RECONNECTING loop was
                        // undiagnosable because core log never
                        // reached DiagLog.
                        if (listOf(
                                "push", "route", "ping", "restart",
                                "error", "auth", "tls", "tun",
                                "mtu", "gateway", "dns",
                                "reconnect", "timeout", "failed",
                                "options",
                            ).any { it in low }
                        ) {
                            DiagLog.log(
                                "openvpn core", line.take(220),
                            )
                        }
                    }
                }
            },
            // Winner sessions only, current generation only:
            // a probe teardown must not arm the placeholder
            // (service probe flow owns it) and a stale
            // session must not touch the new session's state.
            onTunDown = {
                if (!probeOnly && gen == generation.get()) {
                    onTunDown()
                }
            },
            onTunUp = {
                if (!probeOnly && gen == generation.get()) {
                    onTunUp()
                }
            },
        )
        val created = try {
            OpenVpnEngine(host)
        } catch (t: Throwable) {
            // UnsatisfiedLinkError etc.: core .so missing for this ABI.
            Log.e(TAG, "OpenVPN core load failed", t)
            DiagLog.log("openvpn core load failed", t.toString())
            return false
        }
        if (!created.isCreated) {
            DiagLog.log("openvpn nativeCreate failed")
            return false
        }
        engine = created
        // connTimeoutSec MUST stay 0 (core default). Field log
        // 2026-12-11 v0.3.4: passing the per-server probe budget
        // (~14 s) made the core fire RECONNECTING ~14 s after connect
        // START even though CONNECTED had arrived at 2 s — the timer
        // is not cancelled by a successful connect. The session then
        // re-authenticated against SoftEther, hit AUTH_FAILED, and
        // died. Our own latch await below bounds the probe; on
        // timeout the caller stop()s the core explicitly.
        val connTimeoutSec = 0
        thread = Thread({
            var error: String? = null
            try {
                error = created.connect(
                    configText, username, password,
                    connTimeoutSec = connTimeoutSec,
                    classicProfile = classicProfile,
                    genericProfile = genericProfile,
                )
            } catch (t: Throwable) {
                error = "EXCEPTION: $t"
                Log.e(TAG, "openvpn connect threw", t)
            } finally {
                if (gen == generation.get()) {
                    isConnected = false
                    latch.countDown()
                }
                DiagLog.log(
                    "openvpn connect returned",
                    "server=$hostLabel error=${error ?: "clean"}",
                )
                try { created.destroy() } catch (_: Throwable) {}
            }
        }, "wallweb-openvpn").apply { isDaemon = true; start() }
        // Wait in slices so a silent server (TCP accepted, OpenVPN
        // payload never answered — poll timeout in the core log at
        // 10 s) is abandoned fast: TCP candidates already passed a
        // 2.5 s reachability check, so CONNECTING must follow within
        // ~6 s; UDP gets ~9 s (no pre-check possible).
        val connectStartedAt = System.currentTimeMillis()
        val silentLimitMs = if (usesUdp) 9_000L else 6_000L
        var arrived = false
        try {
            while (true) {
                // External stop() bumps the generation but
                // cannot count down this session's latch
                // (v0.7.8): without this check the wait ran
                // to the full timeout after a stop, and the
                // return read the SHARED isConnected, which a
                // newer session may already have set true.
                if (gen != generation.get()) break
                val elapsed = System.currentTimeMillis() - connectStartedAt
                val slice = minOf(250L, timeoutMs - elapsed)
                if (slice <= 0) break
                if (latch.await(slice, TimeUnit.MILLISECONDS)) {
                    arrived = true
                    break
                }
                if (gen != generation.get()) break
                // Reconnect loop before ever connecting: the
                // core is retrying the same failing handshake
                // (TLS/auth/transport) — two RECONNECTINGs
                // without a CONNECTED is a dead attempt, not
                // progress (v0.7.28: loops burned 90 s).
                if (!everConnected.get() && reconnectCount >= 2) {
                    DiagLog.log(
                        "openvpn reconnect loop, aborting",
                        "server=$hostLabel udp=$usesUdp " +
                            "reconnects=$reconnectCount " +
                            "elapsed=${elapsed}ms lastEvent=$lastEvent",
                    )
                    break
                }
                // Silent = server never answered, not
                // "core never emitted CONNECTING" (it
                // always does, locally, even when the
                // volunteer accepts TCP and then drops
                // the OpenVPN payload — v0.7.45 log).
                // Once AUTH arrived the TLS handshake
                // completed, so allow longer for the
                // auth reply from a slow volunteer.
                val progressLimitMs = if (sawAuth) {
                    maxOf(silentLimitMs, 12_000L)
                } else {
                    silentLimitMs
                }
                if (!sawServerResponse &&
                    elapsed >= progressLimitMs &&
                    timeoutMs > progressLimitMs
                ) {
                    pollTimedOut = true
                    DiagLog.log(
                        "openvpn silent server, aborting",
                        "server=$hostLabel udp=$usesUdp " +
                            "elapsed=${elapsed}ms lastEvent=$lastEvent",
                    )
                    break
                }
            }
        } catch (_: InterruptedException) {
            arrived = false
        }
        if (!arrived || gen != generation.get() || !isConnected) {
            return false
        }
        // Stability hold (v0.7.45 phone log: CONNECTED ->
        // immediate DECRYPT_ERROR). Returning true the
        // instant CONNECTED fires made the service burn
        // its stability/proof window on a session that
        // was already dead, then requeue a same-host
        // profile retry. Hold briefly inside the connect
        // budget: a decrypt/auth/tls failure or a drop
        // in this window returns false with the latch
        // set, so the host sinks and the next server
        // gets the time. The service's own 1 s stability
        // gate is already satisfied by lastConnectedAtMs
        // when this returns, so a healthy connect is not
        // slowed overall.
        val holdDeadline = minOf(
            connectStartedAt + timeoutMs,
            System.currentTimeMillis() + 1_200L,
        )
        while (System.currentTimeMillis() < holdDeadline) {
            if (gen != generation.get()) return false
            if (authFailed || decryptFailed || tlsFailed ||
                !isConnected
            ) {
                DiagLog.log(
                    "openvpn died in stability hold",
                    "server=$hostLabel auth=$authFailed " +
                        "decrypt=$decryptFailed tls=$tlsFailed " +
                        "connected=$isConnected",
                )
                return false
            }
            try {
                Thread.sleep(100)
            } catch (_: InterruptedException) {
                return false
            }
        }
        // Generation-scoped result: a superseded session
        // never reports the newer session's CONNECTED.
        return gen == generation.get() && isConnected &&
            !authFailed && !decryptFailed && !tlsFailed
    }

    /**
     * Stop the session. With [waitMs] > 0, wait (bounded) for the connect
     * thread to return so the TUN is fully torn down before the next
     * server/route — only call that from a background thread. From the
     * main thread use waitMs = 0; the daemon thread cleans up async.
     */
    /** Stop only if [token] is still current (v0.7.13). */
    fun stopIfCurrent(token: Int, waitMs: Long = 0) {
        stopInternal(token, waitMs)
    }

    fun stop(waitMs: Long = 0) {
        stopInternal(null, waitMs)
    }

    private fun stopInternal(expectedToken: Int?, waitMs: Long) {
        // Token check + generation bump + engine/thread
        // capture atomically (all-cores audit): the old
        // check-then-stop let a new session start in the
        // gap and be captured/killed by this stop.
        var currentEngine: OpenVpnEngine? = null
        var currentThread: Thread? = null
        synchronized(stateLock) {
            if (expectedToken != null &&
                expectedToken != generation.get()
            ) {
                return
            }
            generation.incrementAndGet()
            currentEngine = engine
            currentThread = thread
        }
        isConnected = false
        try { currentEngine?.stop() } catch (_: Throwable) {}
        if (waitMs > 0 && currentThread != null && currentThread !== Thread.currentThread()) {
            try { currentThread.join(waitMs) } catch (_: InterruptedException) {}
        }
        // Drop references only once the thread is confirmed dead
        // (or there is none). waitMs == 0 (main thread) and a join
        // timeout both keep them, so a following connect()'s
        // stop(3_000) can still join this thread instead of running
        // two cores concurrently, and isRunning stays truthful.
        if (currentThread == null || !currentThread.isAlive) {
            if (engine === currentEngine) engine = null
            if (thread === currentThread) thread = null
        }
    }

    val isRunning: Boolean get() = thread?.isAlive == true

    /** Core byte counters, or null when no session. Never throws. */
    fun stats(): OpenVpnEngine.Stats? = try {
        engine?.stats()
    } catch (_: Throwable) {
        null
    }

    companion object {
        private const val TAG = "OpenVpnRoute"

        /** True when the native core library loads on this device/ABI. */
        fun coreAvailable(): Boolean = try {
            System.loadLibrary("wallwebovpn")
            true
        } catch (_: Throwable) {
            false
        }
    }
}
