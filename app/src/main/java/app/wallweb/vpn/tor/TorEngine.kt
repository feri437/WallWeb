package app.wallweb.vpn.tor

import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.ServiceConnection
import android.os.IBinder
import android.util.Log
import app.wallweb.vpn.Config
import app.wallweb.vpn.DiagLog
import app.wallweb.vpn.ExitPolicy
import app.wallweb.vpn.HttpBody
import app.wallweb.vpn.R
import app.wallweb.vpn.vpn.TunnelProbe
import app.wallweb.vpn.vpn.TunnelProber
import net.freehaven.tor.control.RawEventListener
import net.freehaven.tor.control.TorControlConnection
import org.torproject.jni.TorService
import java.io.File
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Tor route engine (phase 3): vendored TorService/jtorctl (tor-android
 * 0.4.9.18.1, BSD-3) running libtor.so in-process + IPtProxy pluggable
 * transports + Moat-fetched bridges. Tor exposes SOCKS5 on
 * 127.0.0.1:[Config.TOR_SOCKS_PORT]; the service's Tun2Socks forwards the
 * TUN there in Tor mode (TCP only, DNS via Tor DNSPort, no Iran bypass).
 *
 * Connect flow, all bounded by the caller's budget:
 * bridges (cached, else Moat fetch) -> start PT -> write torrc -> bind
 * TorService (starts with DisableNetwork 1) -> control connection ->
 * exit-country SETCONF -> DisableNetwork 0 -> bootstrap % polling ->
 * HTTPS proof through Tor SOCKS. Transports are tried in Moat order;
 * if cached bridges all fail, one refetch + retry when budget remains.
 *
 * Tor globals are process-wide: stop() signals SHUTDOWN and unbinds;
 * the next bind waits on TorService's runLock for the old thread.
 */
class TorEngine(private val context: Context) {

    /** Progress callback: plain stage + bootstrap percent when known. */
    fun interface Progress {
        fun onProgress(stageRes: Int, bootstrapPct: Int?)
    }

    @Volatile
    var bootstrapPct: Int = 0
        private set

    @Volatile
    var activeTransport: String? = null
        private set

    @Volatile
    var exitCountry: String? = null
        private set

    @Volatile private var boundService: TorService? = null
    @Volatile private var connection: ServiceConnection? = null
    @Volatile private var control: TorControlConnection? = null
    private var ptTransport: String? = null
    private var ptToken: Long = 0L
    // Session generation (v0.7.8): bumped per transport
    // attempt. An async teardown stop() that resumes
    // after a newer session started must not reset the
    // new session's state or stop its PT (token-checked
    // in PtController).
    private val sessionGeneration =
        java.util.concurrent.atomic.AtomicInteger(0)
    @Volatile private var geoIpReady: Boolean = false
    /** Tor-over-WARP upstream SOCKS port (0 = direct). */
    @Volatile private var upstreamSocksPort: Int = 0
    private val circuitEstablished = AtomicBoolean(false)

    val isBound: Boolean get() = boundService != null
    // isAlive checks the connect worker thread too
    // (v0.7.13) while a connect is in flight.
    @Volatile private var connectThread: Thread? = null
    val isAlive: Boolean
        get() = boundService != null && control != null &&
            (connectThread?.isAlive != false ||
                bootstrapPct >= 100)
    val sessionToken: Int get() = sessionGeneration.get()
    private val stateLock = Any()

    // Exit-country lookup cache (idle audit): the
    // monitor called currentExitCountry every cycle
    // (10 s unstable / 60 s stable) and each call raced
    // THREE provider HTTPS requests through Tor on top
    // of the 5-stream probe — the pinned exit cannot
    // drift faster than circuit rotation matters, and
    // StrictNodes already pins it. Positive 5 min,
    // negative 60 s (providers down must not be
    // hammered every cycle either). Cleared on
    // connect/stop so a new session never inherits the
    // old circuit's country.
    @Volatile private var exitLookupCache: String? = null
    @Volatile private var exitLookupAtMs = 0L
    @Volatile private var exitLookupFailedAtMs = 0L

    // Per-session raw-event listener (all-cores audit):
    // one shared listener let an in-flight event from a
    // dead control connection stamp circuitEstablished /
    // bootstrapPct=100 onto the NEXT session after its
    // reset. Each attempt registers a listener capturing
    // its generation and ignores events once stale.
    @Volatile
    private var activeRawListener: RawEventListener? = null

    private fun rawListenerFor(
        generation: Int,
    ): RawEventListener = RawEventListener { keyword, data ->
        try {
            if (generation == sessionGeneration.get() &&
                keyword == "STATUS_CLIENT" && data != null &&
                data.contains("CIRCUIT_ESTABLISHED")
            ) {
                circuitEstablished.set(true)
            }
            if (generation == sessionGeneration.get() &&
                keyword == "NOTICE" && data != null && data.contains("BOOTSTRAP")) {
                parseBootstrapPct(data)?.let { bootstrapPct = it }
            }
        } catch (_: Throwable) {
        }
    }

    /**
     * Connect Tor within [budgetMs]. Blocking — IO dispatcher.
     * [exitCountryCode] ISO code or null for Auto. On success Tor stays
     * running (SOCKS proof in the returned probe); on failure everything
     * is stopped. Never throws.
     */
    fun connect(
        exitCountryCode: String?,
        budgetMs: Long,
        cancelled: AtomicBoolean,
        // MSN-GUARD lesson (v1.0.10): Tor over WARP.
        // When >0, Tor dials its guard through this
        // local SOCKS5 (the MASQUE/WARP hop) with no
        // bridges: PT processes dial directly and would
        // not ride the hop, so upstream mode is plain
        // Tor inside WARP only.
        upstreamSocksPort: Int = 0,
        progress: Progress,
    ): TunnelProbe {
        this.upstreamSocksPort = upstreamSocksPort
        connectThread = Thread.currentThread()
        clearExitLookupCache()
        // Reconnect hygiene (PART C audit): a second connect
        // over a live Tor/PT overwrote connection/ptToken,
        // leaking the old binding and PT (nobody could stop
        // them). Stop any previous session first.
        if (boundService != null || control != null ||
            ptTransport != null
        ) {
            DiagLog.log("tor connect over live session, stopping first")
            stop()
        }
        val deadline = System.currentTimeMillis() + budgetMs
        // RU/CN exit excluded (ExitPolicy): a stale
        // pin reads as Auto, never as an RU/CN exit.
        @Suppress("NAME_SHADOWING")
        val exitCountryCode = exitCountryCode
            // Shape gate (all-cores audit): the code is
            // interpolated into torrc/SETCONF as {code};
            // anything but exactly two ASCII letters is
            // Auto, never config text.
            ?.takeIf {
                it.length == 2 && it.all { c ->
                    c in 'a'..'z' || c in 'A'..'Z'
                }
            }
            ?.takeUnless { ExitPolicy.isExcluded(it) }
        exitCountry = exitCountryCode
        try {
            if (!corePresent()) {
                DiagLog.log("tor core missing", "libtor.so not in nativeLibraryDir")
                return TunnelProbe(success = false)
            }
            if (!PtController.available(context)) {
                DiagLog.log("tor PT core unavailable")
                return TunnelProbe(success = false)
            }
            geoIpReady = ensureGeoIp()
            progress.onProgress(R.string.stage_tor_bridges, null)
            val initialOptions = if (upstreamSocksPort > 0) {
                DiagLog.log(
                    "tor over warp",
                    "upstreamSocksPort=$upstreamSocksPort direct guard",
                )
                listOf(
                    BridgeOption(
                        BridgeOption.DIRECT, emptyList(), "warp",
                    ),
                )
            } else {
                bridgeOptions(deadline, cancelled)
            }
            if (initialOptions.isNullOrEmpty() || cancelled.get()) {
                DiagLog.log("tor: no bridges available")
                return TunnelProbe(success = false)
            }
            var options: List<BridgeOption> = initialOptions
            var refetched = false
            while (true) {
                val probe = tryOptions(options, exitCountryCode, deadline, cancelled, progress)
                if (probe.success || cancelled.get()) return probe
                // Cached bridges may be dead/blocked: refetch once if the
                // budget still allows a real second attempt.
                val remaining = deadline - System.currentTimeMillis()
                // Refetch only if, after the fetch budget, at least
                // one minimum transport attempt still fits (audit).
                if (refetched || upstreamSocksPort > 0 ||
                    remaining < REFETCH_MIN_REMAINING_MS + MIN_ATTEMPT_MS
                ) {
                    return probe
                }
                refetched = true
                DiagLog.log("tor: all transports failed, refetching bridges")
                MoatFetcher.invalidateCache(context)
                progress.onProgress(R.string.stage_tor_bridges, null)
                val fresh = MoatFetcher.fetch(
                    context,
                    minOf(
                        MOAT_FETCH_BUDGET_MS,
                        minOf(remaining / 3, remaining - MIN_ATTEMPT_MS),
                    ),
                )
                if (fresh.isNullOrEmpty()) return probe
                options = fresh
            }
        } catch (t: Throwable) {
            Log.e(TAG, "Tor connect failed", t)
            DiagLog.log("tor connect failed", t.toString())
            stop()
            return TunnelProbe(success = false)
        }
    }

    /** Cached bridges if fresh; else Moat fetch; else stale cache. */
    private fun bridgeOptions(
        deadlineMs: Long,
        cancelled: AtomicBoolean,
    ): List<BridgeOption>? {
        val cached = MoatFetcher.cached(context)
        // Stale-first (v1.0.8): any cached bridges
        // start transport 1 now; the refetch-after-
        // failure path below already covers dead
        // stale bridges. Waiting up to 45 s for Moat
        // before the first dial was pure delay.
        if (cached != null) {
            DiagLog.log(
                "tor bridges from cache",
                "ageH=${cached.ageMs / 3_600_000} options=${cached.options.map { it.transport }}",
            )
            return cached.options
        }
        if (cancelled.get()) return null
        val remaining = deadlineMs - System.currentTimeMillis()
        val fetched = MoatFetcher.fetch(
            context,
            minOf(MOAT_FETCH_BUDGET_MS, (remaining * 2 / 5).coerceAtLeast(10_000)),
        )
        if (!fetched.isNullOrEmpty()) return fetched
        if (cached != null) {
            DiagLog.log("tor: Moat fetch failed, using stale cached bridges")
            return cached.options
        }
        return null
    }

    private fun tryOptions(
        options: List<BridgeOption>,
        exitCountryCode: String?,
        deadlineMs: Long,
        cancelled: AtomicBoolean,
        progress: Progress,
    ): TunnelProbe {
        // Explicit PT choice (v0.7.25): preferred first,
        // others remain as honest fallback. Auto order is
        // MoatFetcher's rank-4 preference (WebTunnel ->
        // obfs4 -> Snowflake -> meek_lite -> dnstt), applied
        // on fetch and on cache read.
        val pref = sessionTransport ?: try {
            app.wallweb.vpn.Prefs.torTransport
        } catch (_: Throwable) { "auto" }
        val ordered = if (pref == "auto") options else
            options.sortedByDescending {
                it.transport.equals(pref, ignoreCase = true)
            }
        val attempts = ordered.take(MAX_TRANSPORT_ATTEMPTS)
        for ((index, option) in attempts.withIndex()) {
            if (cancelled.get()) break
            val remaining = deadlineMs - System.currentTimeMillis()
            if (remaining < MIN_ATTEMPT_MS) break
            // First transport gets the largest share; later ones split
            // rest — but never below MIN_ATTEMPT_MS while the deadline
            // allows, and never so much that later transports are
            // starved below one minimum attempt each when at least
            // two attempts fit the budget (audit: ask-mode Tor got
            // one transport only because share division dropped the
            // rest under MIN_ATTEMPT_MS).
            val transportsLeft = attempts.size - index
            val rawShare = if (index == 0 && attempts.size > 1) {
                // v0.6.0: obfs4 was progressing (64%) when its half
                // share expired; proven transport gets 2/3.
                maxOf(remaining * 2 / 3, MIN_ATTEMPT_MS)
            } else {
                remaining / transportsLeft
            }
            val reserveForLater = if (transportsLeft > 1 &&
                remaining >= MIN_ATTEMPT_MS * 2
            ) {
                // Keep at least one minimum attempt for the next
                // transport; beyond that, later ones split what's
                // left when their turn comes.
                MIN_ATTEMPT_MS
            } else {
                0L
            }
            var share = maxOf(rawShare, MIN_ATTEMPT_MS)
                .coerceAtMost(maxOf(MIN_ATTEMPT_MS, remaining - reserveForLater))
            // Snowflake calm (ACTIONABLE rank 4): UDP/WebRTC
            // is the first thing filtering kills, so in Auto
            // it gets one bounded calm window and must not
            // eat the meek/dnstt fallback budget. An explicit
            // Snowflake pick, or Snowflake as the last
            // transport standing, keeps the full share.
            if (option.transport.equals(
                    "snowflake", ignoreCase = true,
                ) && !pref.equals("snowflake", ignoreCase = true) &&
                transportsLeft > 1
            ) {
                share = minOf(share, SNOWFLAKE_CALM_MS)
                    .coerceAtLeast(MIN_ATTEMPT_MS)
            }
            val attemptDeadline = minOf(deadlineMs, System.currentTimeMillis() + share)
            DiagLog.log(
                "tor trying transport",
                "transport=${option.transport} source=${option.source} " +
                    "bridges=${option.lines.size} budgetMs=${attemptDeadline - System.currentTimeMillis()}",
            )
            val probe = tryTransport(option, exitCountryCode, attemptDeadline, cancelled, progress)
            if (probe.success) {
                activeTransport = option.transport
                return probe
            }
            stop()
            if (cancelled.get()) break
        }
        return TunnelProbe(success = false)
    }

    private fun tryTransport(
        option: BridgeOption,
        exitCountryCode: String?,
        deadlineMs: Long,
        cancelled: AtomicBoolean,
        progress: Progress,
    ): TunnelProbe = try {
        tryTransportInner(
            option, exitCountryCode, deadlineMs, cancelled, progress,
        )
    } catch (t: Throwable) {
        // Exception cleanup (v0.7.9): writeTorrc/bind/control/
        // probe exceptions used to escape with the PT + Tor
        // service left running (tryOptions only stop()s on a
        // returned failure). Clean up here and report a plain
        // failure so the next transport still gets its turn.
        // stop() is identity/token-guarded against a newer
        // session.
        DiagLog.log(
            "tor transport exception, cleaned up",
            "transport=${option.transport} error=$t",
        )
        try { stop() } catch (_: Throwable) {}
        TunnelProbe(success = false)
    }

    private fun tryTransportInner(
        option: BridgeOption,
        exitCountryCode: String?,
        deadlineMs: Long,
        cancelled: AtomicBoolean,
        progress: Progress,
    ): TunnelProbe {
        // Bump under stateLock (all-cores audit): stop's
        // token-check + capture holds the same lock, so a
        // stopIfCurrent can never slip between the check
        // and the capture and kill this new session.
        val generation = synchronized(stateLock) {
            sessionGeneration.incrementAndGet()
        }
        bootstrapPct = 0
        circuitEstablished.set(false)
        // 1) Pluggable transport (unless direct).
        var ptPort = 0
        if (option.transport != BridgeOption.DIRECT) {
            val (port, token) = PtController.startWithToken(
                context, option.transport,
                snowflakeLine = option.lines.firstOrNull(),
            )
            ptPort = port
            if (ptPort <= 0) {
                DiagLog.log("tor PT start failed", "transport=${option.transport}")
                return TunnelProbe(success = false)
            }
            ptTransport = option.transport
            ptToken = token
        } else {
            ptTransport = null
            ptToken = 0L
        }
        // 2) torrc (bridge lines only from Moat cache/fetch).
        // A failed torrc write must abort (v0.7.11 audit):
        // proceeding ran tor with the PREVIOUS session's
        // bridges/ExitNodes.
        if (!writeTorrc(option, ptPort, exitCountryCode)) {
            return TunnelProbe(success = false)
        }
        // 3) Bind TorService; it starts tor with DisableNetwork 1.
        progress.onProgress(R.string.stage_tor_starting, 0)
        val service = bindTorService(deadlineMs) ?: run {
            DiagLog.log("tor service bind failed")
            return TunnelProbe(success = false)
        }
        // 4) Wait for the control connection.
        val conn = awaitControl(service, deadlineMs, cancelled) ?: run {
            DiagLog.log("tor control connection timeout")
            return TunnelProbe(success = false)
        }
        control = conn
        val listener = rawListenerFor(generation)
        activeRawListener = listener
        try {
            conn.addRawEventListener(listener)
            conn.setEvents(listOf("STATUS_CLIENT", "NOTICE", "WARN"))
        } catch (t: Throwable) {
            Log.w(TAG, "tor setEvents failed", t)
        }
        // 5) Exit country via SETCONF (also in torrc), then networking on.
        try {
            if (geoIpReady) {
                // RU/CN exits excluded even in Auto
                // (ExitPolicy); torrc carries it too.
                conn.setConf(
                    "ExcludeExitNodes",
                    ExitPolicy.TOR_EXCLUDE_EXIT_NODES,
                )
            }
            if (exitCountryCode != null && geoIpReady) {
                conn.setConf("ExitNodes", "{${exitCountryCode.lowercase()}}")
                conn.setConf("StrictNodes", "1")
            } else {
                if (exitCountryCode != null) {
                    // No GeoIP = country codes match nothing; StrictNodes
                    // would stall bootstrap. Connect Auto instead.
                    DiagLog.log("tor exit country dropped (no GeoIP)", "wanted=$exitCountryCode")
                }
                conn.resetConf(listOf("ExitNodes", "StrictNodes"))
                if (!geoIpReady) {
                    conn.resetConf(
                        listOf("ExcludeExitNodes"),
                    )
                }
            }
        } catch (t: Throwable) {
            Log.w(TAG, "tor exit-country SETCONF failed", t)
            DiagLog.log("tor exit SETCONF failed", t.toString())
            // Pinned country + failed SETCONF (PART C audit):
            // continuing could exit anywhere and only the
            // proof lookup would catch it — fail the attempt
            // honestly instead. (torrc also carries ExitNodes,
            // so this is belt-and-braces, not the only gate.)
            if (exitCountryCode != null && geoIpReady) {
                return TunnelProbe(success = false)
            }
        }
        try {
            conn.setConf("DisableNetwork", "0")
        } catch (t: Throwable) {
            Log.w(TAG, "tor DisableNetwork=0 failed", t)
            return TunnelProbe(success = false)
        }
        // 6) Bootstrap polling with plain progress.
        // Proof reserve (v0.7.45): bootstrap was allowed
        // to consume the WHOLE attempt share, so a
        // transport reaching 100% near its deadline left
        // the SOCKS proof a few seconds, chopped across
        // three trace endpoints — proof failed on a
        // working circuit (webtunnel and obfs4 both).
        // Bootstrap now stops at deadline-reserve; at
        // >=85% it may eat into the reserve down to a
        // hard 10 s proof floor (nearly-there bootstrap
        // + one fast proof beats abandoning it), and a
        // pinned exit country reserves lookup time too.
        val attemptMs = deadlineMs - System.currentTimeMillis()
        val proofReserveMs = when {
            attemptMs >= 90_000 -> 25_000L
            attemptMs >= 55_000 -> 20_000L
            else -> 14_000L
        } + if (exitCountryCode != null) 6_000L else 0L
        val bootstrapDeadlineMs = deadlineMs - proofReserveMs
        progress.onProgress(R.string.stage_tor_bootstrap, 0)
        var lastReported = -1
        var lastProgressAt = System.currentTimeMillis()
        var stalled = false
        while (!cancelled.get()) {
            val nowMs = System.currentTimeMillis()
            val hardFloorMs = deadlineMs - 10_000L
            if (nowMs >= deadlineMs) break
            if (nowMs >= bootstrapDeadlineMs &&
                (bootstrapPct < 85 || nowMs >= hardFloorMs)
            ) {
                break
            }
            val pct = pollBootstrapPct(conn)
            if (pct != null && pct > bootstrapPct) {
                bootstrapPct = pct
                lastProgressAt = System.currentTimeMillis()
            }
            if (bootstrapPct != lastReported) {
                lastReported = bootstrapPct
                progress.onProgress(R.string.stage_tor_bootstrap, bootstrapPct)
                DiagLog.log("tor bootstrap", "pct=$bootstrapPct transport=${option.transport}")
            }
            if (bootstrapPct >= 100 || circuitEstablished.get()) break
            // Field log: webtunnel sat at 50% for 80 s, obfs4 at 45%.
            // A long flat line means this bridge set is not getting a
            // circuit — bail early so the next transport / refetched
            // bridges get their chance inside the budget instead of
            // burning it all on one stalled attempt.
            if (bootstrapPct in 0..99 &&
                System.currentTimeMillis() - lastProgressAt >
                if (bootstrapPct == 0) BOOTSTRAP_STALL_MS * 2 else BOOTSTRAP_STALL_MS
            ) {
                stalled = true
                DiagLog.log(
                    "tor bootstrap stalled",
                    "pct=$bootstrapPct transport=${option.transport} " +
                        "flatForMs=${System.currentTimeMillis() - lastProgressAt}",
                )
                break
            }
            Thread.sleep(1_000)
        }
        if (cancelled.get()) return TunnelProbe(success = false)
        if (bootstrapPct < 100 && !circuitEstablished.get()) {
            DiagLog.log(
                if (stalled) "tor bootstrap stall-abort" else "tor bootstrap timeout",
                "pct=$bootstrapPct transport=${option.transport} " +
                    "proofReserveMs=$proofReserveMs",
            )
            return TunnelProbe(success = false)
        }
        bootstrapPct = 100
        progress.onProgress(R.string.stage_tor_bootstrap, 100)
        // Circuit wait: bootstrap 100% / CIRCUIT_ESTABLISHED
        // can precede a usable exit circuit; the first
        // SOCKS stream then queues behind circuit build
        // and eats the whole proof timeout. Give the
        // circuit a bounded head start inside the reserve
        // (only when the event has not fired yet).
        if (!circuitEstablished.get()) {
            val circuitDeadline = minOf(
                deadlineMs - 8_000L,
                System.currentTimeMillis() + 8_000L,
            )
            while (!circuitEstablished.get() &&
                System.currentTimeMillis() < circuitDeadline &&
                !cancelled.get()
            ) {
                Thread.sleep(250)
            }
            DiagLog.log(
                "tor circuit wait",
                "established=${circuitEstablished.get()} " +
                    "remainingMs=${deadlineMs - System.currentTimeMillis()}",
            )
        }
        // 7) Real HTTPS proof through Tor SOCKS.
        // allowTorExit: loc=T1 is CF recognising the Tor
        // exit, i.e. proof, not failure (see TunnelProber).
        // fastAccept: proof first, ping after — the old
        // samples=4 measure ran inside the same timeout
        // and a slow median could not fail proof, but it
        // delayed the success decision to the deadline.
        // Retries signal NEWNYM so a retry does not reuse
        // the same exit circuit that just failed (Tor
        // rate-limits NEWNYM to ~10 s; a fast first proof
        // simply gets the same circuit, no harm).
        var probe = TunnelProbe(success = false)
        var proofTry = 0
        while (proofTry < 3 && !cancelled.get()) {
            val left = deadlineMs - System.currentTimeMillis()
            if (left < 3_000) break
            // Keep time for one more try + exit lookup
            // unless this is the last affordable attempt.
            val lookupReserve = if (exitCountryCode != null) {
                6_000L
            } else {
                0L
            }
            val tryTimeout = if (proofTry == 0 &&
                left > 30_000L + lookupReserve
            ) {
                18_000L
            } else {
                (left - lookupReserve).coerceAtLeast(3_000L)
            }
            DiagLog.log(
                "tor SOCKS proof try",
                "transport=${option.transport} try=${proofTry + 1} " +
                    "timeoutMs=$tryTimeout remainingMs=$left",
            )
            probe = TunnelProber.probeOnce(
                timeoutMs = tryTimeout.toInt(),
                port = Config.TOR_SOCKS_PORT,
                fastAccept = true,
                allowTorExit = true,
            )
            if (probe.success) break
            proofTry++
            if (proofTry >= 3 || cancelled.get()) break
            try {
                conn.signal("NEWNYM")
            } catch (_: Throwable) {
            }
            val sleepMs = minOf(
                1_500L,
                (deadlineMs - System.currentTimeMillis())
                    .coerceAtLeast(0L),
            )
            if (sleepMs <= 0) break
            Thread.sleep(sleepMs)
        }
        if (!probe.success) {
            DiagLog.log(
                "tor SOCKS proof failed",
                "transport=${option.transport} tries=${proofTry + 1} " +
                    "circuitEstablished=${circuitEstablished.get()}",
            )
            return probe
        }
        // Exit country: a valid trace loc is already the
        // answer; only T1 (null here) needs the SOCKS
        // lookup. The old code looked up unconditionally
        // and then DISCARDED a valid trace loc when the
        // lookup failed (exitCountry=null in Auto).
        val traceExit = probe.exitCountry
        val realExit = when {
            traceExit != null -> traceExit
            else -> lookupExitCountry(deadlineMs)
        }
        if (realExit != null) {
            // RU/CN exit excluded (ExitPolicy) even
            // when ExcludeExitNodes could not apply
            // (no GeoIP): fail, next transport retries
            // on a fresh circuit.
            if (ExitPolicy.isExcluded(realExit)) {
                DiagLog.log(
                    "tor exit excluded, proof failed",
                    "exit=$realExit",
                )
                return TunnelProbe(success = false)
            }
            if (exitCountryCode != null &&
                !realExit.equals(exitCountryCode, ignoreCase = true)
            ) {
                DiagLog.log(
                    "tor exit country mismatch",
                    "wanted=$exitCountryCode got=$realExit",
                )
                return TunnelProbe(success = false)
            }
            probe = probe.copy(exitCountry = realExit)
        } else if (exitCountryCode != null) {
            // A country was requested but the exit cannot be
            // verified: claiming success would silently deliver
            // a possibly-wrong-country exit (audit). Fail the
            // proof; the next transport/retry may verify.
            DiagLog.log(
                "tor exit unverifiable, proof failed",
                "wanted=$exitCountryCode",
            )
            return TunnelProbe(success = false)
        }
        // Ping after proof, capped at ~800 ms: it must
        // never hold CONNECTED (the old measure could
        // median for up to 12 s after proof+exit had
        // already passed). A Tor median rarely lands
        // two samples inside 800 ms, so ping usually
        // stays unmeasured (—) here and the monitor's
        // first cycle fills it; the cold proof duration
        // is never dressed up as a provisional ping.
        // Unmeasured ping never un-proves the circuit.
        val pingLeft = deadlineMs - System.currentTimeMillis()
        if (pingLeft >= 800 && !cancelled.get()) {
            val delay = TunnelProber.measureRealDelayMs(
                port = Config.TOR_SOCKS_PORT,
                deadlineMs = minOf(
                    deadlineMs,
                    System.currentTimeMillis() + 800L,
                ),
                samples = 3,
            )
            if (delay != null) {
                probe = probe.copy(
                    latencyMs = delay.ms,
                    measuredAtMs = delay.measuredAtMs,
                    samples = delay.samples,
                )
            }
        }
        exitCountry = probe.exitCountry
        DiagLog.log(
            "tor connected",
            "transport=${option.transport} ping=${probe.latencyMs}ms exit=${probe.exitCountry}",
        )
        return probe
    }

    /**
     * Real Tor exit country via SOCKS lookup; null only when every
     * provider fails. Field log 2026-12-12: single provider
     * (ipapi.co, which rate-limits/blocks Tor exits) returned
     * nothing, so exit showed null despite a working circuit.
     * Providers are tried in order, each short-timeout, failures
     * logged — never fabricate a country.
     */
    private fun lookupExitCountry(deadlineMs: Long): String? {
        val proxy = java.net.Proxy(
            java.net.Proxy.Type.SOCKS,
            java.net.InetSocketAddress.createUnresolved(
                "127.0.0.1", Config.TOR_SOCKS_PORT,
            ),
        )
        // (url, regex extracting the ISO code from the body)
        // ipapi first: field log 2026-12-12 country.is answered
        // "T1" for a Tor exit after 15 s, ipwho failed, ipapi
        // answered NL — order by proven usefulness, 5 s timeouts.
        val providers = listOf(
            "https://ipapi.co/country_code/" to
                Regex("""^([A-Za-z]{2})$"""),
            "https://ipwho.is/" to
                Regex(""""country_code"\s*:\s*"([A-Za-z]{2})""""),
            "https://api.country.is/" to
                Regex(""""country"\s*:\s*"([A-Za-z]{2})""""),
        )
        // Parallel providers (v0.7.45): sequential 5 s
        // timeouts meant a pinned-country proof could
        // spend its whole lookup reserve on the first
        // dead provider and fail unverifiable. All three
        // race inside the same deadline; first valid
        // code wins, losers are watchdog-cut at it.
        val remainingMs = deadlineMs - System.currentTimeMillis()
        if (remainingMs < 500) return null
        val result = java.util.concurrent.atomic.AtomicReference<String?>(null)
        val latch = CountDownLatch(providers.size)
        // Loser connections (idle audit): they used to
        // run to the deadline after a winner landed,
        // holding Tor streams + downloading bodies
        // nobody reads. Tracked so the winner path can
        // disconnect them at once.
        val conns = java.util.Collections.synchronizedList(
            mutableListOf<java.net.HttpURLConnection>(),
        )
        for ((url, regex) in providers) {
            Thread {
                try {
                    val providerTimeoutMs = minOf(
                        8_000L,
                        (deadlineMs - System.currentTimeMillis())
                            .coerceAtLeast(1L),
                    ).toInt()
                    val conn = java.net.URL(url)
                        .openConnection(proxy) as java.net.HttpURLConnection
                    conns.add(conn)
                    conn.connectTimeout = providerTimeoutMs
                    conn.readTimeout = providerTimeoutMs
                    conn.setRequestProperty("User-Agent", "WallWeb-Android")
                    val body = HttpBody.withDeadline(
                        conn, deadlineMs,
                    ) {
                        HttpBody.readText(
                            conn, deadlineMs, 65_536,
                        )
                    }?.trim().orEmpty()
                    val code = regex.find(body)?.groupValues?.getOrNull(1)
                        ?.uppercase()
                        ?.takeIf { it.length == 2 && it != "T1" }
                    if (code != null) {
                        if (result.compareAndSet(null, code)) {
                            DiagLog.log(
                                "tor exit lookup ok",
                                "via=$url exit=$code",
                            )
                        }
                    } else {
                        DiagLog.log(
                            "tor exit lookup empty",
                            "via=$url body=${body.take(60)}",
                        )
                    }
                } catch (t: Throwable) {
                    DiagLog.log(
                        "tor exit lookup failed",
                        "via=$url error=${t.javaClass.simpleName}",
                    )
                } finally {
                    latch.countDown()
                }
            }.apply { isDaemon = true }.start()
        }
        // Wait for the first success or all failures,
        // never past the caller's deadline.
        while (result.get() == null &&
            latch.count > 0 &&
            System.currentTimeMillis() < deadlineMs
        ) {
            latch.await(100, TimeUnit.MILLISECONDS)
        }
        if (result.get() != null) {
            synchronized(conns) {
                conns.forEach {
                    try { it.disconnect() } catch (_: Throwable) {}
                }
            }
        }
        return result.get()
    }

    /** Current real exit country for the monitor's drift
     *  check (PART C audit): the generic Cloudflare trace
     *  reports loc=T1 for Tor exits, so the monitor's
     *  torDrift comparison could never fire. Bounded by
     *  [budgetMs]; null = unverified, never fabricated. */
    fun currentExitCountry(budgetMs: Long): String? {
        val now = System.currentTimeMillis()
        exitLookupCache?.let { cached ->
            if (now - exitLookupAtMs < 300_000) return cached
        }
        if (now - exitLookupFailedAtMs < 60_000) return null
        val found =
            lookupExitCountry(now + budgetMs)
        if (found != null) {
            exitLookupCache = found
            exitLookupAtMs = System.currentTimeMillis()
        } else {
            exitLookupFailedAtMs = System.currentTimeMillis()
        }
        return found
    }

    private fun clearExitLookupCache() {
        exitLookupCache = null
        exitLookupAtMs = 0L
        exitLookupFailedAtMs = 0L
    }

    fun stopIfCurrent(token: Int) {
        stopInternal(expectedToken = token)
    }

    /** Stop Tor + PT. Safe from any thread; never throws. */
    fun stop() {
        stopInternal(expectedToken = null)
    }

    private fun stopInternal(expectedToken: Int?) {
        // Token check + capture-and-null atomically under
        // stateLock (all-cores audit): the old
        // check-then-stop released the lock between, so a
        // new session could start in the gap and this
        // stop captured and killed ITS control/PT. A
        // reconnect may still start while the shutdown
        // below runs — identity (captured instances + PT
        // token + generation) keeps every later step safe
        // against that newer session (v0.7.8).
        var capturedGeneration = 0
        var capturedControl: TorControlConnection? = null
        var conn: ServiceConnection? = null
        var capturedPt: String? = null
        var capturedPtToken = 0L
        var capturedListener: RawEventListener? = null
        synchronized(stateLock) {
            if (expectedToken != null &&
                expectedToken != sessionGeneration.get()
            ) {
                return
            }
            capturedGeneration = sessionGeneration.get()
            capturedControl = control
            conn = connection
            capturedPt = ptTransport
            capturedPtToken = ptToken
            capturedListener = activeRawListener
            control = null
            connection = null
            boundService = null
            ptTransport = null
            ptToken = 0L
            activeRawListener = null
        }
        clearExitLookupCache()
        try {
            if (capturedListener != null) {
                capturedControl?.removeRawEventListener(
                    capturedListener,
                )
            }
        } catch (_: Throwable) {
        }
        try {
            capturedControl?.shutdownTor("SHUTDOWN")
        } catch (_: Throwable) {
        }
        // Close the control connection and bounded-wait
        // for the SOCKS port to free (v0.7.13): stop used
        // to return while tor still held the ports.
        // (TorControlConnection has no close(); SHUTDOWN + port-free wait below is the bounded exit proof.)
        val stopDeadline = System.currentTimeMillis() + 3_000
        while (System.currentTimeMillis() < stopDeadline &&
            app.wallweb.vpn.CorePidFile.portBound(
                app.wallweb.vpn.Config.TOR_SOCKS_PORT,
            )
        ) {
            Thread.sleep(100)
        }
        if (conn != null) {
            try {
                context.unbindService(conn)
            } catch (_: Throwable) {
            }
        }
        capturedPt?.let {
            PtController.stopIfCurrent(
                context, it, capturedPtToken,
            )
        }
        // Reset shared state only when no newer session
        // started while this stop was shutting down.
        if (sessionGeneration.get() == capturedGeneration) {
            activeTransport = null
            bootstrapPct = 0
            circuitEstablished.set(false)
        }
    }

    fun corePresent(): Boolean =
        File(context.applicationInfo.nativeLibraryDir, "libtor.so").exists()

    /**
     * Copy bundled GeoIP (assets/geoip from tor-android AAR) to files.
     * v0.3.2 bug: it lived in res/raw and ensureGeoIp called
     * openRawResourceFd(), which throws NotFoundException for compressed
     * resources — the copy never ran, GeoIPFile was never set, and
     * ExitNodes {se} + StrictNodes 1 then had no country data to match,
     * stalling bootstrap at ~50% (field log 2026-12-11). Assets stream
     * copy has no such trap. Returns true when a usable file is present.
     */
    private fun ensureGeoIp(): Boolean {
        return try {
            val dir = File(context.filesDir, "tor")
            dir.mkdirs()
            val dest = File(dir, "geoip")
            if (dest.exists() && dest.length() == GEOIP_SIZE_BYTES) return true
            context.assets.open("geoip").use { input ->
                dest.outputStream().use { output -> input.copyTo(output) }
            }
            DiagLog.log("tor geoip copied", "bytes=${dest.length()}")
            dest.length() == GEOIP_SIZE_BYTES
        } catch (t: Throwable) {
            // ExitNodes needs GeoIP; Auto still works without it.
            Log.w(TAG, "geoip copy failed", t)
            DiagLog.log("tor geoip copy failed", t.toString())
            File(context.filesDir, "tor/geoip").length() == GEOIP_SIZE_BYTES
        }
    }

    private fun writeTorrc(
        option: BridgeOption,
        ptPort: Int,
        exitCountryCode: String?,
    ): Boolean {
        val geoip = File(context.filesDir, "tor/geoip")
        val logFile = File(context.filesDir, "tor/tor.log")
        // Log rotation (v0.7.13): tor.log grew unbounded.
        try {
            if (logFile.length() > 1_048_576) {
                val old = File(context.filesDir, "tor/tor.log.1")
                old.delete()
                logFile.renameTo(old)
            }
        } catch (_: Throwable) {}
        val lines = mutableListOf(
            // SOCKSPort/HTTPTunnelPort/DisableNetwork live in the defaults
            // torrc (TorService.setDefaultProxyPorts) — SOCKSPort lines
            // accumulate, so they must not be repeated here.
            "DNSPort 127.0.0.1:${Config.TOR_DNS_PORT}",
            "AutomapHostsOnResolve 1",
            "VirtualAddrNetworkIPv4 10.192.0.0/10",
            "ClientOnly 1",
            "AvoidDiskWrites 1",
            "DormantClientTimeout 10 minutes",
            // v0.7.19: default 30 s proactive circuit
            // building is idle data/battery; 60 s still
            // keeps a circuit ready for new streams.
            "NewCircuitPeriod 60",
            // A SOCKS stream must not queue forever behind
            // a dead circuit (default has no stream
            // timeout): 25 s bounds proof/TUN streams and
            // lets Tor attach the next stream elsewhere.
            "CircuitStreamTimeout 25",
            "DormantCanceledByStartup 1",
            "SafeLogging 1",
            "Log notice file ${logFile.absolutePath}",
        )
        if (geoIpReady) lines += "GeoIPFile ${geoip.absolutePath}"
        if (upstreamSocksPort > 0) {
            // Tor over WARP: guard dials through the
            // local MASQUE/WARP SOCKS hop. Direct only
            // (UseBridges 0 below); exit country rules
            // still apply on top.
            lines += "Socks5Proxy 127.0.0.1:$upstreamSocksPort"
        }
        if (option.transport == BridgeOption.DIRECT) {
            lines += "UseBridges 0"
        } else {
            lines += "UseBridges 1"
            lines += "ClientTransportPlugin ${option.transport} socks5 127.0.0.1:$ptPort"
            option.lines.take(6).forEach { raw ->
                // Bridge lines come from Moat/cache: single line, no
                // torrc directive injection. The line must also
                // START with its transport name (PART C audit):
                // a bare "ip:port fingerprint" line is a plain
                // (non-PT) bridge — Tor would connect to it
                // directly, exposing Tor use, under a PT label.
                val clean = raw.trim().replace(Regex("[\r\n]+"), " ")
                if (clean.length < 1024 &&
                    clean.startsWith(option.transport + " ")
                ) {
                    lines += "Bridge $clean"
                } else {
                    DiagLog.log(
                        "tor bridge line rejected",
                        "transport=${option.transport}",
                    )
                }
            }
            if (lines.none { it.startsWith("Bridge ") }) {
                DiagLog.log(
                    "tor no usable bridge lines",
                    "transport=${option.transport}",
                )
                return false
            }
        }
        if (geoIpReady) {
            lines += "ExcludeExitNodes " +
                ExitPolicy.TOR_EXCLUDE_EXIT_NODES
        }
        if (exitCountryCode != null && geoIpReady) {
            lines += "ExitNodes {${exitCountryCode.lowercase()}}"
            lines += "StrictNodes 1"
        }
        return try {
            TorService.getTorrc(context).writeText(lines.joinToString("\n") + "\n")
            true
        } catch (t: Throwable) {
            Log.e(TAG, "torrc write failed", t)
            DiagLog.log("torrc write failed", t.toString())
            false
        }
    }

    private fun bindTorService(deadlineMs: Long): TorService? {
        val latch = CountDownLatch(1)
        var service: TorService? = null
        val conn = object : ServiceConnection {
            override fun onServiceConnected(name: ComponentName?, binder: IBinder?) {
                service = (binder as? TorService.LocalBinder)?.service
                latch.countDown()
            }

            override fun onServiceDisconnected(name: ComponentName?) {
                // Identity-checked: a stale binding disconnecting
                // must not clear the new session's state.
                if (connection === this) {
                    boundService = null
                    control = null
                }
            }
        }
        connection = conn
        val intent = Intent(context, TorService::class.java)
        val bound = try {
            context.bindService(intent, conn, Context.BIND_AUTO_CREATE)
        } catch (t: Throwable) {
            Log.e(TAG, "bindService TorService failed", t)
            false
        }
        if (!bound) {
            connection = null
            return null
        }
        val waitMs = (deadlineMs - System.currentTimeMillis()).coerceIn(1_000, 20_000)
        val arrived = try {
            latch.await(waitMs, TimeUnit.MILLISECONDS)
        } catch (_: InterruptedException) {
            false
        }
        if (!arrived || service == null || connection !== conn) {
            // Bind timed out (or stop() superseded us): unbind, or
            // the late onServiceConnected would resurrect a Tor
            // service nobody owns, holding the SOCKS/DNS ports for
            // the next attempt (audit).
            DiagLog.log(
                "tor bind timeout, unbinding",
                "arrived=$arrived service=${service != null}",
            )
            if (connection === conn) connection = null
            try { context.unbindService(conn) } catch (_: Throwable) {}
            return null
        }
        boundService = service
        return service
    }

    private fun awaitControl(
        service: TorService,
        deadlineMs: Long,
        cancelled: AtomicBoolean,
    ): TorControlConnection? {
        while (System.currentTimeMillis() < deadlineMs && !cancelled.get()) {
            val conn = try {
                service.torControlConnection
            } catch (_: Throwable) {
                null
            }
            if (conn != null) return conn
            Thread.sleep(500)
        }
        return null
    }

    private fun pollBootstrapPct(conn: TorControlConnection): Int? = try {
        // "NOTICE BOOTSTRAP PROGRESS=85 TAG=... SUMMARY=\"...\""
        parseBootstrapPct(conn.getInfo("status/bootstrap-phase"))
    } catch (_: Throwable) {
        null
    }

    companion object {
        // Session snapshot (settings audit): the Tor
        // transport choice was read live from Prefs at
        // every Tor attempt, so changing it mid-session
        // (Settings toast: "next connect") silently
        // re-aimed the running session's failover /
        // reconnect Tor attempt. The service publishes
        // its connect-time choice here, like the DNS
        // snapshot; null = no session, read Prefs.
        // (Merged into this companion by all-cores
        // audit: a second companion object does not
        // compile.)
        @Volatile var sessionTransport: String? = null

        fun clearSessionTransport() {
            sessionTransport = null
        }

        private const val TAG = "TorEngine"
        private const val MOAT_FETCH_BUDGET_MS = 45_000L
        // 5: WebTunnel, obfs4, Snowflake, meek_lite, dnstt.
        private const val MAX_TRANSPORT_ATTEMPTS = 5
        private const val MIN_ATTEMPT_MS = 30_000L
        /** Snowflake's bounded calm window in Auto order. */
        private const val SNOWFLAKE_CALM_MS = 60_000L
        private const val BOOTSTRAP_STALL_MS = 30_000L
        // assets/geoip size (tor-android 0.4.9.18.1); update on Tor bump.
        private const val GEOIP_SIZE_BYTES = 9_955_331L
        private const val REFETCH_MIN_REMAINING_MS = 60_000L

        fun parseBootstrapPct(text: String?): Int? {
            if (text == null) return null
            val match = Regex("""PROGRESS=(\d+)""").find(text) ?: return null
            return match.groupValues[1].toIntOrNull()?.coerceIn(0, 100)
        }

        /** Curated exit countries (many Tor exits) + Auto in the UI. */
        val EXIT_COUNTRIES = listOf(
            "DE", "NL", "SE", "CH", "FR", "US", "CA", "JP",
            "GB", "AT", "FI", "NO", "DK", "PL", "CZ", "RO",
        )
    }
}
