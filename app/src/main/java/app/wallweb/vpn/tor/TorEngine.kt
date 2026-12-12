package app.wallweb.vpn.tor

import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.ServiceConnection
import android.os.IBinder
import android.util.Log
import app.wallweb.vpn.Config
import app.wallweb.vpn.DiagLog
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

    private val rawListener = RawEventListener { keyword, data ->
        try {
            if (keyword == "STATUS_CLIENT" && data != null &&
                data.contains("CIRCUIT_ESTABLISHED")
            ) {
                circuitEstablished.set(true)
            }
            if (keyword == "NOTICE" && data != null && data.contains("BOOTSTRAP")) {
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
        progress: Progress,
    ): TunnelProbe {
        connectThread = Thread.currentThread()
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
            val initialOptions = bridgeOptions(deadline, cancelled)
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
                if (refetched ||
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
        if (cached != null && cached.isFresh) {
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
        val pref = try {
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
        sessionGeneration.incrementAndGet()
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
        try {
            conn.addRawEventListener(rawListener)
            conn.setEvents(listOf("STATUS_CLIENT", "NOTICE", "WARN"))
        } catch (t: Throwable) {
            Log.w(TAG, "tor setEvents failed", t)
        }
        // 5) Exit country via SETCONF (also in torrc), then networking on.
        try {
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
        progress.onProgress(R.string.stage_tor_bootstrap, 0)
        var lastReported = -1
        var lastProgressAt = System.currentTimeMillis()
        var stalled = false
        while (System.currentTimeMillis() < deadlineMs && !cancelled.get()) {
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
                "pct=$bootstrapPct transport=${option.transport}",
            )
            return TunnelProbe(success = false)
        }
        bootstrapPct = 100
        progress.onProgress(R.string.stage_tor_bootstrap, 100)
        // 7) Real HTTPS proof through Tor SOCKS (exit + ping).
        // No 5 s floor past the deadline (v0.7.7):
        // a 5 s floor on remaining let the proof run
        // seconds beyond the attempt budget it was given.
        val remaining = deadlineMs - System.currentTimeMillis()
        var probe = if (remaining < 300) {
            TunnelProbe(success = false)
        } else {
            TunnelProber.probeOnce(
                timeoutMs = minOf(25_000L, remaining).toInt(),
                port = Config.TOR_SOCKS_PORT,
                samples = 4,
            )
        }
        var tries = 0
        while (!probe.success && tries < 2 &&
            System.currentTimeMillis() < deadlineMs && !cancelled.get()
        ) {
            val sleepMs = minOf(
                2_000L, deadlineMs - System.currentTimeMillis(),
            )
            if (sleepMs <= 0) break
            Thread.sleep(sleepMs)
            val left = deadlineMs - System.currentTimeMillis()
            if (left < 300) break
            probe = TunnelProber.probeOnce(
                timeoutMs = minOf(25_000L, left).toInt(),
                port = Config.TOR_SOCKS_PORT,
                samples = 4,
            )
            tries++
        }
        if (probe.success) {
            // Cloudflare trace reports loc=T1 for Tor exits, so the
            // real exit country (SE picked in field log) was never
            // shown. Look it up through the Tor SOCKS itself.
            val realExit = lookupExitCountry(deadlineMs)
            // Never fabricate the requested country: if the lookup
            // fails, exit stays unknown (T1 filtered by UI); if a
            // country was requested and the real exit differs, the
            // restriction did not hold — fail the proof honestly.
            if (realExit != null) {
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
            } else {
                probe = probe.copy(exitCountry = null)
            }
            exitCountry = probe.exitCountry
            DiagLog.log(
                "tor connected",
                "transport=${option.transport} ping=${probe.latencyMs}ms exit=${probe.exitCountry}",
            )
        } else {
            DiagLog.log("tor SOCKS proof failed", "transport=${option.transport}")
        }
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
        for ((url, regex) in providers) {
            // Threaded attempt deadline (v0.7.7): each
            // provider gets min(5 s, remaining), never a
            // fresh 5 s past the caller's budget — three
            // providers used to add up to 15 s overshoot.
            val remainingMs = deadlineMs -
                System.currentTimeMillis()
            if (remainingMs < 300) return null
            val providerTimeoutMs =
                minOf(5_000L, remainingMs).toInt()
            try {
                val conn = java.net.URL(url)
                    .openConnection(proxy) as java.net.HttpURLConnection
                conn.connectTimeout = providerTimeoutMs
                conn.readTimeout = providerTimeoutMs
                conn.setRequestProperty("User-Agent", "WallWeb-Android")
                // Watchdog at the provider deadline (v0.7.6)
                // covers connect+headers+body.
                val providerDeadlineMs =
                    System.currentTimeMillis() + providerTimeoutMs
                val body = HttpBody.withDeadline(
                    conn, providerDeadlineMs,
                ) {
                    HttpBody.readText(
                        conn, providerDeadlineMs, 65_536,
                    )
                }?.trim().orEmpty()
                val code = regex.find(body)?.groupValues?.getOrNull(1)
                    ?.uppercase()
                    ?.takeIf { it.length == 2 && it != "T1" }
                if (code != null) {
                    DiagLog.log("tor exit lookup ok", "via=$url exit=$code")
                    return code
                }
                DiagLog.log(
                    "tor exit lookup empty",
                    "via=$url body=${body.take(60)}",
                )
            } catch (t: Throwable) {
                DiagLog.log(
                    "tor exit lookup failed",
                    "via=$url error=${t.javaClass.simpleName}",
                )
            }
        }
        return null
    }

    /** Current real exit country for the monitor's drift
     *  check (PART C audit): the generic Cloudflare trace
     *  reports loc=T1 for Tor exits, so the monitor's
     *  torDrift comparison could never fire. Bounded by
     *  [budgetMs]; null = unverified, never fabricated. */
    fun currentExitCountry(budgetMs: Long): String? =
        lookupExitCountry(System.currentTimeMillis() + budgetMs)

    fun stopIfCurrent(token: Int) {
        synchronized(stateLock) {
            if (token != sessionGeneration.get()) return
        }
        stop()
    }

    /** Stop Tor + PT. Safe from any thread; never throws. */
    fun stop() {
        // Capture-and-null first: a reconnect may start a new session
        // while this stop runs on a teardown thread. Identity
        // (captured instances + PT token + generation) makes
        // every later step safe against that newer session
        // (v0.7.8): the PT stop is token-checked and the
        // state reset at the end is generation-checked.
        val capturedGeneration = sessionGeneration.get()
        val capturedControl = control
        if (control === capturedControl) control = null
        val conn = connection
        if (connection === conn) connection = null
        val capturedBound = boundService
        if (boundService === capturedBound) boundService = null
        val capturedPt = ptTransport
        val capturedPtToken = ptToken
        if (ptTransport == capturedPt && ptToken == capturedPtToken) {
            ptTransport = null
            ptToken = 0L
        }
        try {
            capturedControl?.removeRawEventListener(rawListener)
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
            "DormantCanceledByStartup 1",
            "SafeLogging 1",
            "Log notice file ${logFile.absolutePath}",
        )
        if (geoIpReady) lines += "GeoIPFile ${geoip.absolutePath}"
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
        private const val TAG = "TorEngine"
        private const val MOAT_FETCH_BUDGET_MS = 45_000L
        // 5: WebTunnel, obfs4, Snowflake, meek_lite, dnstt.
        private const val MAX_TRANSPORT_ATTEMPTS = 5
        private const val MIN_ATTEMPT_MS = 45_000L
        /** Snowflake's bounded calm window in Auto order. */
        private const val SNOWFLAKE_CALM_MS = 60_000L
        private const val BOOTSTRAP_STALL_MS = 45_000L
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
