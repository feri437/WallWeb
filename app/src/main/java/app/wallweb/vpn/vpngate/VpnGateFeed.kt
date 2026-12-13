package app.wallweb.vpn.vpngate

import android.content.Context
import android.util.Base64
import android.util.Log
import app.wallweb.vpn.Config
import app.wallweb.vpn.DiagLog
import app.wallweb.vpn.ExitPolicy
import app.wallweb.vpn.HttpBody
import app.wallweb.vpn.dns.ResolverRacer
import java.io.File
import java.net.HttpURLConnection
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.URL
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLParameters
import javax.net.ssl.SSLSocket

/**
 * VPN Gate (University of Tsukuba) free volunteer OpenVPN servers.
 * Farham explicitly approved this as the ONLY ready-made-server exception.
 *
 * Official CSV feed: https://www.vpngate.net/api/iphone/
 * The site explicitly invites building client apps on this list. Each row
 * carries the server's OpenVPN config (base64). We cache the last good feed
 * on disk so the country list works offline.
 *
 * Honest quality note: volunteer servers — speed/stability vary, operators
 * can see traffic metadata. UI labels them as such; never claim otherwise.
 */
data class VpnGateServer(
    val hostName: String,
    val ip: String,
    val score: Long,
    val pingMs: Long,
    val speedBps: Long,
    val countryLong: String,
    val countryShort: String,
    val sessions: Long,
    val uptimeMs: Long,
    val operator: String,
    val configBase64: String,
) {
    /** Decoded .ovpn profile text (decoded once, cached — the sort
     *  comparator must not re-decode every config per comparison). */
    val configText: String by lazy {
        try {
            String(Base64.decode(configBase64, Base64.DEFAULT), Charsets.UTF_8)
        } catch (e: Exception) {
            ""
        }
    }

    val usesUdp: Boolean by lazy {
        configText.lineSequence().any {
            it.trim().startsWith("proto udp", ignoreCase = true)
        }
    }

    /** Remote port from the profile (443/TCP survives DPI best). */
    val remotePort: Int by lazy {
        configText.lineSequence()
            .map { it.trim() }
            .firstOrNull { it.startsWith("remote ", ignoreCase = true) }
            ?.split(Regex("\\s+"))?.getOrNull(2)?.toIntOrNull() ?: 0
    }

    val isTcp443: Boolean get() = !usesUdp && remotePort == 443
}

data class VpnGateCountry(
    val countryShort: String,
    val countryLong: String,
    val servers: List<VpnGateServer>,
) {
    val flag: String get() = flagEmoji(countryShort)
    val bestPingMs: Long get() = servers.minOfOrNull { it.pingMs } ?: Long.MAX_VALUE

    /**
     * Servers best-first: prefer UDP, then FEWEST
     * sessions, then lowest ping, then speed/score.
     * Sessions before ping (v0.7.46 AUTH_FAILED audit):
     * SoftEther rejects at PUSH_REQUEST when the hub is
     * full, and the old ping-first order put the loaded
     * public-vpn hubs (100-190 sessions, single-digit
     * ping) at the head of every attempt list — eight
     * fast AUTH_FAILEDs and the route gave up while
     * idle volunteers sat untried below them.
     */
    val sortedServers: List<VpnGateServer>
        get() = servers.sortedWith(
            compareByDescending<VpnGateServer> { it.usesUdp }
                .thenBy { it.sessions }
                .thenBy { it.pingMs }
                .thenByDescending { it.speedBps }
                .thenByDescending { it.score }
        )

    /** Best server: prefer UDP, then lowest ping, then highest speed/score. */
    val bestServer: VpnGateServer?
        get() = sortedServers.firstOrNull()

    companion object {
        fun flagEmoji(countryShort: String): String {
            if (countryShort.length != 2) return "🌐"
            val base = 0x1F1E6
            val first = Character.toChars(base + (countryShort[0].uppercaseChar() - 'A'))
            val second = Character.toChars(base + (countryShort[1].uppercaseChar() - 'A'))
            return String(first) + String(second)
        }
    }
}

object VpnGateFeed {

    private const val TAG = "VpnGateFeed"
    private const val FEED_HOST = "www.vpngate.net"
    private const val FEED_PATH = "/api/iphone/"
    private const val CACHE_FILE = "vpngate.csv"

    /** UI-level cap so the list never sits on "Loading…" indefinitely. */
    const val FETCH_TIMEOUT_MS = 30_000L

    /** Whole ladder bound; attempts are capped inside it. */
    private const val FETCH_DEADLINE_MS = 28_000L

    /**
     * Budget reserved for the plain-HTTP fallback (v0.7.3):
     * HTTPS attempts used to be able to eat the whole
     * deadline (each connect+read up to 16-21 s, checked
     * only BEFORE the attempt), so the HTTP rungs — the
     * ones that survive HTTPS filtering — never ran, and
     * an attempt starting just before the deadline ran
     * ~15 s past it on the fetch thread (holding
     * fetchLock, past the UI's 30 s cap).
     */
    private const val HTTP_RESERVE_MS = 8_000L

    /** Cache older than this is refreshed before connecting (SWR). */
    const val CACHE_STALE_MS = 12L * 60 * 60 * 1000

    /** Age of the cached feed in ms, or -1 when there is no cache. */
    fun cacheAgeMs(context: Context): Long {
        val file = File(context.filesDir, CACHE_FILE)
        if (!file.exists()) return -1L
        return (System.currentTimeMillis() - file.lastModified()).coerceAtLeast(0)
    }

    /**
     * Fetch fresh feed, cache it, return parsed servers. Blocking — IO.
     *
     * Field log 2026-12-11: Iran DNS answered www.vpngate.net with a
     * filtered 10.x address and the plain HTTPS fetch timed out with
     * zero servers. Strategy ladder, first success wins:
     * 1) DoH-resolved public IPs, HTTPS by IP with SNI + Host =
     *    www.vpngate.net (certificate verified against the hostname);
     * 2) plain HTTPS (system DNS — works where not filtered);
     * 3) HTTP by DoH IP / plain HTTP (feed is public data; configs are
     *    still verified by the OpenVPN handshake itself).
     * Throws only when every strategy fails.
     */
    private val fetchLock = Any()
    @Volatile private var seedLogged = false

    // Throttle state (field log v0.3.4: resolver races + full fetch
    // ladders repeated during one connect — Locations load, OpenVPN
    // probe, diagnostics each re-ran a 50 s ladder while the cache
    // was still empty). One real fetch per window; everyone else
    // gets the cache/seed quietly.
    @Volatile private var lastFetchAttemptMs = 0L
    @Volatile private var lastFetchOkMs = 0L
    // Salvaged-partial backoff (v0.7.5): restoring the
    // pre-attempt throttle let every Locations open /
    // connect background refresh re-run the whole
    // 25 s ladder immediately. A partial now backs
    // off briefly (manual force still retries at
    // once) instead of the full 30 min failure pin.
    @Volatile private var partialBackoffUntilMs = 0L
    // Rows from the last salvage, served during the
    // short backoff window instead of re-laddering.
    @Volatile private var lastSalvaged: List<VpnGateServer> =
        emptyList()
    private const val PARTIAL_BACKOFF_MS = 2L * 60 * 1000
    // v0.3.7: throttle state persists across app restarts (field log:
    // resolver race + full ladder on every launch/Locations open).
    // Seed/cache is a usable list, so failures back off 30 min and
    // successes refresh at most every 12 h unless forced manually.
    private const val FETCH_MIN_INTERVAL_MS = 12L * 60 * 60 * 1000
    private const val FETCH_FAIL_BACKOFF_MS = 30L * 60 * 1000

    private fun loadThrottle(context: Context) {
        if (lastFetchAttemptMs > 0) return
        try {
            val prefs = context.getSharedPreferences("wallweb", Context.MODE_PRIVATE)
            lastFetchAttemptMs = prefs.getLong("vpngate_fetch_attempt", 0L)
            lastFetchOkMs = prefs.getLong("vpngate_fetch_ok", 0L)
            partialBackoffUntilMs = prefs.getLong(
                "vpngate_fetch_partial_until", 0L,
            )
        } catch (_: Throwable) {
        }
    }

    private fun saveThrottle(context: Context) {
        try {
            context.getSharedPreferences("wallweb", Context.MODE_PRIVATE).edit()
                .putLong("vpngate_fetch_attempt", lastFetchAttemptMs)
                .putLong("vpngate_fetch_ok", lastFetchOkMs)
                .putLong(
                    "vpngate_fetch_partial_until",
                    partialBackoffUntilMs,
                )
                .apply()
        } catch (_: Throwable) {
        }
    }

    /** Fetch outcome for UI/diagnostics (v0.7.5):
     *  [salvagedPartial] rows came from a feed cut off
     *  mid-body — usable, never a fresh-complete PASS;
     *  [fromCache] = saved/seed list, no live fetch. */
    data class FetchResult(
        val servers: List<VpnGateServer>,
        val salvagedPartial: Boolean = false,
        val fromCache: Boolean = false,
    )

    fun fetch(context: Context, force: Boolean = false): List<VpnGateServer> =
        fetchResult(context, force).servers

    /**
     * Fetch fresh feed unless throttled. [force] (manual
     * refresh, diagnostics) bypasses the fresh-cache
     * shortcut and the partial short backoff. Callers
     * queued on the lock re-check inside it —
     * single-flight with shared result.
     */
    fun fetchResult(
        context: Context,
        force: Boolean = false,
    ): FetchResult = synchronized(fetchLock) {
        loadThrottle(context)
        val now = System.currentTimeMillis()
        val age = cacheAgeMs(context)
        if (!force && age in 0 until CACHE_STALE_MS) {
            return@synchronized FetchResult(
                cached(context), fromCache = true,
            )
        }
        if (!force && now < partialBackoffUntilMs) {
            if (lastSalvaged.isNotEmpty()) {
                return@synchronized FetchResult(
                    lastSalvaged, salvagedPartial = true,
                )
            }
            val saved = cached(context)
            if (saved.isNotEmpty()) {
                return@synchronized FetchResult(
                    saved, fromCache = true,
                )
            }
        }
        val sinceAttempt = now - lastFetchAttemptMs
        val backoff = if (lastFetchOkMs >= lastFetchAttemptMs) {
            FETCH_MIN_INTERVAL_MS
        } else {
            FETCH_FAIL_BACKOFF_MS
        }
        // partialBackoffUntilMs > 0 = last outcome was
        // a salvage (cleared on success/failure): once
        // its short window passes the next try is due
        // at once, never held by the 30 min failure
        // backoff the stamped attempt would imply.
        if (!force && partialBackoffUntilMs == 0L &&
            lastFetchAttemptMs > 0 && sinceAttempt < backoff
        ) {
            val saved = cached(context)
            if (saved.isNotEmpty()) {
                return@synchronized FetchResult(
                    saved, fromCache = true,
                )
            }
        }
        lastFetchAttemptMs = now
        saveThrottle(context)
        val outcome = try {
            fetchLocked(context)
        } catch (t: Throwable) {
            partialBackoffUntilMs = 0L
            lastSalvaged = emptyList()
            saveThrottle(context)
            throw t
        }
        if (outcome.salvagedPartial) {
            // Usable partial feed (v0.7.4, v0.7.5):
            // neither fresh-complete (no lastFetchOk,
            // so no 12 h pin) nor a failure (no 30 min
            // backoff) — a SHORT backoff instead of
            // the old full throttle restore, which
            // re-ran the ladder on every open.
            partialBackoffUntilMs =
                System.currentTimeMillis() + PARTIAL_BACKOFF_MS
            lastSalvaged = outcome.servers
        } else {
            lastFetchOkMs = System.currentTimeMillis()
            partialBackoffUntilMs = 0L
            lastSalvaged = emptyList()
        }
        saveThrottle(context)
        FetchResult(
            outcome.servers,
            salvagedPartial = outcome.salvagedPartial,
        )
    }

    /** [salvagedPartial]: rows salvaged from a feed
     *  cut off mid-body — usable, never fresh. */
    private data class FetchOutcome(
        val servers: List<VpnGateServer>,
        val salvagedPartial: Boolean,
    )

    /** One attempt's body; [complete] false = cut off
     *  mid-body (deadline / reset / size cap). */
    private data class FeedBody(
        val text: String,
        val complete: Boolean,
    )

    private fun fetchLocked(context: Context): FetchOutcome {
        val deadline = System.currentTimeMillis() + FETCH_DEADLINE_MS
        // v0.7.16: plain-HTTP rungs were removed in
        // v0.7.11, so the 8 s HTTP reserve only starved
        // the HTTPS attempts. Phone log: every attempt
        // died at exactly its 4 s slice (watchdog
        // disconnect = "Socket closed") before the
        // multi-MB CSV body could arrive.
        val httpsDeadline = deadline
        var lastError: Throwable? = null
        val ips = try {
            // Resolution must not eat the HTTP reserve.
            val resolveBudget = httpsDeadline -
                System.currentTimeMillis()
            if (resolveBudget < 300) {
                emptyList()
            } else {
                ResolverRacer.resolveA(
                    FEED_HOST,
                    timeoutMs = minOf(9_000L, resolveBudget),
                )
            }
        } catch (t: Throwable) {
            Log.w(TAG, "DoH resolve failed", t)
            emptyList()
        }
        DiagLog.log("vpngate feed fetch", "dohIps=${ips.size}")
        val attempts =
            mutableListOf<Triple<String, Boolean, (Long) -> FeedBody>>()
        // Through an already-running tunnel FIRST (Aether/Tor/ByeDPI
        // SOCKS): field logs show direct https-ip read-timeouts and
        // plain https hitting Iran's filtered 10.10.34.35, while the
        // same fetch through a tunnel succeeded (98-99 servers).
        // Java SOCKS sends the hostname to the proxy (socks5h).
        for (port in listOf(
            Config.AETHER_SOCKS_PORT, Config.TOR_SOCKS_PORT, Config.BYEDPI_SOCKS_PORT,
        )) {
            // Only when a tunnel proxy is actually listening; dead
            // ports used to log 3 ECONNREFUSED lines per fetch.
            val listening = try {
                java.net.Socket().use {
                    it.connect(InetSocketAddress("127.0.0.1", port), 300)
                }
                true
            } catch (_: Throwable) {
                false
            }
            if (listening) {
                attempts += Triple("https-socks:$port", false) {
                    fetchViaSocks(port, it)
                }
            }
        }
        // jsDelivr/raw GitHub mirror of the official CSV
        // (v0.7.18): SamanTel socket-closes every direct
        // vpngate.net route (SNI/IP filtering) while
        // jsDelivr already serves the config sources on
        // the same phone. Mirror refreshes every 30 min; rows
        // still pass the same parse validation, and the
        // OpenVPN handshake verifies each server.
        for ((name, url) in listOf(
            // v0.7.40 live check: raw mirror ~30min fresh,
            // jsDelivr branch cache up to ~11h stale.
            "mirror-raw" to
                "https://raw.githubusercontent.com/" +
                "GeorgeXie2333/vpngate-list-mirror/main/" +
                "data/vpngate.csv",
            "mirror-gcore" to
                "https://gcore.jsdelivr.net/gh/" +
                "GeorgeXie2333/vpngate-list-mirror@main/" +
                "data/vpngate.csv",
            "mirror-fastly" to
                "https://fastly.jsdelivr.net/gh/" +
                "GeorgeXie2333/vpngate-list-mirror@main/" +
                "data/vpngate.csv",
            "mirror-jsdelivr" to
                "https://cdn.jsdelivr.net/gh/" +
                "GeorgeXie2333/vpngate-list-mirror@main/" +
                "data/vpngate.csv",
        )) {
            attempts += Triple(name, false) {
                fetchPlain(url, it)
            }
        }
        // Up to 3 DoH IPs (was 1: a single blocked/filtered edge IP
        // killed the whole direct ladder in the field log).
        for (ip in ips.take(2)) {
            attempts += Triple("https-ip:$ip", false) {
                fetchByIp(ip, https = true, deadlineMs = it)
            }
        }
        attempts += Triple("https", false) {
            fetchPlain("https://$FEED_HOST$FEED_PATH", it)
        }
        attempts += Triple("https-bare", false) {
            fetchPlain("https://vpngate.net$FEED_PATH", it)
        }
        // Plain-HTTP rungs removed (v0.7.11 audit P1): a
        // MITM could inject rows carrying its own CA+server,
        // the OpenVPN handshake would verify against the
        // attacker's CA, and the body was cached as fresh.
        // HTTPS failure falls back to cache/seed instead.
        val failedAttempts = mutableListOf<String>()
        // Best partial salvage so far (v0.7.4): a feed
        // cut off mid-body still carries complete rows.
        // Keep trying for a COMPLETE feed (the HTTP
        // reserve may still deliver one); the salvage
        // is only the fallback when nothing completes.
        var salvaged: List<VpnGateServer> = emptyList()
        for ((attemptIndex, triple) in attempts.withIndex()) {
            val (name, isHttp, attempt) = triple
            // Per-attempt phase deadline (v0.7.3): HTTPS
            // attempts stop at httpsDeadline so the HTTP
            // reserve survives; HTTP attempts get the
            // rest. An attempt with <300 ms left is
            // skipped, never started past its bound.
            val phaseDeadline = if (isHttp) deadline else httpsDeadline
            if (phaseDeadline - System.currentTimeMillis() < 300) {
                DiagLog.log(
                    "vpngate feed deadline",
                    "skipping $name (phase budget spent)",
                )
                continue
            }
            try {
                // Per-attempt slice (v0.7.14): two slow
                // https-ip attempts ate the whole phase
                // budget on the phone and https/https-bare
                // never ran. Each attempt gets its share
                // of what remains (min 4 s), so every
                // route gets a chance.
                val attemptsLeft = attempts.size - attemptIndex
                val sliceDeadline = minOf(
                    phaseDeadline,
                    System.currentTimeMillis() + maxOf(
                        9_000L,
                        (phaseDeadline -
                            System.currentTimeMillis()) /
                            attemptsLeft,
                    ),
                )
                val body = attempt(sliceDeadline)
                if (!body.complete) {
                    // Drop the last line: it may be torn
                    // mid-row (a truncated config can
                    // still pass the length check and
                    // decode to garbage). substringBefore
                    // Last keeps a row that ended exactly
                    // at a newline.
                    val rows = parse(
                        body.text.substringBeforeLast(
                            '\n', missingDelimiterValue = "",
                        ),
                    )
                    if (rows.size > salvaged.size) {
                        salvaged = rows
                    }
                    DiagLog.log(
                        "vpngate feed partial",
                        "via=$name salvaged=${rows.size}",
                    )
                    continue
                }
                val servers = parse(body.text)
                if (servers.isNotEmpty()) {
                    try {
                        // Atomic cache write: tmp + rename.
                        // Complete feeds only — a partial
                        // must never be cached as fresh
                        // complete (v0.7.4), nor overwrite
                        // an older complete cache.
                        val tmp = File(context.filesDir, "$CACHE_FILE.tmp")
                        tmp.writeText(body.text)
                        if (!tmp.renameTo(File(context.filesDir, CACHE_FILE))) {
                            File(context.filesDir, CACHE_FILE).writeText(body.text)
                            tmp.delete()
                        }
                    } catch (e: Exception) {
                        Log.w(TAG, "cache write failed", e)
                    }
                    DiagLog.log(
                        "vpngate feed ok",
                        "via=$name servers=${servers.size}",
                    )
                    return FetchOutcome(servers, false)
                }
                DiagLog.log("vpngate feed empty", "via=$name")
            } catch (t: Throwable) {
                // Per-attempt reason in the report (was silent until
                // the final summary — undiagnosable from field logs).
                DiagLog.log(
                    "vpngate feed attempt failed",
                    "via=$name error=${t.javaClass.simpleName}: ${t.message?.take(80)}",
                )
                lastError = t
                failedAttempts += name
            }
        }
        if (salvaged.isNotEmpty()) {
            DiagLog.log(
                "vpngate feed salvaged",
                "servers=${salvaged.size} attempts=$failedAttempts",
            )
            return FetchOutcome(salvaged, true)
        }
        DiagLog.log(
            "vpngate feed failed",
            "attempts=$failedAttempts error=${lastError?.javaClass?.simpleName}",
        )
        throw lastError ?: IllegalStateException("VPN Gate feed unreachable")
    }

    /**
     * Read [conn]'s body inside [deadlineMs]
     * (v0.7.3, v0.7.4, v0.7.6): [readCapMs] is the
     * inactivity cap set BEFORE connect; the total
     * deadline is enforced by the HttpBody watchdog
     * disconnecting at [deadlineMs] (readTimeout
     * cannot be retimed after connect, and inactivity
     * alone lets a trickling feed hold the fetch
     * thread past the bound). A body cut off mid-read (deadline,
     * reset, size cap, short Content-Length) returns
     * as [FeedBody] complete=false for row salvage
     * instead of being thrown away whole.
     */
    private fun readFeed(
        conn: HttpURLConnection,
        deadlineMs: Long,
        readCapMs: Int,
    ): FeedBody {
        val remaining0 = (deadlineMs -
            System.currentTimeMillis()).coerceAtLeast(100)
        conn.connectTimeout = minOf(
            6_000L, remaining0,
        ).toInt()
        conn.readTimeout = minOf(
            readCapMs.toLong(), remaining0,
        ).toInt()
        conn.setRequestProperty("User-Agent", "WallWeb-Android")
        try {
            // Watchdog disconnect at the deadline
            // (v0.7.6) covers connect+headers+body;
            // mid-body failure with rows already in
            // hand is salvage, not a lost feed, an
            // empty failure still throws.
            val (expectedBytes, body) =
                HttpBody.withDeadline(conn, deadlineMs) {
                    conn.connect()
                    if (conn.responseCode != 200) {
                        throw IllegalStateException(
                            "feed HTTP ${conn.responseCode}",
                        )
                    }
                    conn.contentLengthLong to HttpBody.read(
                        conn, deadlineMs, 4 * 1024 * 1024,
                    )
                }
            if (body.error != null && body.bytes.isEmpty()) {
                throw body.error
            }
            var complete = body.complete
            if (expectedBytes > 0 &&
                body.bytes.size.toLong() < expectedBytes
            ) {
                complete = false
            }
            return FeedBody(body.text(), complete)
        } finally {
            conn.disconnect()
        }
    }

    /** Fetch through a local SOCKS5 (running tunnel); hostname resolved by proxy. */
    private fun fetchViaSocks(port: Int, deadlineMs: Long): FeedBody {
        val proxy = Proxy(
            Proxy.Type.SOCKS,
            InetSocketAddress.createUnresolved("127.0.0.1", port),
        )
        val conn = URL("https://$FEED_HOST$FEED_PATH")
            .openConnection(proxy) as HttpURLConnection
        return readFeed(conn, deadlineMs, readCapMs = 15_000)
    }

    private fun fetchPlain(url: String, deadlineMs: Long): FeedBody {
        val conn = URL(url).openConnection() as HttpURLConnection
        return readFeed(conn, deadlineMs, readCapMs = 10_000)
    }

    /** Fetch by resolved IP; SNI/Host/cert all pinned to [FEED_HOST]. */
    private fun fetchByIp(
        ip: String,
        https: Boolean,
        deadlineMs: Long,
    ): FeedBody {
        val scheme = if (https) "https" else "http"
        val conn = URL("$scheme://$ip$FEED_PATH")
            .openConnection() as HttpURLConnection
        conn.setRequestProperty("Host", FEED_HOST)
        if (conn is HttpsURLConnection) {
            val defaultFactory = javax.net.ssl.SSLSocketFactory.getDefault()
                as javax.net.ssl.SSLSocketFactory
            conn.sslSocketFactory = object : javax.net.ssl.SSLSocketFactory() {
                override fun getDefaultCipherSuites() =
                    defaultFactory.defaultCipherSuites
                override fun getSupportedCipherSuites() =
                    defaultFactory.supportedCipherSuites
                override fun createSocket(
                    s: java.net.Socket, host: String, port: Int, autoClose: Boolean,
                ): java.net.Socket {
                    val socket = defaultFactory.createSocket(s, host, port, autoClose)
                        as SSLSocket
                    socket.sslParameters = SSLParameters().apply {
                        serverNames = listOf(SNIHostName(FEED_HOST))
                    }
                    return socket
                }
                override fun createSocket(host: String, port: Int) =
                    defaultFactory.createSocket(host, port)
                override fun createSocket(
                    host: String, port: Int,
                    localHost: java.net.InetAddress, localPort: Int,
                ) = defaultFactory.createSocket(host, port, localHost, localPort)
                override fun createSocket(address: java.net.InetAddress, port: Int) =
                    defaultFactory.createSocket(address, port)
                override fun createSocket(
                    address: java.net.InetAddress, port: Int,
                    localAddress: java.net.InetAddress, localPort: Int,
                ) = defaultFactory.createSocket(address, port, localAddress, localPort)
            }
            conn.hostnameVerifier = javax.net.ssl.HostnameVerifier { _, session ->
                HttpsURLConnection.getDefaultHostnameVerifier()
                    .verify(FEED_HOST, session)
            }
        }
        return readFeed(conn, deadlineMs, readCapMs = 10_000)
    }

    /**
     * Last cached feed (offline list). Falls back to the bundled seed
     * snapshot (assets/vpngate-seed.csv, top servers at build time) so
     * the country list and OpenVPN attempts work even when the feed
     * has never been reachable from this network — the first
     * successful fetch replaces it with the live list.
     */
    fun cached(context: Context): List<VpnGateServer> {
        val file = File(context.filesDir, CACHE_FILE)
        if (file.exists()) {
            try {
                val servers = parse(file.readText())
                if (servers.isNotEmpty()) return servers
            } catch (e: Exception) {
                Log.w(TAG, "cache read failed", e)
            }
        }
        return try {
            val seed = context.assets.open("vpngate-seed.csv")
                .bufferedReader().use { it.readText() }
            parse(seed).also {
                if (!seedLogged) {
                    seedLogged = true
                    DiagLog.log("vpngate seed list", "servers=${it.size}")
                }
            }
        } catch (e: Exception) {
            Log.w(TAG, "seed read failed", e)
            emptyList()
        }
    }

    fun countries(servers: List<VpnGateServer>): List<VpnGateCountry> =
        // RU/CN volunteers are excluded exits
        // (ExitPolicy), even from a stale server list.
        servers.filter {
            !ExitPolicy.isExcluded(it.countryShort)
        }.groupBy { it.countryShort }
            .map { (short, list) ->
                VpnGateCountry(short, list.first().countryLong, list)
            }
            .sortedWith(compareBy<VpnGateCountry> { it.bestPingMs }.thenByDescending { it.servers.size })

    /**
     * Parse the VPN Gate CSV. Format: comment lines starting with '*', a
     * header line starting with '#', then rows:
     * HostName,IP,Score,Ping,Speed,CountryLong,CountryShort,NumVpnSessions,
     * Uptime,TotalUsers,TotalTraffic,LogType,Operator,Message,ConfigBase64
     * Message may contain commas in some rows; config is always last field.
     */
    fun parse(csv: String): List<VpnGateServer> {
        val servers = mutableListOf<VpnGateServer>()
        for (line in csv.lineSequence()) {
            val trimmed = line.trim()
            if (trimmed.isEmpty() || trimmed.startsWith("*") || trimmed.startsWith("#")) continue
            val parts = trimmed.split(",")
            if (parts.size < 15) continue
            val config = parts.last()
            if (config.length < 100) continue // not a real config payload
            // Row validation (v0.7.11): public IP + ISO
            // country code only — sinkhole/private rows and
            // comma-shifted rows never enter the pool.
            if (!app.wallweb.vpn.dns.ResolverRacer
                    .isPublicIpv4(parts[1].trim())
            ) {
                continue
            }
            val cc = parts[6].trim().uppercase()
            if (cc.length != 2 || !cc.all { it.isLetter() }) continue
            // RU/CN exit excluded (ExitPolicy): row
            // never enters cache/seed/picker/pools.
            if (ExitPolicy.isExcluded(cc)) continue
            // v0.7.28: decoded profile remote must match
            // the row IP/hostname — a compromised mirror
            // cannot pair its own CA+server with a
            // legitimate-looking row.
            val profile = try {
                String(
                    android.util.Base64.decode(
                        config, android.util.Base64.DEFAULT,
                    ),
                )
            } catch (_: Throwable) {
                continue
            }
            val remotes = profile.lineSequence()
                .map { it.trim().removePrefix("--") }
                .filter {
                    it.startsWith("remote ") ||
                        it.startsWith("remote\t")
                }
                .mapNotNull {
                    it.split(Regex("\\s+")).getOrNull(1)
                }
                .toList()
            if (remotes.size != 1 || remotes.none {
                    it == parts[1].trim() ||
                        it.equals(parts[0].trim(), true)
                }
            ) {
                continue
            }
            fun longAt(index: Int): Long = parts.getOrNull(index)?.toLongOrNull() ?: 0L
            servers.add(
                VpnGateServer(
                    hostName = parts[0],
                    ip = parts[1],
                    score = longAt(2),
                    pingMs = longAt(3).takeIf { it > 0 } ?: Long.MAX_VALUE,
                    speedBps = longAt(4),
                    countryLong = parts[5],
                    countryShort = cc,
                    sessions = longAt(7),
                    uptimeMs = longAt(8),
                    operator = parts.getOrNull(12) ?: "",
                    configBase64 = config,
                )
            )
        }
        return servers
    }
}
