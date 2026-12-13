package app.wallweb.vpn.dns

import android.util.Log
import app.wallweb.vpn.DiagLog
import app.wallweb.vpn.HttpBody
import java.io.ByteArrayOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.URL
import java.util.concurrent.Callable
import java.util.concurrent.Executors
import java.util.concurrent.ThreadFactory
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.TimeUnit
import java.util.concurrent.locks.ReentrantLock
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLParameters
import kotlin.random.Random

/**
 * Resolver racer for bootstrap / DNS-only mode.
 *
 * Order (research: DoQ reportedly uncensored in Iran, most DoH
 * passes when SNI is dropped): encrypted helper group (DoQ +
 * DNSCrypt, raced inside the helper) alongside DoH-no-SNI and
 * DoH; plain DNS runs ONLY as a last resort after every
 * encrypted transport failed (validated txid/question/source).
 * DoH3 is not implemented.
 */
object ResolverRacer {

    private const val TAG = "ResolverRacer"

    enum class Transport {
        DOQ, DNSCRYPT, ANON, DOH3, DOH_NO_SNI, DOH, PLAIN,
    }

    data class Result(val transport: Transport, val response: ByteArray, val latencyMs: Long)

    /** Well-known encrypted resolvers (public, verified addresses). */
    private data class DohEndpoint(val ip: String, val host: String, val path: String = "/dns-query")

    // Wide endpoint set: in Iran the big three DoH IPs/SNIs are often
    // filtered, while regional resolvers (AliDNS/DNSPod) frequently
    // pass. Quad9 + Mullvad removed (v0.7.9): their DoH is
    // HTTP/2-only (ALPN h2, no http/1.1), and this racer speaks
    // HTTP/1.1 via HttpsURLConnection — every attempt to them
    // burned a race slot and could only fail. Quad9 plain DNS
    // stays in plainServers below.
    // Primary encrypted bootstrap (v0.7.23 M2):
    // Cloudflare/Google first. AliDNS/DNSPod are
    // LAST-RESORT only — raced after the primary DoH
    // wave fails, before plain DNS — and disclosed in
    // the licenses text.
    // Less-known resolvers in the same wave (rank 6):
    // the big DoH IPs/SNIs are the first filtered, a
    // small anycast/community endpoint often passes.
    // All verified answering wire-format DoH over
    // HTTP/1.1 (2026-12-12): LibreDNS (community, GR),
    // NextDNS, Control D unfiltered p0, AdGuard.
    // Interleaved so no single operator leads.
    private val dohEndpoints = listOf(
        DohEndpoint("1.1.1.1", "cloudflare-dns.com"),
        DohEndpoint("116.202.176.26", "doh.libredns.gr"),
        DohEndpoint("8.8.8.8", "dns.google"),
        DohEndpoint("45.90.28.0", "dns.nextdns.io"),
        DohEndpoint("94.140.14.14", "dns.adguard-dns.com"),
        DohEndpoint(
            "76.76.2.0", "freedns.controld.com", "/p0",
        ),
    )
    private val dohLastResort = listOf(
        DohEndpoint("223.5.5.5", "dns.alidns.com"),
        DohEndpoint("1.12.12.12", "doh.pub"),
    )

    private val plainServers = listOf("1.1.1.1", "8.8.8.8", "9.9.9.9")
    private val plainLastResort = listOf("223.5.5.5")

    // v0.6.0: result cache + single-flight. Field log: checking 300
    // config links fired a full 28-task race per host (many repeats),
    // flooding the log and the network. Positive answers cache 10 min,
    // failures 60 s; concurrent lookups of one host share one race.
    private data class CacheEntry(val ips: List<String>, val expiresAtMs: Long, val storedAtMs: Long = System.currentTimeMillis())
    private val cache = ConcurrentHashMap<String, CacheEntry>()
    private val inFlight =
        ConcurrentHashMap<String, ReentrantLock>()

    /**
     * Shared bounded pool: checkAll resolves up to 16 hosts at once,
     * and a fresh 16-thread pool per race flooded the device with
     * 250+ threads/sockets. All races + DoH-JSON share 24 workers;
     * excess tasks queue and are cancelled at their deadline.
     */
    // Bounded queue: newFixedThreadPool's unbounded
    // LinkedBlockingQueue retained every cancelled
    // race task (query + endpoint captures) until a
    // worker dequeued it — 64 hosts x ~20 tasks per
    // catalog check. Rejected tasks are skipped by
    // the submitters below (race continues without
    // that transport).
    private val pool = java.util.concurrent.ThreadPoolExecutor(
        24, 24, 0L, TimeUnit.MILLISECONDS,
        java.util.concurrent.ArrayBlockingQueue(384),
        ThreadFactory { runnable ->
            Thread(runnable, "wallweb-resolver").apply { isDaemon = true }
        },
        java.util.concurrent.ThreadPoolExecutor.AbortPolicy(),
    )

    /** Drop positive+negative cache (manual refresh). */
    fun clearCache() {
        cache.clear()
        unresolvedLogged.clear()
    }

    @Volatile
    private var lastNetworkKey: String? = null

    /**
     * Invalidate the cache when the network changes (core
     * audit P2): answers resolved on the old network (e.g.
     * filtered/sinkholed or CDN-localized) must not serve
     * the new one for up to 10 min. Called by the service
     * on every network snapshot/check.
     */
    fun noteNetworkKey(key: String) {
        if (key.isEmpty() || key == "none") return
        val previous = lastNetworkKey
        if (previous != null && previous != key) {
            cache.clear()
            DiagLog.log(
                "resolver cache cleared",
                "network changed $previous -> $key",
            )
        }
        lastNetworkKey = key
    }

    /**
     * Resolve [hostname] A record, racing transports. Returns raw DNS
     * response of the winner, or null if all fail. Blocking — IO dispatcher.
     *
     * Field log 2026-12-11 (v0.3.3): dohIps=0 on every VPN Gate fetch.
     * Root cause: the race accepted the FIRST response of any kind —
     * Iran's DNS hijack answers plain UDP instantly with a filtered
     * 10.x address, so the hijacked answer "won" before any DoH reply
     * and was then dropped by the public-IP filter, yielding zero IPs
     * even though slower transports may have succeeded. The race now
     * only accepts a response that actually contains a public A record
     * and keeps waiting for the other transports until the deadline.
     */
    /** Strict hostname gate (v0.7.13): labels 1..63,
     *  total <=253, ASCII LDH only — IDN must arrive as
     *  punycode; a >63 label was silently truncated into
     *  a different name. */
    fun isValidHostname(hostname: String): Boolean {
        val host = hostname.trim().trimEnd('.')
        if (host.isEmpty() || host.length > 253) return false
        if (!host.all { it.code < 128 }) return false
        return host.split(".").all { label ->
            label.length in 1..63 &&
                label.all { it.isLetterOrDigit() || it == '-' } &&
                !label.startsWith("-") && !label.endsWith("-")
        }
    }

    fun resolve(
        hostname: String, timeoutMs: Long = 8_000,
        allowPlain: Boolean = true,
    ): Result? {
        if (!isValidHostname(hostname)) return null
        val query = buildQuery(hostname)
        val startedMs = System.currentTimeMillis()
        val deadline = startedMs + timeoutMs
        // Reserve the last ~25% for plain DNS (v0.7.13):
        // DoH tasks used the WHOLE deadline, so plain —
        // the last resort — usually got no time at all.
        val dohDeadline = startedMs +
            (timeoutMs / 2).coerceAtLeast(300)
        val lastResortDeadline = startedMs +
            (timeoutMs * 3 / 4).coerceAtLeast(450)
        // First (no-SNI + helper) wave gets 3/5 of the
        // DoH window; SNI fallback wave gets the rest.
        val noSniDeadline = startedMs +
            ((dohDeadline - startedMs) * 3 / 5)
                .coerceAtLeast(250)
        val dohTasks = mutableListOf<Pair<String, Callable<Result?>>>()
        // Encrypted bootstrap via the DNS helper (DoQ +
        // DNSCrypt group races internally): runs alongside
        // DoH, first valid public answer wins. Bootstrap
        // only — when the helper binary is absent this
        // task is skipped and the DoH/plain policy below
        // is unchanged. (A user-selected encrypted DNS
        // service is different: that path fails closed.)
        if (DnsHelperProcess.available()) {
            dohTasks.add(
                "encrypted-bootstrap" to Callable {
                    val started = System.currentTimeMillis()
                    val budget = (noSniDeadline - started)
                        .coerceIn(300, 8_000).toInt()
                    val result = DnsHelperProcess.query(
                        EncryptedDns.GROUP_BOOTSTRAP,
                        query, budget,
                    ) ?: return@Callable null
                    val (body, transportCode) = result
                    if (!isValidResponse(query, body)) {
                        return@Callable null
                    }
                    Result(
                        when (transportCode) {
                            DnsHelperProcess.TRANSPORT_DOQ ->
                                Transport.DOQ
                            DnsHelperProcess.TRANSPORT_ANON ->
                                Transport.ANON
                            else -> Transport.DNSCRYPT
                        },
                        body,
                        System.currentTimeMillis() - started,
                    )
                },
            )
        }
        // No-SNI first (rank 6): SNI is what DPI
        // filters, and every endpoint here is IP-anycast
        // (no vhost routing needs the name), so the
        // no-SNI wave is the one that passes. SNI
        // variants race ONLY if that wave fails — half
        // the sockets/data of racing both at once, and
        // no resolver hostname exposed on the wire in
        // the common case. The helper task above rides
        // the first wave.
        for (endpoint in dohEndpoints) {
            dohTasks.add(
                "doh-nosni:${endpoint.host}" to Callable {
                    dohQuery(
                        endpoint, query, sendSni = false,
                        deadlineMs = noSniDeadline,
                    )
                },
            )
        }
        val noSniWinner = raceTasks(dohTasks, noSniDeadline)
        if (noSniWinner != null) return noSniWinner
        if (System.currentTimeMillis() < dohDeadline) {
            val sniTasks = dohEndpoints.map { endpoint ->
                "doh:${endpoint.host}" to Callable {
                    dohQuery(
                        endpoint, query, sendSni = true,
                        deadlineMs = dohDeadline,
                    )
                }
            }
            val sniWinner = raceTasks(sniTasks, dohDeadline)
            if (sniWinner != null) return sniWinner
        }
        // Last-resort encrypted wave (AliDNS/DNSPod):
        // only after primary DoH failed.
        if (System.currentTimeMillis() < lastResortDeadline) {
            val lastTasks = mutableListOf<Pair<String, Callable<Result?>>>()
            for (endpoint in dohLastResort) {
                lastTasks.add(
                    "doh-lastresort:${endpoint.host}" to Callable {
                        dohQuery(
                            endpoint, query, sendSni = true,
                            deadlineMs = lastResortDeadline,
                        )
                    },
                )
                lastTasks.add(
                    "doh-lastresort-nosni:${endpoint.host}" to Callable {
                        dohQuery(
                            endpoint, query, sendSni = false,
                            deadlineMs = lastResortDeadline,
                        )
                    },
                )
            }
            val lastWinner = raceTasks(
                lastTasks, lastResortDeadline,
            )
            if (lastWinner != null) return lastWinner
        }
        // v0.7.31: config-server names never go plain —
        // cleartext leak + hijackable public answers.
        if (!allowPlain) return null
        // Plain DNS is LAST RESORT ONLY, after every DoH transport
        // failed: racing it in parallel let Iran's hijack answers
        // (and plain-DNS exposure) into every lookup.
        if (System.currentTimeMillis() >= deadline) return null
        val plainTasks = (plainServers + plainLastResort)
            .map { server ->
                "plain:$server" to Callable {
                    plainQuery(server, query, deadline)
                }
            }
        val winner = raceTasks(plainTasks, deadline)
        if (winner == null) {
            // Dedupe per host per session (v0.7.14):
            // the same ~25 dead hosts logged on every
            // catalog pass and drowned the report.
            if (unresolvedLogged.size >= 512) {
                unresolvedLogged.clear()
            }
            if (unresolvedLogged.add(hostname.lowercase())) {
                DiagLog.log(
                    "resolver unresolved",
                    "host=$hostname doh=${dohTasks.size} " +
                        "plain=${plainTasks.size} " +
                        "uniqueUnresolved=${unresolvedLogged.size}",
                )
            }
        }
        return winner
    }

    /**
     * Run [tasks] on the shared pool; first response containing a
     * public A record wins (hijacked/filtered answers never win).
     */
    // Live loser connections, disconnected on a win so
    // pool threads/sockets free immediately (v0.7.13).
    private val unresolvedLogged =
        java.util.Collections.newSetFromMap(
            ConcurrentHashMap<String, Boolean>(),
        )
    // v0.7.28: no global connection set — a win in one
    // race used to disconnect every concurrent race's
    // DoH connections (64 resolve threads sabotaged
    // each other) and the set leaked for process life.
    // Losers are bounded by cancel + HttpBody watchdog.

    private fun raceTasks(
        tasks: List<Pair<String, Callable<Result?>>>,
        deadlineMs: Long,
    ): Result? {
        // ExecutorCompletionService (v0.7.13): no 20 ms
        // sleep-poll over futures.
        val completion =
            java.util.concurrent.ExecutorCompletionService<Result?>(
                pool,
            )
        val futures = tasks.mapNotNull { (_, task) ->
            try {
                completion.submit(task)
            } catch (_: Throwable) {
                null // pool queue full: skip transport
            }
        }
        try {
            var remaining = futures.size
            while (remaining > 0) {
                val waitMs = deadlineMs -
                    System.currentTimeMillis()
                if (waitMs <= 0) break
                val done = completion.poll(
                    waitMs, TimeUnit.MILLISECONDS,
                ) ?: break
                remaining--
                val result = runCatching { done.get() }
                    .getOrNull() ?: continue
                val public = parseARecords(result.response)
                    .filter { isPublicIpv4(it) }
                if (public.isEmpty()) continue
                Log.i(
                    TAG,
                    "resolver winner ${result.transport} " +
                        "${result.latencyMs}ms",
                )
                return result
            }
            return null
        } finally {
            futures.forEach { it.cancel(true) }
        }
    }

    /**
     * Resolve A records via the racer (DoH-no-SNI first), bypassing the
     * system resolver. Returns public IPv4 addresses only — private /
     * reserved answers (the filtering signature) are dropped and never
     * win the race (see [resolve]). Blocking — IO.
     */
    fun resolveA(
        hostname: String, timeoutMs: Long = 9_000,
        allowPlain: Boolean = true,
    ): List<String> {
        if (!isValidHostname(hostname)) return emptyList()
        val key = hostname.lowercase()
        // ONE total deadline for both phases (v0.7.4):
        // DoH-JSON used to run up to its own cap and
        // then the wire race got a FRESH full timeoutMs,
        // so a 9 s budget could block ~15 s and blow
        // every caller's batch/connect deadline. The
        // JSON phase gets a fraction of the budget; the
        // wire race gets whatever actually remains
        // (all of it when JSON fails fast).
        val deadline = System.currentTimeMillis() +
            timeoutMs.coerceAtLeast(0)
        while (true) {
            cache[key]?.takeIf {
                it.expiresAtMs > System.currentTimeMillis()
            }?.let { return it.ips }
            val waitMs = deadline - System.currentTimeMillis()
            if (waitMs <= 0) return emptyList()
            val lock = inFlight.computeIfAbsent(key) {
                ReentrantLock()
            }
            // Deadline-aware single-flight wait (v0.7.4):
            // a waiter with 1 s left used to park behind
            // the leader's whole race. Timing out here
            // returns empty and writes NO cache entry.
            val acquired = try {
                lock.tryLock(waitMs, TimeUnit.MILLISECONDS)
            } catch (_: InterruptedException) {
                Thread.currentThread().interrupt()
                return emptyList()
            }
            if (!acquired) return emptyList()
            try {
                // Leader finished and removed its lock
                // before unlocking: loop to re-read the
                // cache (or become the leader with what
                // budget remains when it cached nothing).
                if (inFlight[key] !== lock) continue
                cache[key]?.takeIf {
                    it.expiresAtMs > System.currentTimeMillis()
                }?.let { return it.ips }
                val budget = deadline -
                    System.currentTimeMillis()
                if (budget < 300) return emptyList()
                // v0.6.1: DoH JSON by IP literal first.
                // 1.1.1.1 / 8.8.8.8 serve valid certs for
                // their IPs, so no SNI/hostname is exposed
                // and no wire-format parsing is involved;
                // field log shows Cloudflare DoH answering
                // from Iran while most wire endpoints
                // fail. Wire race remains the fallback.
                val jsonDeadline = System.currentTimeMillis() +
                    minOf(6_000L, budget * 3 / 5)
                val jsonResult = dohJsonResolveTtl(
                    hostname, jsonDeadline,
                )
                val jsonIps = jsonResult.first
                var answerTtlSec = jsonResult.second
                val ips = if (jsonIps.isNotEmpty()) {
                    jsonIps
                } else {
                    val wireBudget = deadline -
                        System.currentTimeMillis()
                    if (wireBudget < 300) {
                        emptyList()
                    } else {
                        val result = resolve(
                            hostname, wireBudget, allowPlain,
                        )
                        if (result == null) {
                            emptyList()
                        } else {
                            answerTtlSec =
                                minAnswerTtlSec(result.response)
                            parseARecords(result.response)
                                .filter { isPublicIpv4(it) }
                        }
                    }
                }
                // Negative cache (v0.7.4, v0.7.5): a
                // full-budget failure caches 60 s; a
                // sub-4 s (deadline-starved) failure
                // caches only 5 s — long enough that a
                // batch tail does not re-race the same
                // dead host per config, short enough
                // not to poison it against the next
                // caller with a real budget. Positive
                // always caches 10 min.
                // Cache min(answer TTL, 10 min), cap 512
                // (v0.7.13): fixed 10 min outlived short
                // TTLs; unbounded cache grew forever.
                while (cache.size >= 512) {
                    val oldest = cache.entries
                        .minByOrNull { it.value.storedAtMs }
                        ?: break
                    cache.remove(oldest.key, oldest.value)
                }
                val cappedIps = ips.distinct().take(16)
                cache[key] = CacheEntry(
                    cappedIps,
                    System.currentTimeMillis() + when {
                        ips.isNotEmpty() ->
                            (minOf(
                                answerTtlSec ?: 600, 600,
                            ).coerceAtLeast(5) * 1000)
                        budget >= 4_000 -> 60_000
                        else -> 5_000
                    },
                )
                return cappedIps
            } finally {
                inFlight.remove(key, lock)
                lock.unlock()
            }
        }
    }

    /**
     * DoH JSON (application/dns-json) against IP-literal
     * endpoints in parallel; first public A answer wins.
     * Empty = all failed or NXDOMAIN. [deadlineMs] is
     * the JSON phase's slice of resolveA's one total
     * deadline (v0.7.4). Blocking — IO.
     */
    /**
     * Resolve AAAA via DoH JSON only (v0.7.11 country
     * completeness): hosts with no A record used to stay
     * country-unknown forever. Public IPv6 only.
     * Blocking — IO.
     */
    fun resolveAAAA(
        hostname: String,
        timeoutMs: Long = 6_000,
    ): List<String> {
        if (!isValidHostname(hostname)) return emptyList()
        // Cache + single-flight like resolveA (v0.7.13):
        // country pipeline re-asked AAAA per config.
        val key = "aaaa:" + hostname.lowercase()
        val deadline = System.currentTimeMillis() +
            timeoutMs.coerceAtLeast(0)
        while (true) {
            cache[key]?.takeIf {
                it.expiresAtMs > System.currentTimeMillis()
            }?.let { return it.ips }
            val waitMs = deadline - System.currentTimeMillis()
            if (waitMs <= 0) return emptyList()
            val lock = inFlight.computeIfAbsent(key) {
                ReentrantLock()
            }
            val acquired = try {
                lock.tryLock(waitMs, TimeUnit.MILLISECONDS)
            } catch (_: InterruptedException) {
                Thread.currentThread().interrupt()
                return emptyList()
            }
            if (!acquired) return emptyList()
            try {
                if (inFlight[key] !== lock) continue
                cache[key]?.takeIf {
                    it.expiresAtMs > System.currentTimeMillis()
                }?.let { return it.ips }
                val (ips, ttl) = dohJsonResolveTtl(
                    hostname, deadline, type = "AAAA",
                )
                while (cache.size >= 512) {
                    val oldest = cache.entries
                        .minByOrNull { it.value.storedAtMs }
                        ?: break
                    cache.remove(oldest.key, oldest.value)
                }
                val cappedIps = ips.distinct().take(16)
                cache[key] = CacheEntry(
                    cappedIps,
                    System.currentTimeMillis() + if (
                        ips.isNotEmpty()
                    ) {
                        minOf(ttl ?: 600, 600)
                            .coerceAtLeast(5) * 1000
                    } else 30_000,
                )
                return cappedIps
            } finally {
                inFlight.remove(key, lock)
                lock.unlock()
            }
        }
    }

    private fun minAnswerTtlSec(response: ByteArray): Long? {
        if (response.size < 12) return null
        fun u16(off: Int) =
            ((response[off].toInt() and 0xFF) shl 8) or
                (response[off + 1].toInt() and 0xFF)
        var off = 12
        fun skip(start: Int): Int {
            var i = start
            while (i < response.size) {
                val len = response[i].toInt() and 0xFF
                if (len == 0) return i + 1
                if (len and 0xC0 == 0xC0) return i + 2
                i += len + 1
            }
            return i
        }
        repeat(u16(4)) { off = skip(off) + 4 }
        var min = Long.MAX_VALUE
        repeat(u16(6)) {
            off = skip(off)
            if (off + 10 > response.size) return@repeat
            val ttl = ((response[off + 4].toInt() and 0xFF)
                .toLong() shl 24) or
                ((response[off + 5].toInt() and 0xFF)
                    .toLong() shl 16) or
                ((response[off + 6].toInt() and 0xFF)
                    .toLong() shl 8) or
                (response[off + 7].toInt() and 0xFF).toLong()
            if (ttl < min) min = ttl
            off += 10 + u16(off + 8)
        }
        return if (min == Long.MAX_VALUE) null else min
    }

    /** Public IPv6 literal check (no DNS for literals). */
    fun isPublicIpv6(ip: String): Boolean {
        if (!ip.contains(":")) return false
        val addr = try {
            java.net.InetAddress.getByName(
                ip.trim().trim('[', ']'),
            )
        } catch (_: Throwable) {
            return false
        }
        if (addr !is java.net.Inet6Address) return false
        if (addr.isLoopbackAddress || addr.isSiteLocalAddress ||
            addr.isLinkLocalAddress || addr.isMulticastAddress ||
            addr.isAnyLocalAddress
        ) {
            return false
        }
        val b = addr.address
        // ULA fc00::/7 (isSiteLocalAddress only covers the
        // deprecated fec0::/10 for IPv6), discard 100::/64.
        if ((b[0].toInt() and 0xfe) == 0xfc) return false
        if (b[0] == 0x01.toByte() &&
            b.take(8).drop(1).all { it == 0.toByte() }
        ) {
            return false
        }
        // Documentation 2001:db8::/32.
        if (b[0] == 0x20.toByte() && b[1] == 0x01.toByte() &&
            b[2] == 0x0d.toByte() && b[3] == 0xb8.toByte()
        ) {
            return false
        }
        // IPv4-mapped ::ffff:a.b.c.d judged by embedded v4.
        if (b.take(10).all { it == 0.toByte() } &&
            b[10] == 0xff.toByte() && b[11] == 0xff.toByte()
        ) {
            return isPublicIpv4(
                "${b[12].toInt() and 0xff}.${b[13].toInt() and 0xff}." +
                    "${b[14].toInt() and 0xff}.${b[15].toInt() and 0xff}",
            )
        }
        return true
    }

    private fun dohJsonResolve(
        hostname: String,
        deadlineMs: Long,
        type: String = "A",
    ): List<String> =
        dohJsonResolveTtl(hostname, deadlineMs, type).first

    private fun dohJsonResolveTtl(
        hostname: String,
        deadlineMs: Long,
        type: String = "A",
    ): Pair<List<String>, Long?> {
        if (deadlineMs - System.currentTimeMillis() < 300) {
            return emptyList<String>() to null
        }
        // Cloudflare pair serves dns-json on /dns-query;
        // Google 8.8.8.8 serves it on /resolve only.
        // 9.9.9.9 has no JSON API at all (audit) —
        // dropped instead of always failing.
        val endpoints = listOf(
            "1.1.1.1" to "/dns-query",
            "1.0.0.1" to "/dns-query",
            "8.8.8.8" to "/resolve",
        )
        val futures = endpoints.mapNotNull { (ip, path) ->
            try {
                pool.submit(Callable {
                try {
                    val url = URL(
                        "https://$ip$path?name=" +
                            java.net.URLEncoder.encode(
                                hostname, "UTF-8",
                            ) + "&type=" + type,
                    )
                    val conn = url.openConnection()
                        as HttpsURLConnection
                    // Inactivity caps set before connect
                    // (v0.7.4); total deadline is the
                    // HttpBody watchdog (v0.7.6).
                    val remaining0 = deadlineMs -
                        System.currentTimeMillis()
                    if (remaining0 < 100) {
                        return@Callable emptyList<String>() to null
                    }
                    conn.connectTimeout = minOf(
                        5_000L, remaining0,
                    ).toInt()
                    conn.readTimeout = remaining0.toInt()
                    conn.setRequestProperty(
                        "Accept", "application/dns-json",
                    )
                    conn.setRequestProperty(
                        "User-Agent", "WallWeb-Android",
                    )
                    // Watchdog disconnect at the phase
                    // deadline (v0.7.6) covers connect+
                    // headers+body.
                    val text = HttpBody.withDeadline(
                        conn, deadlineMs,
                    ) {
                        conn.connect()
                        if (conn.responseCode != 200) {
                            null
                        } else {
                            HttpBody.readText(
                                conn, deadlineMs, 65_536,
                            )
                        }
                    }
                    if (text == null) {
                        emptyList<String>() to null
                    } else {
                        val answers = org.json.JSONObject(text)
                            .optJSONArray("Answer")
                        val ips = mutableListOf<String>()
                        var minTtl: Long? = null
                        if (answers != null) {
                            for (i in 0 until minOf(
                                answers.length(), 256,
                            )) {
                                val item = answers
                                    .optJSONObject(i) ?: continue
                                val wantType =
                                    if (type == "AAAA") 28 else 1
                                if (item.optInt("type") == wantType) {
                                    val data =
                                        item.optString("data")
                                    val ok = if (type == "AAAA") {
                                        isPublicIpv6(data)
                                    } else {
                                        isPublicIpv4(data)
                                    }
                                    if (ok) {
                                        ips += data
                                        val ttl = item
                                            .optLong("TTL", -1)
                                        if (ttl >= 0 && (
                                                minTtl == null ||
                                                    ttl < minTtl!!
                                                )
                                        ) minTtl = ttl
                                    }
                                }
                            }
                        }
                        ips to minTtl
                    }
                } catch (_: Throwable) {
                    emptyList<String>() to null
                }
                })
            } catch (_: Throwable) {
                null // pool queue full
            }
        }
        val completion =
            java.util.concurrent.ExecutorCompletionService<
                Pair<List<String>, Long?>,
                >(pool)
        // Futures already submitted above run on pool;
        // poll them via completion of wrapped copies is
        // wasteful, so wait with poll on the futures but
        // disconnect losers on win (v0.7.13).
        try {
            val seen = mutableSetOf<Int>()
            while (System.currentTimeMillis() < deadlineMs) {
                var allDone = true
                for ((index, future) in futures.withIndex()) {
                    if (!future.isDone) {
                        allDone = false
                        continue
                    }
                    if (index in seen) continue
                    seen += index
                    val (ips, ttl) = runCatching {
                        future.get()
                    }.getOrNull() ?: continue
                    if (ips.isNotEmpty()) return ips to ttl
                }
                if (allDone) break
                // 25 ms poll (v0.7.19, was 5 ms busy-poll):
                // <=20 ms added to a race bounded in
                // seconds, 5x fewer wakeups meanwhile.
                Thread.sleep(25)
            }
            return emptyList<String>() to null
        } finally {
            futures.forEach { it.cancel(true) }
        }
    }

    /**
     * Resolve via DNS-over-TCP through a local SOCKS5 tunnel
     * (v0.6.4 country pipeline): when a tunnel is already up,
     * its exit resolves config hosts the filtered local path
     * cannot. Short timeout; empty when no tunnel answers.
     * Blocking — IO dispatcher.
     */
    fun resolveViaSocks(
        hostname: String,
        socksPort: Int,
        timeoutMs: Int = 4_000,
    ): List<String> {
        if (!isValidHostname(hostname)) return emptyList()
        // timeoutMs is the TOTAL budget (v0.7.4), not a
        // per-read allowance: greeting + CONNECT + query
        // + response each used to get a fresh full
        // soTimeout, so one dead port could hold a
        // resolveServerIp phase for many multiples.
        val deadlineMs = System.currentTimeMillis() +
            timeoutMs.coerceAtLeast(0)
        return try {
            java.net.Socket().use { socket ->
                val connectMs = deadlineMs -
                    System.currentTimeMillis()
                if (connectMs < 100) return emptyList()
                socket.connect(
                    java.net.InetSocketAddress(
                        "127.0.0.1", socksPort,
                    ),
                    connectMs.toInt(),
                )
                socket.soTimeout = (deadlineMs -
                    System.currentTimeMillis())
                    .coerceAtLeast(100).toInt()
                val out = socket.getOutputStream()
                val input = socket.getInputStream()
                // SOCKS5 greeting: no-auth.
                out.write(byteArrayOf(5, 1, 0))
                out.flush()
                val greeting = ByteArray(2)
                if (!readFully(socket, input, deadlineMs, greeting) ||
                    greeting[0].toInt() != 5 ||
                    greeting[1].toInt() != 0
                ) {
                    return emptyList()
                }
                // CONNECT 1.1.1.1:53 (DNS over TCP).
                out.write(
                    byteArrayOf(
                        5, 1, 0, 1, 1, 1, 1, 1, 0, 53,
                    ),
                )
                out.flush()
                val head = ByteArray(4)
                if (!readFully(socket, input, deadlineMs, head) ||
                    head[1].toInt() != 0
                ) {
                    return emptyList()
                }
                val addrLen = when (head[3].toInt()) {
                    1 -> 4
                    3 -> {
                        val lenRemaining = deadlineMs -
                            System.currentTimeMillis()
                        if (lenRemaining < 50) {
                            return emptyList()
                        }
                        socket.soTimeout =
                            lenRemaining.toInt()
                        val lenByte = input.read()
                        if (lenByte < 0) return emptyList()
                        lenByte
                    }
                    4 -> 16
                    else -> return emptyList()
                }
                if (!readFully(socket, input, deadlineMs, ByteArray(addrLen + 2))) {
                    return emptyList()
                }
                val query = buildQuery(hostname)
                out.write(
                    byteArrayOf(
                        (query.size shr 8).toByte(),
                        query.size.toByte(),
                    ),
                )
                out.write(query)
                out.flush()
                val lenBytes = ByteArray(2)
                if (!readFully(socket, input, deadlineMs, lenBytes)) return emptyList()
                val respLen = ((lenBytes[0].toInt() and 0xFF) shl 8) or
                    (lenBytes[1].toInt() and 0xFF)
                if (respLen <= 0 || respLen > 8192) return emptyList()
                val response = ByteArray(respLen)
                if (!readFully(socket, input, deadlineMs, response)) return emptyList()
                if (!isValidResponse(query, response)) {
                    return emptyList()
                }
                parseARecords(response).filter { isPublicIpv4(it) }
            }
        } catch (_: Throwable) {
            emptyList()
        }
    }

    private fun readFully(
        socket: java.net.Socket,
        input: java.io.InputStream,
        deadlineMs: Long,
        buffer: ByteArray,
    ): Boolean {
        var offset = 0
        while (offset < buffer.size) {
            val remaining = deadlineMs -
                System.currentTimeMillis()
            if (remaining < 50) return false
            socket.soTimeout = remaining.toInt()
            val read = input.read(
                buffer, offset, buffer.size - offset,
            )
            if (read < 0) return false
            offset += read
        }
        return true
    }

    /** Parse A records out of a raw DNS response. */
    fun parseARecords(response: ByteArray): List<String> {
        val out = mutableListOf<String>()
        try {
            if (response.size < 12) return out
            fun u16(off: Int) =
                ((response[off].toInt() and 0xFF) shl 8) or
                    (response[off + 1].toInt() and 0xFF)
            val qd = u16(4)
            val an = u16(6)
            var off = 12
            fun skipName(start: Int): Int {
                var i = start
                while (i < response.size) {
                    val len = response[i].toInt() and 0xFF
                    if (len == 0) return i + 1
                    if (len and 0xC0 == 0xC0) return i + 2 // compression pointer
                    i += len + 1
                }
                return i
            }
            repeat(qd) {
                off = skipName(off) + 4 // QTYPE + QCLASS
            }
            repeat(an) {
                if (off >= response.size) return out
                off = skipName(off)
                if (off + 10 > response.size) return out
                val type = u16(off)
                val rdlen = u16(off + 8)
                val rdata = off + 10
                if (type == 1 && rdlen == 4 && rdata + 4 <= response.size) {
                    out += (0..3).joinToString(".") {
                        (response[rdata + it].toInt() and 0xFF).toString()
                    }
                }
                off = rdata + rdlen
            }
        } catch (_: Throwable) {
        }
        return out
    }

    /** True for routable public IPv4 (not private/reserved/filter sink). */
    fun isPublicIpv4(ip: String): Boolean {
        // Strict octets (v0.7.5): exactly four parts,
        // digits only, no sign, no leading zero —
        // mapNotNull/toIntOrNull accepted "+1.2.3.4"
        // and silently dropped empty parts, so a
        // malformed literal could pass as public.
        val rawParts = ip.split(".")
        if (rawParts.size != 4) return false
        val parts = rawParts.map { part ->
            if (part.length !in 1..3 ||
                !part.all { it.isDigit() } ||
                (part.length > 1 && part[0] == '0')
            ) {
                return false
            }
            part.toInt()
        }
        if (parts.any { it !in 0..255 }) return false
        val (a, b) = parts[0] to parts[1]
        return when {
            a == 0 || a == 10 || a == 127 -> false
            a == 172 && b in 16..31 -> false
            a == 192 && b == 168 -> false
            a == 169 && b == 254 -> false
            a == 100 && b in 64..127 -> false // CGNAT / filter sink
            a == 198 && b in 18..19 -> false // 198.18/15 benchmarking
            // TEST-NET documentation ranges are never real exits.
            a == 192 && b == 0 && parts[2] == 2 -> false
            a == 198 && b == 51 && parts[2] == 100 -> false
            a == 203 && b == 0 && parts[2] == 113 -> false
            a == 192 && b == 0 && parts[2] == 0 -> false // 192.0.0/24
            a == 240 || a == 255 -> false // reserved / broadcast
            a >= 224 -> false
            else -> true
        }
    }

    private fun dohQuery(
        endpoint: DohEndpoint,
        query: ByteArray,
        sendSni: Boolean,
        deadlineMs: Long,
    ): Result? {
        val started = System.currentTimeMillis()
        return try {
            // Connect by IP; Host header carries the name. Dropping SNI
            // avoids DPI filtering on the resolver hostname.
            val remaining0 = deadlineMs -
                System.currentTimeMillis()
            if (remaining0 < 100) return null
            val url = URL("https://${endpoint.ip}${endpoint.path}")
            val conn = url.openConnection() as HttpsURLConnection
            // Inactivity caps set before connect
            // (v0.7.4); total deadline is the HttpBody
            // watchdog (v0.7.6): fixed 6 s + 6 s phases
            // outlived the race deadline on pool threads.
            conn.connectTimeout = minOf(
                6_000L, remaining0,
            ).toInt()
            conn.readTimeout = remaining0.toInt()
            conn.requestMethod = "POST"
            conn.doOutput = true
            conn.setRequestProperty("Content-Type", "application/dns-message")
            conn.setRequestProperty("Accept", "application/dns-message")
            conn.setRequestProperty("Host", endpoint.host)
            // Android HttpsURLConnection lacks setSSLParameters; wrap the
            // socket factory to control SNI on created sockets.
            val defaultFactory = javax.net.ssl.SSLSocketFactory.getDefault()
                as javax.net.ssl.SSLSocketFactory
            conn.sslSocketFactory = object : javax.net.ssl.SSLSocketFactory() {
                override fun getDefaultCipherSuites() = defaultFactory.defaultCipherSuites
                override fun getSupportedCipherSuites() = defaultFactory.supportedCipherSuites
                override fun createSocket(s: java.net.Socket, host: String, port: Int, autoClose: Boolean): java.net.Socket {
                    val socket = defaultFactory.createSocket(s, host, port, autoClose)
                        as javax.net.ssl.SSLSocket
                    socket.sslParameters = SSLParameters().apply {
                        serverNames = if (sendSni) listOf(SNIHostName(endpoint.host)) else emptyList()
                    }
                    return socket
                }
                override fun createSocket(host: String, port: Int) =
                    defaultFactory.createSocket(host, port)
                override fun createSocket(host: String, port: Int, localHost: java.net.InetAddress, localPort: Int) =
                    defaultFactory.createSocket(host, port, localHost, localPort)
                override fun createSocket(address: java.net.InetAddress, port: Int) =
                    defaultFactory.createSocket(address, port)
                override fun createSocket(address: java.net.InetAddress, port: Int, localAddress: java.net.InetAddress, localPort: Int) =
                    defaultFactory.createSocket(address, port, localAddress, localPort)
            }
            // Certificate is issued for the hostname, not the IP.
            conn.hostnameVerifier = javax.net.ssl.HostnameVerifier { _, session ->
                javax.net.ssl.HttpsURLConnection.getDefaultHostnameVerifier()
                    .verify(endpoint.host, session)
            }
            // Watchdog disconnect at the deadline
            // (v0.7.6) covers the POST write, headers
            // and body.
            val response = HttpBody.withDeadline(
                conn, deadlineMs,
            ) {
                conn.outputStream.use { it.write(query) }
                if (conn.responseCode != 200) {
                    null
                } else {
                    HttpBody.read(
                        conn, deadlineMs, 65_536,
                    ).takeIf { it.complete }?.bytes
                }
            } ?: return null
            if (!isValidResponse(query, response)) return null
            Result(
                if (sendSni) Transport.DOH else Transport.DOH_NO_SNI,
                response,
                System.currentTimeMillis() - started,
            )
        } catch (e: Exception) {
            Log.d(TAG, "DoH ${endpoint.host} sni=$sendSni failed: ${e.message}")
            null
        }
    }

    private fun plainQuery(
        serverIp: String,
        query: ByteArray,
        raceDeadlineMs: Long,
    ): Result? {
        val started = System.currentTimeMillis()
        return try {
            DatagramSocket().use { socket ->
                val address = InetAddress.getByName(serverIp)
                socket.send(DatagramPacket(query, query.size, address, 53))
                val deadline = minOf(
                    started + 3_000, raceDeadlineMs,
                )
                val buffer = ByteArray(2048)
                // Validate source IP/port, txid, QR bit and the
                // echoed question; spoofed/hijacked/stale datagrams
                // are ignored and we keep waiting until deadline.
                while (true) {
                    val remaining = deadline - System.currentTimeMillis()
                    if (remaining <= 0) return null
                    socket.soTimeout = remaining.toInt()
                    val packet = DatagramPacket(buffer, buffer.size)
                    socket.receive(packet)
                    if (packet.port != 53) continue
                    if (packet.address != address) continue
                    val response = buffer.copyOf(packet.length)
                    if (!isValidResponse(query, response)) continue
                    return Result(
                        Transport.PLAIN,
                        response,
                        System.currentTimeMillis() - started,
                    )
                }
                @Suppress("UNREACHABLE_CODE")
                null
            }
        } catch (e: Exception) {
            null
        }
    }

    /**
     * Response must echo our txid + question and have QR=1.
     * Question section = query bytes from offset 12 (single A/IN
     * question, no compression possible in a query).
     */
    private fun isValidResponse(query: ByteArray, response: ByteArray): Boolean =
        // Shared check (v0.7.13): case-insensitive question,
        // sink scan incl. additional, TC rejected — a
        // truncated answer has no usable A record anyway.
        DnsResponseCheck.isValid(
            query, response, requireComplete = true,
        )

    private fun buildQuery(hostname: String): ByteArray {
        val out = ByteArrayOutputStream()
        val id = Random.nextInt(0x10000)
        out.write(id shr 8); out.write(id and 0xFF)
        out.write(0x01); out.write(0x00) // RD
        out.write(0); out.write(1)       // QDCOUNT
        out.write(0); out.write(0)       // ANCOUNT
        out.write(0); out.write(0)       // NSCOUNT
        out.write(0); out.write(0)       // ARCOUNT
        for (label in hostname.split(".").filter { it.isNotEmpty() }) {
            val bytes = label.toByteArray(Charsets.US_ASCII)
            // Caller validated label <= 63 (isValidHostname);
            // never silently truncate into another name.
            out.write(bytes.size)
            out.write(bytes, 0, bytes.size)
        }
        out.write(0)
        out.write(0); out.write(1) // A
        out.write(0); out.write(1) // IN
        return out.toByteArray()
    }
}
