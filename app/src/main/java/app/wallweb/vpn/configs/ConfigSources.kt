package app.wallweb.vpn.configs

import android.content.Context
import android.util.Log
import app.wallweb.vpn.Config
import app.wallweb.vpn.DiagLog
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
 * Public V2Ray config sources (Farham's order 2026-12-12). Fetched at
 * runtime only — never bundled/redistributed in the APK. Sources are
 * volunteer aggregators; every entry is validated in-app (parse, TCP
 * ping, real delay, IP risk) and dead links are marked/filtered.
 * Research: research-v050-configs.md (live-verified 2026-12-11).
 */
data class ConfigSource(
    val label: String,
    /** raw.githubusercontent path: owner/repo/branch/path */
    val repoPath: String,
    /** Cap after REALITY/TLS-first sampling (huge bundles). */
    val sampleCap: Int = Int.MAX_VALUE,
    /** Only fetched when primary sources yield too little. */
    val fallbackOnly: Boolean = false,
)

object ConfigSources {

    private const val TAG = "ConfigSources"
    private const val CACHE_FILE = "v2ray-configs-cache.txt"
    private const val CACHE_META = "v2ray-configs-meta.txt"
    /**
     * Catalog format version (v0.7.18): bump whenever cap,
     * source set or merge rules change. A cache written by
     * an older version is refreshed ONCE automatically —
     * phone log v0.7.17 kept serving the pre-1500-cap
     * 400-config cache, so all-locations never arrived.
     * Normal manual-refresh rule is untouched.
     */
    const val CATALOG_VERSION = "v2-cap1500-src8-diversity"
    /**
     * Merge cap 400 -> 1500 (v0.7.16, Farham: «همه
     * لوکیشن‌ها رو می‌خوام»): 400 kept only a slice of
     * ~3400 parsed and whole countries never surfaced.
     * Checking/country lookup publish progressively, so
     * the list is usable long before the tail finishes;
     * merge diversity caps (per host / per flag-hint
     * country) keep rare countries from being crowded
     * out by US/NL/DE volume.
     */
    const val MAX_CONFIGS = 1500
    /** Max configs kept per server host in merge. */
    const val MAX_PER_HOST = 4
    /** Max configs kept per flag-hint country in pass 1. */
    const val MAX_PER_HINT_COUNTRY = 90
    private const val FETCH_TIMEOUT_MS = 5_000
    /** Per-source attempt-chain deadline (mirrors+SOCKS+DoH-IP). */
    private const val SOURCE_DEADLINE_MS = 28_000L
    /** Global fetch deadline: worst case is bounded, not minutes. */
    private const val GLOBAL_DEADLINE_MS = 45_000L
    /** Hard cap on a source body; aggregator files are ~100 KB. */
    private const val MAX_BODY_BYTES = 2 * 1024 * 1024

    // Attribution (also in UI sources line): 0xRadikal (MIT),
    // Alirewa, lagzian, morpheusadam (MIT, iran bundle sampled
    // REALITY-first so its 3000 lines/785 KB never delay the
    // list), Mahdi0024 (87), 0xRadikal verified pool as fallback
    // only. Research: research-v050-configs.md (2026-12-11).
    val sources = listOf(
        ConfigSource(
            "0xRadikal",
            "0xRadikal/Free-v2ray-Configs/main/top100.txt",
        ),
        ConfigSource(
            "Alirewa",
            "Alirewa/V2ray-Configs/main/sub1.txt",
        ),
        ConfigSource(
            "morpheusadam",
            "morpheusadam/v2ray-config/main/subs/bundles/iran.txt",
            sampleCap = 700,
        ),
        ConfigSource(
            "morpheusadam-best",
            "morpheusadam/v2ray-config/main/subs/bundles/best.txt",
            sampleCap = 500,
        ),
        ConfigSource(
            "Alirewa-all",
            "Alirewa/V2ray-Configs/main/config.txt",
            sampleCap = 700,
        ),
        ConfigSource(
            "Mahdi0024",
            "Mahdi0024/ProxyCollector/master/sub/proxies.txt",
        ),
        ConfigSource(
            "lagzian",
            "lagzian/SS-Collector/main/configs/subscription-all.b64",
        ),
        ConfigSource(
            "0xRadikal-verified",
            "0xRadikal/Free-v2ray-Configs/main/verified/configs_base64.txt",
            sampleCap = 700,
        ),
    )

    data class FetchResult(
        val configs: List<V2RayConfig>,
        /** Per-source parsed counts, for honest UI/diagnostics. */
        val perSource: Map<String, Int>,
        val fromCache: Boolean,
        val fetchedAtMs: Long,
        /** Lines fetched across sources (pre-parse), counters. */
        val fetchedLines: Int = 0,
        /** Configs parsed across sources (pre-merge), counters. */
        val parsedTotal: Int = 0,
        /** Per-source failure reason, honest diagnostics. */
        val failures: Map<String, String> = emptyMap(),
        /**
         * True when a deadline cut the fetch short
         * (v0.6.8): skipped fetch, a source outcome lost
         * to the global/caller deadline, or the fallback
         * pool never fetched for lack of time. The list
         * may still be usable, but it is not complete.
         */
        val truncated: Boolean = false,
        /** Cache format version that wrote this list. */
        val cacheVersion: String? = null,
    ) {
        val staleCacheVersion: Boolean
            get() = fromCache && cacheVersion != CATALOG_VERSION
    }

    private val fetchLock = Any()

    fun cacheAgeMs(context: Context): Long {
        val file = File(context.filesDir, CACHE_FILE)
        if (!file.exists()) return -1L
        return (System.currentTimeMillis() - file.lastModified())
            .coerceAtLeast(0)
    }

    fun cached(context: Context): FetchResult? {
        val file = File(context.filesDir, CACHE_FILE)
        if (!file.exists()) return null
        return try {
            val lines = file.readLines().filter { it.isNotBlank() }
            val configs = lines.mapNotNull { line ->
                val parts = line.split("\t", limit = 2)
                if (parts.size == 2) {
                    V2RayConfigParser.parse(parts[1], parts[0])
                } else {
                    V2RayConfigParser.parse(line, "?")
                }
            }
            // Old caches may hold configs Xray v26 cannot use;
            // drop them here too (count logged, not silently kept).
            val usable = configs.filter { it.isUsable }
            if (usable.size < configs.size) {
                DiagLog.log(
                    "config cache filtered",
                    "unsupported dropped=${configs.size - usable.size}",
                )
            }
            if (usable.isEmpty()) {
                null
            } else {
                // Persisted completeness (v0.6.9): a cache
                // written by a truncated / source-failed
                // fetch must not be reused as complete.
                val meta = readCacheMeta(context)
                FetchResult(
                    configs = usable,
                    perSource = usable.groupingBy { it.source }
                        .eachCount(),
                    fromCache = true,
                    fetchedAtMs = file.lastModified(),
                    // Honest counters from cache too
                    // (v0.6.5): a cached load must not
                    // report fetched=0 parsed=0.
                    fetchedLines = lines.size,
                    parsedTotal = configs.size,
                    failures = meta.second,
                    truncated = meta.first ||
                        meta.second.isNotEmpty(),
                    cacheVersion = meta.third,
                )
            }
        } catch (_: Throwable) {
            null
        }
    }

    /**
     * Cache-meta completeness (v0.6.9): (truncated,
     * failures) persisted beside the cache by [fetch].
     * Old caches without the marker lines read as complete
     * only until the next fetch rewrites the meta.
     */
    private fun readCacheMeta(
        context: Context,
    ): Triple<Boolean, Map<String, String>, String?> {
        return try {
            var truncated = false
            var version: String? = null
            val failures = linkedMapOf<String, String>()
            File(context.filesDir, CACHE_META).readLines()
                .forEach { line ->
                    when {
                        line == "__truncated=1" ->
                            truncated = true
                        line.startsWith("__catalog_version=") ->
                            version = line.removePrefix(
                                "__catalog_version=",
                            )
                        line.startsWith("__failures=") ->
                            line.removePrefix("__failures=")
                                .split(";")
                                .filter { it.contains("|") }
                                .forEach { entry ->
                                    failures[
                                        entry.substringBefore("|")
                                    ] = entry.substringAfter("|")
                                }
                    }
                }
            Triple(truncated, failures, version)
        } catch (_: Throwable) {
            Triple(false, emptyMap(), null)
        }
    }

    /** One source outcome: sampled configs + counters/reason. */
    private data class SourceOutcome(
        val source: ConfigSource,
        val configs: List<V2RayConfig>,
        val fetchedLines: Int,
        val parsedTotal: Int,
        val failure: String?,
    )

    /**
     * Fetch all sources IN PARALLEL (v0.6.4; sequential mirror
     * chains took minutes worst-case) with a global deadline:
     * each source walks raw -> jsDelivr mirrors -> tunnel SOCKS
     * -> DoH-IP HTTPS inside its own deadline, sources race each
     * other, and whatever arrived by the global deadline is
     * merged. The verified pool is fallback-only: fetched only
     * when primaries yield too little. Per-source cache fallback
     * and the shrink guard stay. Blocking — IO dispatcher.
     */
    fun fetch(
        context: Context,
        deadlineMs: Long =
            System.currentTimeMillis() + GLOBAL_DEADLINE_MS,
    ): FetchResult = synchronized(fetchLock) {
        val cachedResult = cached(context)
        val cachedBySource = cachedResult?.configs
            ?.groupBy { it.source } ?: emptyMap()
        val startedAt = System.currentTimeMillis()
        // Caller deadline caps the global one (v0.6.6); an
        // already-expired budget skips the fetch entirely
        // and serves cache instead of starting doomed work.
        val deadline = minOf(
            startedAt + GLOBAL_DEADLINE_MS, deadlineMs,
        )
        if (deadline - startedAt < 1_500) {
            DiagLog.log(
                "config fetch skipped, deadline expired",
                "remainingMs=${deadline - startedAt} " +
                    "cached=${cachedResult?.configs?.size ?: 0}",
            )
            return@synchronized cachedResult?.copy(
                failures = cachedResult.failures +
                    mapOf("fetch" to "deadline"),
                truncated = true,
            ) ?: FetchResult(
                emptyList(), emptyMap(), fromCache = true,
                fetchedAtMs = 0,
                failures = mapOf("fetch" to "deadline"),
                truncated = true,
            )
        }
        // A fetch is a manual refresh (or stale-cache refresh):
        // stale/negative DNS answers must not pin dead hosts.
        ResolverRacer.clearCache()

        fun fetchParallel(
            wanted: List<ConfigSource>,
        ): List<SourceOutcome> {
            if (wanted.isEmpty()) return emptyList()
            if (System.currentTimeMillis() >= deadline) {
                return wanted.map {
                    SourceOutcome(it, emptyList(), 0, 0, "deadline")
                }
            }
            val pool = java.util.concurrent.Executors
                .newFixedThreadPool(wanted.size)
            try {
                val futures = wanted.map { source ->
                    source to pool.submit(
                        java.util.concurrent.Callable {
                            fetchSourceParsed(source, deadline)
                        },
                    )
                }
                return futures.map { (source, future) ->
                    val remaining = deadline -
                        System.currentTimeMillis()
                    if (remaining <= 0) {
                        return@map SourceOutcome(
                            source, emptyList(), 0, 0,
                            "deadline",
                        )
                    }
                    try {
                        future.get(
                            remaining,
                            java.util.concurrent.TimeUnit.MILLISECONDS,
                        )
                    } catch (_: Throwable) {
                        SourceOutcome(
                            source, emptyList(), 0, 0,
                            "deadline",
                        )
                    }
                }
            } finally {
                pool.shutdownNow()
            }
        }

        var outcomes = fetchParallel(sources.filter { !it.fallbackOnly })
        val primaryParsed = outcomes.sumOf { it.configs.size }
        // Deadline truncation (v0.6.8): any source lost to
        // the deadline, or the fallback pool needed but
        // never fetched for lack of time.
        var truncated = outcomes.any { it.failure == "deadline" }
        if (primaryParsed < 120 &&
            System.currentTimeMillis() >= deadline
        ) {
            truncated = true
        }
        if (primaryParsed < 120 &&
            System.currentTimeMillis() < deadline
        ) {
            DiagLog.log(
                "config verified fallback pool",
                "primaryParsed=$primaryParsed",
            )
            val fallbackOutcomes = fetchParallel(
                sources.filter { it.fallbackOnly },
            )
            if (fallbackOutcomes.any { it.failure == "deadline" }) {
                truncated = true
            }
            outcomes = outcomes + fallbackOutcomes
        }
        val perSource = linkedMapOf<String, Int>()
        val failures = linkedMapOf<String, String>()
        val all = mutableListOf<V2RayConfig>()
        for (outcome in outcomes) {
            val source = outcome.source
            if (outcome.configs.isNotEmpty()) {
                perSource[source.label] = outcome.configs.size
                all += outcome.configs
                DiagLog.log(
                    "config source fetched",
                    "source=${source.label} " +
                        "configs=${outcome.configs.size} " +
                        "lines=${outcome.fetchedLines} " +
                        "parsed=${outcome.parsedTotal}",
                )
            } else {
                // Per-source fallback: one dead source must not
                // shrink the whole set — keep its cached configs.
                val fallback = cachedBySource[source.label].orEmpty()
                perSource[source.label] = fallback.size
                failures[source.label] =
                    outcome.failure ?: "empty"
                all += fallback
                DiagLog.log(
                    "config source failed",
                    "source=${source.label} " +
                        "reason=${failures[source.label]} " +
                        "cachedFallback=${fallback.size}",
                )
            }
        }
        val fetchedLines = outcomes.sumOf { it.fetchedLines }
        val parsedTotal = outcomes.sumOf { it.parsedTotal }
        DiagLog.log(
            "config fetch counters",
            "fetchedLines=$fetchedLines parsed=$parsedTotal " +
                "mergedInput=${all.size} " +
                "elapsedMs=${System.currentTimeMillis() - startedAt} " +
                "failures=$failures",
        )
        if (all.isEmpty()) {
            DiagLog.log("config sources all failed, using cache")
            return cachedResult?.copy(
                fetchedLines = fetchedLines,
                parsedTotal = parsedTotal,
                failures = cachedResult.failures + failures,
                truncated = truncated || cachedResult.truncated,
            ) ?: FetchResult(
                emptyList(), perSource, fromCache = true,
                fetchedAtMs = 0, fetchedLines = fetchedLines,
                parsedTotal = parsedTotal, failures = failures,
                truncated = truncated,
            )
        }
        val merged = merge(all)
        // Shrink guard: a partial fetch (mirrors serving truncated
        // or stale bodies) must not replace a much larger cache.
        if (cachedResult != null &&
            !cachedResult.staleCacheVersion &&
            merged.size < cachedResult.configs.size / 2
        ) {
            DiagLog.log(
                "config fetch shrink guard",
                "merged=${merged.size} " +
                    "cached=${cachedResult.configs.size}, keeping cache",
            )
            return cachedResult.copy(
                fetchedLines = fetchedLines,
                parsedTotal = parsedTotal,
                failures = cachedResult.failures + failures,
                truncated = truncated || cachedResult.truncated,
            )
        }
        // Incomplete fetch (v0.7.0): truncated or any
        // source failed. Persist the configs + flags so a
        // cache reuse knows it is incomplete, but stamp
        // the cache at epoch — restoring the OLD mtime
        // (v0.6.9) still age-reused the partial list for
        // up to 3 h when the previous cache was fresh.
        // Epoch (set before the meta write, so a meta
        // failure cannot resurrect freshness either) +
        // the meta check in the catalog's reuse path make
        // the next load refetch instead.
        val incomplete = truncated || failures.isNotEmpty()
        try {
            val cacheFile = File(context.filesDir, CACHE_FILE)
            writeAtomic(
                cacheFile,
                merged.joinToString("\n") { "${it.source}\t${it.link}" },
            )
            if (incomplete) {
                cacheFile.setLastModified(1L)
            }
            writeAtomic(
                File(context.filesDir, CACHE_META),
                buildString {
                    append(
                        perSource.entries.joinToString("\n") {
                            "${it.key}=${it.value}"
                        },
                    )
                    append("\n__catalog_version=")
                    append(CATALOG_VERSION)
                    append("\n__truncated=")
                    append(if (truncated) "1" else "0")
                    if (failures.isNotEmpty()) {
                        append("\n__failures=")
                        append(
                            failures.entries.joinToString(";") {
                                "${it.key}|" + it.value
                                    .replace(";", "_")
                                    .replace("|", "_")
                                    .replace("\n", " ")
                            },
                        )
                    }
                },
            )
        } catch (t: Throwable) {
            Log.w(TAG, "config cache write failed", t)
        }
        FetchResult(
            configs = merged,
            perSource = perSource,
            fromCache = false,
            fetchedAtMs = System.currentTimeMillis(),
            fetchedLines = fetchedLines,
            parsedTotal = parsedTotal,
            failures = failures,
            truncated = truncated,
            cacheVersion = CATALOG_VERSION,
        )
    }

    /**
     * Filter unusable first (honest count in log), dedupe, then
     * interleave round-robin by source up to [MAX_CONFIGS] —
     * a plain security-rank take(300) starved whole sources
     * (e.g. the ss collector, security=none, never survived).
     * Within a source, REALITY/TLS still rank first.
     */
    fun merge(all: List<V2RayConfig>): List<V2RayConfig> {
        val usable = all.filter { it.isUsable }
        if (usable.size < all.size) {
            val reasons = all.filter { !it.isUsable }
                .groupingBy { it.unsupportedReason ?: "?" }
                .eachCount()
            DiagLog.log(
                "config merge filtered",
                "unsupported dropped=${all.size - usable.size} $reasons",
            )
        }
        val seen = HashSet<String>()
        val deduped = usable.filter { seen.add(it.dedupeKey) }
        // Group by source in first-seen order, rank inside
        // group with protocol diversity (SS quota preserved).
        val bySource = LinkedHashMap<String, ArrayDeque<V2RayConfig>>()
        for (config in deduped) {
            bySource.getOrPut(config.source) { ArrayDeque() }
                .addLast(config)
        }
        for (queue in bySource.values) {
            val sorted = diverseRank(queue.toList())
            queue.clear()
            queue.addAll(sorted)
        }
        // Diversity pass (v0.7.16): per-host and per
        // flag-hint-country caps in pass 1 so a few
        // hosts/countries cannot crowd out rare ones;
        // pass 2 fills any remaining room uncapped.
        val result = mutableListOf<V2RayConfig>()
        val hostCount = mutableMapOf<String, Int>()
        val hintCount = mutableMapOf<String, Int>()
        fun hintCountry(name: String): String? {
            val cps = name.codePoints().toArray()
            for (i in 0 until cps.size - 1) {
                val a = cps[i]; val b = cps[i + 1]
                if (a in 0x1F1E6..0x1F1FF &&
                    b in 0x1F1E6..0x1F1FF
                ) {
                    return "" +
                        (a - 0x1F1E6 + 'A'.code).toChar() +
                        (b - 0x1F1E6 + 'A'.code).toChar()
                }
            }
            return null
        }
        fun tryTake(
            config: V2RayConfig, capped: Boolean,
        ): Boolean {
            val host = config.server.lowercase()
            val hint = hintCountry(config.name)
            if (capped) {
                if ((hostCount[host] ?: 0) >= MAX_PER_HOST) {
                    return false
                }
                if (hint != null &&
                    (hintCount[hint] ?: 0) >=
                    MAX_PER_HINT_COUNTRY
                ) {
                    return false
                }
            }
            result += config
            hostCount[host] = (hostCount[host] ?: 0) + 1
            if (hint != null) {
                hintCount[hint] = (hintCount[hint] ?: 0) + 1
            }
            return true
        }
        for (capped in listOf(true, false)) {
            val deferred = mutableListOf<V2RayConfig>()
            while (result.size < MAX_CONFIGS &&
                bySource.values.any { it.isNotEmpty() }
            ) {
                for (queue in bySource.values) {
                    if (result.size >= MAX_CONFIGS) break
                    if (queue.isEmpty()) continue
                    val config = queue.removeFirst()
                    if (!tryTake(config, capped)) {
                        deferred += config
                    }
                }
            }
            if (capped) {
                // Deferred configs re-queue for pass 2.
                for (config in deferred) {
                    bySource.getOrPut(config.source) {
                        ArrayDeque()
                    }.addLast(config)
                }
            }
            if (result.size >= MAX_CONFIGS) break
        }
        DiagLog.log(
            "config merge diversity",
            "kept=${result.size} hosts=${hostCount.size} " +
                "hintCountries=${hintCount.size}",
        )
        return result
    }

    /**
     * Try every mirror/route for one source inside [deadlineMs]
     * (and the per-source cap); a body that parses to ZERO
     * configs (HTML error page, truncated mirror, captive
     * portal) is a fetch failure — keep walking the chain
     * instead of accepting it and losing the source. Huge
     * bundles are sampled REALITY/TLS-first to [sampleCap] so
     * parsing/merging never delays the list.
     */
    private fun fetchSourceParsed(
        source: ConfigSource,
        globalDeadlineMs: Long,
    ): SourceOutcome {
        val deadline = minOf(
            globalDeadlineMs,
            System.currentTimeMillis() + SOURCE_DEADLINE_MS,
        )
        var lastFailure = "unreachable"
        fun attempt(body: String?): SourceOutcome? {
            if (body == null) return null
            val lines = body.lineSequence()
                .count { it.isNotBlank() }
            val parsed = V2RayConfigParser.parseAll(body, source.label)
            if (parsed.isEmpty()) {
                lastFailure = "zero-parse lines=$lines"
                return null
            }
            // Usable-filter BEFORE the sample cap (v0.7.7):
            // sampling the unfiltered bundle wasted most of
            // the cap on configs Xray cannot load (morpheus
            // sample was 139/300 usable). Zero usable is a
            // fetch failure like zero-parse: keep walking
            // the mirror chain instead of accepting a source
            // that contributes nothing.
            val usable = parsed.filter { it.isUsable }
            if (usable.isEmpty()) {
                lastFailure = "zero-usable parsed=${parsed.size}"
                return null
            }
            val sampled = if (usable.size > source.sampleCap) {
                diverseRank(usable).take(source.sampleCap)
            } else {
                usable
            }
            return SourceOutcome(
                source, sampled, lines, parsed.size, null,
            )
        }
        val urls = listOf(
            "https://raw.githubusercontent.com/${source.repoPath}",
            "https://cdn.jsdelivr.net/gh/${jsDelivrPath(source.repoPath)}",
            "https://fastly.jsdelivr.net/gh/${jsDelivrPath(source.repoPath)}",
            "https://gcore.jsdelivr.net/gh/${jsDelivrPath(source.repoPath)}",
        )
        for (url in urls) {
            if (System.currentTimeMillis() >= deadline) break
            attempt(fetchPlain(url, deadline))?.let { return it }
        }
        // Through an already-connected tunnel (WARP/Tor/ByeDPI/Xray).
        for (port in listOf(
            Config.AETHER_SOCKS_PORT, Config.TOR_SOCKS_PORT,
            Config.BYEDPI_SOCKS_PORT, Config.XRAY_SOCKS_PORT,
        )) {
            if (System.currentTimeMillis() >= deadline) break
            attempt(
                fetchViaSocks(urls.first(), port, deadline),
            )?.let { return it }
        }
        // DoH-resolved IP + SNI (Iran DNS filtering bypass, feed pattern).
        for (host in listOf("raw.githubusercontent.com", "cdn.jsdelivr.net")) {
            if (System.currentTimeMillis() >= deadline) break
            val path = if (host.startsWith("raw")) {
                "/${source.repoPath}"
            } else {
                "/gh/${jsDelivrPath(source.repoPath)}"
            }
            val resolveRemaining =
                deadline - System.currentTimeMillis()
            if (resolveRemaining < 500) break
            val ips = try {
                ResolverRacer.resolveA(
                    host,
                    timeoutMs = minOf(5_000L, resolveRemaining),
                )
            } catch (_: Throwable) {
                emptyList()
            }
            for (ip in ips.take(3)) {
                if (System.currentTimeMillis() >= deadline) break
                attempt(
                    fetchByIp(ip, host, path, deadline),
                )?.let { return it }
            }
        }
        // Per-source deadline cut (v0.6.9): the attempt
        // chain ran out of its own (or the global) budget
        // — that is truncation, not an unreachable source.
        // Only a chain exhausted BEFORE the deadline keeps
        // its real failure reason.
        val failure = if (
            System.currentTimeMillis() >= deadline
        ) {
            "deadline"
        } else {
            lastFailure
        }
        return SourceOutcome(source, emptyList(), 0, 0, failure)
    }

    /** Write via temp file + rename: no torn cache on kill. */
    private fun writeAtomic(file: File, text: String) {
        file.parentFile?.mkdirs()
        // Unique temp name (v0.6.6): concurrent writers to
        // the same target must not share/truncate one tmp.
        val tmp = File(
            file.parentFile,
            file.name + "." + System.nanoTime() + "-" +
                Thread.currentThread().id + ".tmp",
        )
        try {
            tmp.writeText(text)
            if (!tmp.renameTo(file)) {
                file.writeText(text)
            }
        } finally {
            tmp.delete()
        }
    }

    /**
     * Within-source ranking with protocol diversity (v0.6.5):
     * a plain REALITY/TLS-first sort starved whole protocols
     * (lagzian is all Shadowsocks, security=none — inside a
     * mixed bundle SS never survived the sample cap). Rank by
     * security inside each protocol, then round-robin across
     * protocols so every protocol keeps a quota of the head.
     */
    fun diverseRank(configs: List<V2RayConfig>): List<V2RayConfig> {
        fun securityRank(config: V2RayConfig): Int =
            when (config.security) {
                "reality" -> 0
                "tls" -> 1
                else -> 2
            }
        val byProtocol = LinkedHashMap<String, ArrayDeque<V2RayConfig>>()
        for (config in configs.sortedBy { securityRank(it) }) {
            byProtocol.getOrPut(config.protocol) { ArrayDeque() }
                .addLast(config)
        }
        val out = mutableListOf<V2RayConfig>()
        while (byProtocol.values.any { it.isNotEmpty() }) {
            for (queue in byProtocol.values) {
                if (queue.isNotEmpty()) out += queue.removeFirst()
            }
        }
        return out
    }

    /** owner/repo/branch/path -> owner/repo@branch/path */
    private fun jsDelivrPath(repoPath: String): String {
        val parts = repoPath.split("/", limit = 4)
        return if (parts.size == 4) {
            "${parts[0]}/${parts[1]}@${parts[2]}/${parts[3]}"
        } else {
            repoPath
        }
    }

    private fun readBody(
        conn: HttpURLConnection,
        deadlineMs: Long,
    ): String? {
        // Connect/read inactivity caps set before
        // connect (v0.7.4); the total deadline is the
        // HttpBody watchdog below (v0.7.6) — not half
        // the budget each, which failed slow-but-in-
        // budget connects and slow headers alike.
        val remaining = deadlineMs - System.currentTimeMillis()
        if (remaining < 300) return null
        conn.connectTimeout = minOf(
            FETCH_TIMEOUT_MS.toLong(), remaining,
        ).toInt()
        conn.readTimeout = minOf(
            FETCH_TIMEOUT_MS.toLong(), remaining,
        ).toInt()
        conn.setRequestProperty("User-Agent", "WallWeb-Android")
        conn.instanceFollowRedirects = true
        // Watchdog disconnect at the deadline
        // (v0.7.6) covers connect+headers+body.
        val body = HttpBody.withDeadline(
            conn, deadlineMs,
        ) {
            conn.connect()
            if (conn.responseCode != 200) return null
            if (conn.contentLength > MAX_BODY_BYTES) {
                return null
            }
            HttpBody.readText(
                conn, deadlineMs, MAX_BODY_BYTES,
            )
        } ?: return null
        return body.takeIf { it.contains("://") || it.length > 100 }
    }

    private fun fetchPlain(
        url: String,
        deadlineMs: Long,
    ): String? = try {
        readBody(
            URL(url).openConnection() as HttpURLConnection,
            deadlineMs,
        )
    } catch (_: Throwable) {
        null
    }

    private fun fetchViaSocks(
        url: String,
        port: Int,
        deadlineMs: Long,
    ): String? = try {
        val proxy = Proxy(
            Proxy.Type.SOCKS,
            InetSocketAddress("127.0.0.1", port),
        )
        readBody(
            URL(url).openConnection(proxy) as HttpURLConnection,
            deadlineMs,
        )
    } catch (_: Throwable) {
        null
    }

    private fun fetchByIp(
        ip: String,
        host: String,
        path: String,
        deadlineMs: Long,
    ): String? =
        try {
            val conn = URL("https://$ip$path").openConnection()
                as HttpsURLConnection
            conn.setRequestProperty("Host", host)
            conn.hostnameVerifier = javax.net.ssl.HostnameVerifier { _, session ->
                javax.net.ssl.HttpsURLConnection.getDefaultHostnameVerifier()
                    .verify(host, session)
            }
            val factory = conn.sslSocketFactory
            conn.sslSocketFactory = object : javax.net.ssl.SSLSocketFactory() {
                override fun getDefaultCipherSuites() =
                    factory.defaultCipherSuites
                override fun getSupportedCipherSuites() =
                    factory.supportedCipherSuites
                override fun createSocket(
                    socket: java.net.Socket, h: String, p: Int,
                    autoClose: Boolean,
                ): java.net.Socket {
                    val ssl = factory.createSocket(socket, host, p, autoClose)
                        as SSLSocket
                    ssl.sslParameters = SSLParameters().apply {
                        serverNames = listOf(SNIHostName(host))
                    }
                    return ssl
                }
                override fun createSocket(host2: String, port: Int) =
                    factory.createSocket(host, port)
                override fun createSocket(
                    address: java.net.InetAddress, port: Int,
                ) = factory.createSocket(address, port)
                override fun createSocket(
                    host2: String, port: Int,
                    local: java.net.InetAddress, localPort: Int,
                ) = factory.createSocket(host, port, local, localPort)
                override fun createSocket(
                    address: java.net.InetAddress, port: Int,
                    local: java.net.InetAddress, localPort: Int,
                ) = factory.createSocket(address, port, local, localPort)
            }
            readBody(conn, deadlineMs)
        } catch (_: Throwable) {
            null
        }
}
