package app.wallweb.vpn.configs

import android.content.Context
import android.util.Log
import app.wallweb.vpn.Config
import app.wallweb.vpn.DiagLog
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
)

object ConfigSources {

    private const val TAG = "ConfigSources"
    private const val CACHE_FILE = "v2ray-configs-cache.txt"
    private const val CACHE_META = "v2ray-configs-meta.txt"
    const val MAX_CONFIGS = 300
    private const val FETCH_TIMEOUT_MS = 7_000
    /** Hard cap on a source body; aggregator files are ~100 KB. */
    private const val MAX_BODY_BYTES = 2 * 1024 * 1024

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
            "lagzian",
            "lagzian/SS-Collector/main/configs/subscription-all.b64",
        ),
    )

    data class FetchResult(
        val configs: List<V2RayConfig>,
        /** Per-source parsed counts, for honest UI/diagnostics. */
        val perSource: Map<String, Int>,
        val fromCache: Boolean,
        val fetchedAtMs: Long,
    )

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
            if (usable.isEmpty()) null else FetchResult(
                configs = usable,
                perSource = usable.groupingBy { it.source }.eachCount(),
                fromCache = true,
                fetchedAtMs = file.lastModified(),
            )
        } catch (_: Throwable) {
            null
        }
    }

    /**
     * Fetch all sources (each: raw -> jsDelivr mirrors -> tunnel SOCKS
     * -> DoH-IP HTTPS), merge, dedupe, cap. Blocking — IO dispatcher.
     * Falls back to cache when every source fails.
     */
    fun fetch(context: Context): FetchResult = synchronized(fetchLock) {
        // A fetch is a manual refresh (or stale-cache refresh):
        // stale/negative DNS answers must not pin dead hosts.
        ResolverRacer.clearCache()
        val cachedResult = cached(context)
        val cachedBySource = cachedResult?.configs
            ?.groupBy { it.source } ?: emptyMap()
        val perSource = linkedMapOf<String, Int>()
        val all = mutableListOf<V2RayConfig>()
        for (source in sources) {
            val parsed = fetchSourceParsed(source)
            if (parsed.isNotEmpty()) {
                perSource[source.label] = parsed.size
                all += parsed
                DiagLog.log(
                    "config source fetched",
                    "source=${source.label} configs=${parsed.size}",
                )
            } else {
                // Per-source fallback: one dead source must not
                // shrink the whole set — keep its cached configs.
                val fallback = cachedBySource[source.label].orEmpty()
                perSource[source.label] = fallback.size
                all += fallback
                DiagLog.log(
                    "config source failed",
                    "source=${source.label} cachedFallback=${fallback.size}",
                )
            }
        }
        if (all.isEmpty()) {
            DiagLog.log("config sources all failed, using cache")
            return cachedResult ?: FetchResult(
                emptyList(), perSource, fromCache = true, fetchedAtMs = 0,
            )
        }
        val merged = merge(all)
        // Shrink guard: a partial fetch (mirrors serving truncated
        // or stale bodies) must not replace a much larger cache.
        if (cachedResult != null &&
            merged.size < cachedResult.configs.size / 2
        ) {
            DiagLog.log(
                "config fetch shrink guard",
                "merged=${merged.size} " +
                    "cached=${cachedResult.configs.size}, keeping cache",
            )
            return cachedResult
        }
        try {
            File(context.filesDir, CACHE_FILE).writeText(
                merged.joinToString("\n") { "${it.source}\t${it.link}" },
            )
            File(context.filesDir, CACHE_META).writeText(
                perSource.entries.joinToString("\n") {
                    "${it.key}=${it.value}"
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
        fun securityRank(config: V2RayConfig): Int = when (config.security) {
            "reality" -> 0
            "tls" -> 1
            else -> 2
        }
        // Group by source in first-seen order, rank inside group.
        val bySource = LinkedHashMap<String, ArrayDeque<V2RayConfig>>()
        for (config in deduped) {
            bySource.getOrPut(config.source) { ArrayDeque() }
                .addLast(config)
        }
        for (queue in bySource.values) {
            val sorted = queue.sortedBy { securityRank(it) }
            queue.clear()
            queue.addAll(sorted)
        }
        val result = mutableListOf<V2RayConfig>()
        while (result.size < MAX_CONFIGS &&
            bySource.values.any { it.isNotEmpty() }
        ) {
            for (queue in bySource.values) {
                if (result.size >= MAX_CONFIGS) break
                if (queue.isNotEmpty()) result += queue.removeFirst()
            }
        }
        return result
    }

    /**
     * Try every mirror/route for one source; a body that parses to
     * ZERO configs (HTML error page, truncated mirror, captive
     * portal) is a fetch failure — keep walking the chain instead
     * of accepting it and losing the source.
     */
    private fun fetchSourceParsed(source: ConfigSource): List<V2RayConfig> {
        fun attempt(body: String?): List<V2RayConfig>? {
            if (body == null) return null
            val parsed = V2RayConfigParser.parseAll(body, source.label)
            return parsed.takeIf { it.isNotEmpty() }
        }
        val urls = listOf(
            "https://raw.githubusercontent.com/${source.repoPath}",
            "https://cdn.jsdelivr.net/gh/${jsDelivrPath(source.repoPath)}",
            "https://fastly.jsdelivr.net/gh/${jsDelivrPath(source.repoPath)}",
            "https://gcore.jsdelivr.net/gh/${jsDelivrPath(source.repoPath)}",
        )
        for (url in urls) {
            attempt(fetchPlain(url))?.let { return it }
        }
        // Through an already-connected tunnel (WARP/Tor/ByeDPI/Xray).
        for (port in listOf(
            Config.AETHER_SOCKS_PORT, Config.TOR_SOCKS_PORT,
            Config.BYEDPI_SOCKS_PORT, Config.XRAY_SOCKS_PORT,
        )) {
            attempt(fetchViaSocks(urls.first(), port))?.let { return it }
        }
        // DoH-resolved IP + SNI (Iran DNS filtering bypass, feed pattern).
        for (host in listOf("raw.githubusercontent.com", "cdn.jsdelivr.net")) {
            val path = if (host.startsWith("raw")) {
                "/${source.repoPath}"
            } else {
                "/gh/${jsDelivrPath(source.repoPath)}"
            }
            val ips = try {
                ResolverRacer.resolveA(host)
            } catch (_: Throwable) {
                emptyList()
            }
            for (ip in ips.take(3)) {
                attempt(fetchByIp(ip, host, path))?.let { return it }
            }
        }
        return emptyList()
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

    private fun readBody(conn: HttpURLConnection): String? {
        conn.connectTimeout = FETCH_TIMEOUT_MS
        conn.readTimeout = FETCH_TIMEOUT_MS
        conn.setRequestProperty("User-Agent", "WallWeb-Android")
        conn.instanceFollowRedirects = true
        if (conn.responseCode != 200) return null
        if (conn.contentLength > MAX_BODY_BYTES) return null
        val body = conn.inputStream.use { input ->
            val out = java.io.ByteArrayOutputStream()
            val buffer = ByteArray(8192)
            while (true) {
                val read = input.read(buffer)
                if (read < 0) break
                out.write(buffer, 0, read)
                if (out.size() > MAX_BODY_BYTES) return null
            }
            String(out.toByteArray(), Charsets.UTF_8)
        }
        return body.takeIf { it.contains("://") || it.length > 100 }
    }

    private fun fetchPlain(url: String): String? = try {
        readBody(URL(url).openConnection() as HttpURLConnection)
    } catch (_: Throwable) {
        null
    }

    private fun fetchViaSocks(url: String, port: Int): String? = try {
        val proxy = Proxy(
            Proxy.Type.SOCKS,
            InetSocketAddress("127.0.0.1", port),
        )
        readBody(URL(url).openConnection(proxy) as HttpURLConnection)
    } catch (_: Throwable) {
        null
    }

    private fun fetchByIp(ip: String, host: String, path: String): String? =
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
            readBody(conn)
        } catch (_: Throwable) {
            null
        }
}
