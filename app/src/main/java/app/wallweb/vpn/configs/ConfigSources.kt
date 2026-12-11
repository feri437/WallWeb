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
            if (configs.isEmpty()) null else FetchResult(
                configs = configs,
                perSource = configs.groupingBy { it.source }.eachCount(),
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
        val perSource = linkedMapOf<String, Int>()
        val all = mutableListOf<V2RayConfig>()
        for (source in sources) {
            val body = fetchSource(source)
            val parsed = if (body == null) {
                emptyList()
            } else {
                V2RayConfigParser.parseAll(body, source.label)
            }
            perSource[source.label] = parsed.size
            all += parsed
            DiagLog.log(
                "config source fetched",
                "source=${source.label} configs=${parsed.size}",
            )
        }
        if (all.isEmpty()) {
            DiagLog.log("config sources all failed, using cache")
            return cached(context) ?: FetchResult(
                emptyList(), perSource, fromCache = true, fetchedAtMs = 0,
            )
        }
        val merged = merge(all)
        try {
            File(context.filesDir, CACHE_FILE).writeText(
                merged.joinToString("\n") { "${it.source}\t${it.link}" },
            )
            File(context.filesDir, CACHE_META).writeText(
                perSource.entries.joinToString("\n") { "${it.key}=${it.value}" },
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

    /** Dedupe + rank: REALITY/TLS first (safer), then source order. */
    fun merge(all: List<V2RayConfig>): List<V2RayConfig> {
        val seen = HashSet<String>()
        val deduped = all.filter { seen.add(it.dedupeKey) }
        fun securityRank(config: V2RayConfig): Int = when (config.security) {
            "reality" -> 0
            "tls" -> 1
            else -> 2
        }
        return deduped
            .sortedBy { securityRank(it) }
            .take(MAX_CONFIGS)
    }

    private fun fetchSource(source: ConfigSource): String? {
        val urls = listOf(
            "https://raw.githubusercontent.com/${source.repoPath}",
            "https://cdn.jsdelivr.net/gh/${jsDelivrPath(source.repoPath)}",
            "https://fastly.jsdelivr.net/gh/${jsDelivrPath(source.repoPath)}",
            "https://gcore.jsdelivr.net/gh/${jsDelivrPath(source.repoPath)}",
        )
        for (url in urls) {
            fetchPlain(url)?.let { return it }
        }
        // Through an already-connected tunnel (WARP/Tor/ByeDPI/Xray).
        for (port in listOf(
            Config.AETHER_SOCKS_PORT, Config.TOR_SOCKS_PORT,
            Config.BYEDPI_SOCKS_PORT, Config.XRAY_SOCKS_PORT,
        )) {
            fetchViaSocks(urls.first(), port)?.let { return it }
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
                fetchByIp(ip, host, path)?.let { return it }
            }
        }
        return null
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
        val body = conn.inputStream.bufferedReader().use { it.readText() }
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
