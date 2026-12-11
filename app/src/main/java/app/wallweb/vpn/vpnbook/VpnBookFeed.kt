package app.wallweb.vpn.vpnbook

import android.content.Context
import app.wallweb.vpn.Config
import app.wallweb.vpn.DiagLog
import app.wallweb.vpn.configs.IpInfoLookup
import app.wallweb.vpn.dns.ResolverRacer
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.net.HttpURLConnection
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.URL
import java.net.URLEncoder
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLParameters
import javax.net.ssl.SSLSocket

/**
 * VPNBook free OpenVPN servers (v0.6.4, research verdict
 * 2026-12-12). Everything is fetched at runtime from
 * https://www.vpnbook.com/freevpn/openvpn — servers, the
 * shared username/password (rotates every 1-2 weeks, NEVER
 * bundled in the APK) and each .ovpn profile via the site's
 * own /api/openvpn endpoint (hostname+protocol, the same
 * URL the page's Download button builds). Last-good page
 * data + profiles are cached on-device only.
 *
 * Trust label (shown in UI, FA+EN): anonymous operator, logs
 * IP + connection time; not for sensitive use.
 */
data class VpnBookServer(
    val hostName: String,
    val ip: String?,
    val countryCode: String,
    val countryName: String,
)

data class VpnBookData(
    val servers: List<VpnBookServer>,
    val username: String,
    val password: String,
    val fromCache: Boolean,
    val fetchedAtMs: Long,
)

object VpnBookFeed {

    private const val PAGE_URL = "https://www.vpnbook.com/freevpn/openvpn"
    private const val PAGE_HOST = "www.vpnbook.com"
    private const val CACHE_FILE = "vpnbook-cache.json"
    private const val PROFILE_DIR = "vpnbook-profiles"
    private const val TIMEOUT_MS = 8_000
    private const val MAX_BODY_BYTES = 2 * 1024 * 1024

    /** Protocol ladder per server (Farham/research order). */
    val PROTOCOLS = listOf("tcp443", "tcp80", "udp53")

    private val COUNTRY_BY_PREFIX = mapOf(
        "us" to ("US" to "United States"),
        "ca" to ("CA" to "Canada"),
        "uk" to ("GB" to "United Kingdom"),
        "gb" to ("GB" to "United Kingdom"),
        "de" to ("DE" to "Germany"),
        "fr" to ("FR" to "France"),
        "pl" to ("PL" to "Poland"),
        "nl" to ("NL" to "Netherlands"),
        "ch" to ("CH" to "Switzerland"),
    )

    /**
     * Fetch + parse the page; fall back to last-good cache.
     * Blocking — IO dispatcher. Null = no data anywhere.
     */
    fun fetch(context: Context): VpnBookData? {
        val html = fetchText(PAGE_URL)
        val parsed = html?.let { parsePage(it) }
        if (parsed != null) {
            saveCache(context, parsed)
            DiagLog.log(
                "vpnbook page parsed",
                "servers=${parsed.servers.size} " +
                    "countries=${parsed.servers.map { it.countryCode }.distinct()}",
            )
            return parsed
        }
        DiagLog.log("vpnbook page fetch/parse failed, using cache")
        return cached(context)
    }

    fun cached(context: Context): VpnBookData? {
        return try {
            val file = File(context.filesDir, CACHE_FILE)
            if (!file.exists()) return null
            val json = JSONObject(file.readText())
            val serversJson = json.optJSONArray("servers")
                ?: return null
            val servers = (0 until serversJson.length()).mapNotNull {
                val item = serversJson.optJSONObject(it)
                    ?: return@mapNotNull null
                VpnBookServer(
                    hostName = item.optString("host"),
                    ip = item.optString("ip").ifEmpty { null },
                    countryCode = item.optString("cc"),
                    countryName = item.optString("country"),
                ).takeIf { s -> s.hostName.isNotEmpty() }
            }
            val password = json.optString("password")
            if (servers.isEmpty() || password.isEmpty()) {
                null
            } else {
                VpnBookData(
                    servers = servers,
                    username = json.optString("username", "vpnbook"),
                    password = password,
                    fromCache = true,
                    fetchedAtMs = file.lastModified(),
                )
            }
        } catch (_: Throwable) {
            null
        }
    }

    private fun saveCache(context: Context, data: VpnBookData) {
        try {
            val servers = JSONArray()
            data.servers.forEach { server ->
                servers.put(
                    JSONObject()
                        .put("host", server.hostName)
                        .put("ip", server.ip ?: "")
                        .put("cc", server.countryCode)
                        .put("country", server.countryName),
                )
            }
            File(context.filesDir, CACHE_FILE).writeText(
                JSONObject()
                    .put("servers", servers)
                    .put("username", data.username)
                    .put("password", data.password)
                    .put("fetchedAtMs", data.fetchedAtMs)
                    .toString(),
            )
        } catch (_: Throwable) {
        }
    }

    /**
     * Parse servers + shared credentials out of the page HTML.
     * Server objects live in the RSC payload (hostname /
     * ipAddress / countryCode) and in the visible table;
     * credentials in the credentials card + FAQ text. Several
     * patterns, first that yields a full set wins — page
     * redesigns degrade to cache + honest error, not a crash.
     */
    fun parsePage(html: String): VpnBookData? {
        val servers = linkedMapOf<String, VpnBookServer>()
        // RSC objects: "hostname":"us16.vpnbook.com" near
        // "ipAddress":"1.2.3.4" / "countryCode":"US" (escaped
        // quotes in the flight payload, hence \\? everywhere).
        val hostRegex = Regex(
            """hostname\\?"\s*:\s*\\?"([a-z]{2}\d+)\.vpnbook\.com""",
        )
        for (match in hostRegex.findAll(html)) {
            val short = match.groupValues[1].lowercase()
            val host = "$short.vpnbook.com"
            if (host in servers) continue
            val window = html.substring(
                match.range.first,
                minOf(html.length, match.range.first + 900),
            )
            val ip = Regex(
                """ipAddress\\?"\s*:\s*\\?"(\d{1,3}(?:\.\d{1,3}){3})""",
            ).find(window)?.groupValues?.get(1)
            val cc = Regex(
                """countryCode\\?"\s*:\s*\\?"([A-Z]{2})""",
            ).find(window)?.groupValues?.get(1)
            val prefix = short.take(2)
            val fallback = COUNTRY_BY_PREFIX[prefix]
            servers[host] = VpnBookServer(
                hostName = host,
                ip = ip,
                countryCode = cc ?: fallback?.first
                    ?: prefix.uppercase(),
                countryName = fallback?.second
                    ?: (cc ?: prefix.uppercase()),
            )
        }
        // Visible table / FAQ hostnames as a second net.
        if (servers.isEmpty()) {
            for (match in Regex(
                """\b([a-z]{2}\d+)\.vpnbook\.com\b""",
            ).findAll(html)) {
                val short = match.groupValues[1].lowercase()
                val host = "$short.vpnbook.com"
                if (host in servers) continue
                val fallback = COUNTRY_BY_PREFIX[short.take(2)]
                    ?: continue
                servers[host] = VpnBookServer(
                    hostName = host,
                    ip = null,
                    countryCode = fallback.first,
                    countryName = fallback.second,
                )
            }
        }
        if (servers.isEmpty()) return null
        val password = parsePassword(html) ?: return null
        val username = Regex(
            """[Uu]sername[:\s]*\\?"?([A-Za-z0-9_-]{3,32})""",
        ).find(html)?.groupValues?.get(1)
            ?.takeIf { it != "Password" } ?: "vpnbook"
        return VpnBookData(
            servers = servers.values.toList(),
            username = username,
            password = password,
            fromCache = false,
            fetchedAtMs = System.currentTimeMillis(),
        )
    }

    private fun parsePassword(html: String): String? {
        val patterns = listOf(
            // FAQ: "Password: abc123." / "Password: abc123"
            Regex("""Password:\s*([A-Za-z0-9]{4,32})[.\s<]"""),
            // Credentials card: Password label then <code>value</code>
            Regex(
                """Password</[^>]+>\s*<code[^>]*>([A-Za-z0-9]{4,32})</code>""",
            ),
            Regex(
                """password\\?"\s*:\s*\\?"([A-Za-z0-9]{4,32})""",
                RegexOption.IGNORE_CASE,
            ),
        )
        for (pattern in patterns) {
            val value = pattern.find(html)?.groupValues?.get(1)
            if (!value.isNullOrEmpty() &&
                value.lowercase() !in setOf(
                    "the", "was", "last", "changed", "vpnbook",
                )
            ) {
                return value
            }
        }
        return null
    }

    /**
     * Download one .ovpn profile from the site's own endpoint
     * (same URL the page builds: /api/openvpn?hostname=…&
     * protocol=tcp443[&ip=…]), cache last-good per
     * server+protocol, and pin `remote` to the resolved IP so
     * filtered DNS cannot break the connect. Null = neither
     * live nor cached profile. Blocking — IO dispatcher.
     */
    fun profile(
        context: Context,
        server: VpnBookServer,
        protocol: String,
    ): String? {
        val cacheFile = File(
            File(context.filesDir, PROFILE_DIR),
            "${server.hostName}-$protocol.ovpn",
        )
        val query = buildString {
            append("hostname=")
            append(URLEncoder.encode(server.hostName, "UTF-8"))
            append("&protocol=")
            append(URLEncoder.encode(protocol, "UTF-8"))
            server.ip?.let {
                append("&ip=")
                append(URLEncoder.encode(it, "UTF-8"))
            }
        }
        val body = fetchText("https://$PAGE_HOST/api/openvpn?$query")
        val profile = body?.takeIf {
            it.contains("remote ") && it.contains("<ca>")
        }
        if (profile != null) {
            try {
                cacheFile.parentFile?.mkdirs()
                cacheFile.writeText(profile)
            } catch (_: Throwable) {
            }
            return pinRemote(profile, server)
        }
        DiagLog.log(
            "vpnbook profile fetch failed",
            "server=${server.hostName} protocol=$protocol " +
                "cached=${cacheFile.exists()}",
        )
        return try {
            if (cacheFile.exists()) {
                pinRemote(cacheFile.readText(), server)
            } else {
                null
            }
        } catch (_: Throwable) {
            null
        }
    }

    /** Replace remote hostname with its IP (page IP / DoH). */
    private fun pinRemote(
        profile: String,
        server: VpnBookServer,
    ): String {
        val ip = server.ip
            ?: IpInfoLookup.resolveServerIp(server.hostName)
            ?: return profile
        return profile.lineSequence().joinToString("\n") { line ->
            val trimmed = line.trim()
            if (trimmed.startsWith("remote ")) {
                val port = trimmed.split(Regex("\\s+"))
                    .getOrNull(2) ?: "443"
                "remote $ip $port"
            } else {
                line
            }
        } + "\n"
    }

    // ------------------------------------------------------------ fetch

    /**
     * GET [url] multi-path: plain HTTPS, tunnel SOCKS, then
     * DoH-resolved IP + SNI/Host (filtered-network pattern
     * shared with the config sources).
     */
    private fun fetchText(url: String): String? {
        fetchPlain(url)?.let { return it }
        for (port in listOf(
            Config.AETHER_SOCKS_PORT, Config.TOR_SOCKS_PORT,
            Config.BYEDPI_SOCKS_PORT, Config.XRAY_SOCKS_PORT,
        )) {
            fetchViaSocks(url, port)?.let { return it }
        }
        val parsed = URL(url)
        val host = parsed.host
        val ips = try {
            ResolverRacer.resolveA(host, timeoutMs = 5_000)
        } catch (_: Throwable) {
            emptyList()
        }
        for (ip in ips.take(3)) {
            fetchByIp(ip, host, parsed.file.ifEmpty { "/" })
                ?.let { return it }
        }
        return null
    }

    private fun readBody(conn: HttpURLConnection): String? {
        conn.connectTimeout = TIMEOUT_MS
        conn.readTimeout = TIMEOUT_MS
        conn.setRequestProperty(
            "User-Agent",
            "Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 " +
                "(KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36",
        )
        conn.setRequestProperty("Referer", PAGE_URL)
        conn.instanceFollowRedirects = true
        if (conn.responseCode != 200) return null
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
        return body.takeIf { it.isNotBlank() }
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
            conn.hostnameVerifier =
                javax.net.ssl.HostnameVerifier { _, session ->
                    HttpsURLConnection.getDefaultHostnameVerifier()
                        .verify(host, session)
                }
            val factory = conn.sslSocketFactory
            conn.sslSocketFactory =
                object : javax.net.ssl.SSLSocketFactory() {
                    override fun getDefaultCipherSuites() =
                        factory.defaultCipherSuites
                    override fun getSupportedCipherSuites() =
                        factory.supportedCipherSuites
                    override fun createSocket(
                        socket: java.net.Socket,
                        h: String,
                        p: Int,
                        autoClose: Boolean,
                    ): java.net.Socket {
                        val ssl = factory.createSocket(
                            socket, host, p, autoClose,
                        ) as SSLSocket
                        ssl.sslParameters = SSLParameters().apply {
                            serverNames = listOf(SNIHostName(host))
                        }
                        return ssl
                    }
                    override fun createSocket(h: String, port: Int) =
                        factory.createSocket(host, port)
                    override fun createSocket(
                        h: String,
                        port: Int,
                        local: java.net.InetAddress,
                        localPort: Int,
                    ) = factory.createSocket(host, port, local, localPort)
                    override fun createSocket(
                        address: java.net.InetAddress,
                        port: Int,
                    ) = factory.createSocket(address, port)
                    override fun createSocket(
                        address: java.net.InetAddress,
                        port: Int,
                        local: java.net.InetAddress,
                        localPort: Int,
                    ) = factory.createSocket(address, port, local, localPort)
                }
            readBody(conn)
        } catch (_: Throwable) {
            null
        }
}
