package app.wallweb.vpn.vpnbook

import android.content.Context
import app.wallweb.vpn.Config
import app.wallweb.vpn.DiagLog
import app.wallweb.vpn.ExitPolicy
import app.wallweb.vpn.HttpBody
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
 *
 * Fleet completeness (checked live 2026-12-12): VPNBook runs
 * 13 VPN servers in 6 countries (CA DE FR PL UK US). The
 * OpenVPN page itself lists only 10 of them (US/CA/UK/DE/FR
 * x2); ca225 + pl134/pl140 appear on the status/PPTP/Outline
 * pages, where the status page labels them Outline/PPTP.
 * Farham's order is all 13, not a subset, so [fetch]/[cached]
 * union the page list with [FALLBACK_SERVERS] (all 13) and
 * the country picker offers all 6 countries. The 3 extra
 * hosts go through the same profile endpoint + protocol
 * ladder; if a host does not answer OpenVPN it simply fails
 * its attempt and the pool moves on — the password is still
 * fetched from the page every time, never bundled.
 */
data class VpnBookServer(
    val hostName: String,
    val ip: String?,
    val countryCode: String,
    val countryName: String,
)

/** One .ovpn profile + whether it is fresh or cached. */
data class VpnBookProfile(
    val text: String,
    val fromCache: Boolean,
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

    /** All 6 VPNBook countries, picker order (US first). */
    val COUNTRY_CODES = listOf("US", "CA", "GB", "DE", "FR", "PL")

    /**
     * All 13 current VPNBook servers (live-checked
     * 2026-12-12), unioned into every fetched/cached list
     * so the app never offers a subset: the OpenVPN page
     * lists 10, ca225/pl134/pl140 only appear on the
     * status/PPTP/Outline pages. Hostnames + countries
     * only — no IPs (they rotate; pinRemote resolves) and
     * NO password (fetched from the page each time).
     * Live page data wins per host (its IP/country); these
     * entries only fill hosts the page did not list.
     */
    val FALLBACK_SERVERS: List<VpnBookServer> = listOf(
        VpnBookServer("us16.vpnbook.com", null, "US", "United States"),
        VpnBookServer("us178.vpnbook.com", null, "US", "United States"),
        VpnBookServer("ca149.vpnbook.com", null, "CA", "Canada"),
        VpnBookServer("ca196.vpnbook.com", null, "CA", "Canada"),
        VpnBookServer("ca225.vpnbook.com", null, "CA", "Canada"),
        VpnBookServer("uk205.vpnbook.com", null, "GB", "United Kingdom"),
        VpnBookServer("uk68.vpnbook.com", null, "GB", "United Kingdom"),
        VpnBookServer("de20.vpnbook.com", null, "DE", "Germany"),
        VpnBookServer("de220.vpnbook.com", null, "DE", "Germany"),
        VpnBookServer("fr200.vpnbook.com", null, "FR", "France"),
        VpnBookServer("fr231.vpnbook.com", null, "FR", "France"),
        VpnBookServer("pl134.vpnbook.com", null, "PL", "Poland"),
        VpnBookServer("pl140.vpnbook.com", null, "PL", "Poland"),
    )

    /**
     * [servers] (page/cache truth, first, keeps its IPs)
     * plus any [FALLBACK_SERVERS] host it is missing, so
     * the result always covers all 13 hosts / 6 countries
     * and grows automatically if the page adds more.
     */
    fun withFallback(
        servers: List<VpnBookServer>,
    ): List<VpnBookServer> {
        // RU/CN servers are excluded exits
        // (ExitPolicy) if the fleet ever adds them.
        val allowed = servers.filter {
            !ExitPolicy.isExcluded(it.countryCode)
        }
        val known = allowed.map { it.hostName.lowercase() }.toSet()
        return allowed + FALLBACK_SERVERS.filter {
            it.hostName.lowercase() !in known &&
                !ExitPolicy.isExcluded(it.countryCode)
        }
    }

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
    fun fetch(
        context: Context,
        deadlineMs: Long = System.currentTimeMillis() + 60_000,
    ): VpnBookData? {
        // Cache-first (v1.0.8): a filtered vpnbook.com
        // burned ~60 s of sequential fetch ladder
        // before the cache was even read. Fresh-enough
        // cache (<6 h) connects now; refresh in the
        // background. Auth failure already forces a
        // fresh fetch on the retry path.
        val cacheFile = File(context.filesDir, CACHE_FILE)
        if (cacheFile.exists() &&
            System.currentTimeMillis() -
            cacheFile.lastModified() < 6 * 3_600_000L
        ) {
            cached(context)?.let { data ->
                if (System.currentTimeMillis() -
                    cacheFile.lastModified() > 3_600_000L
                ) {
                    Thread({
                        try {
                            val html = fetchText(
                                PAGE_URL,
                                System.currentTimeMillis() +
                                    30_000,
                            ) { parsePage(it) != null }
                            html?.let { parsePage(it) }
                                ?.let { saveCache(context, it) }
                        } catch (_: Throwable) {
                        }
                    }, "vpnbook-refresh")
                        .apply { isDaemon = true }.start()
                }
                DiagLog.log(
                    "vpnbook page from cache",
                    "ageMin=" + (System.currentTimeMillis() -
                        cacheFile.lastModified()) / 60_000,
                )
                return data
            }
        }
        val html = fetchText(PAGE_URL, deadlineMs) { parsePage(it) != null }
        val parsed = html?.let { parsePage(it) }
        if (parsed != null) {
            // Cache the page truth; hand out the complete
            // fleet (page hosts + fallback-only hosts).
            saveCache(context, parsed)
            val complete = parsed.copy(
                servers = withFallback(parsed.servers),
            )
            DiagLog.log(
                "vpnbook page parsed",
                "servers=${complete.servers.size} " +
                    "fromPage=${parsed.servers.size} " +
                    "countries=${complete.servers.map { it.countryCode }.distinct()}",
            )
            return complete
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
                    // Same completeness union as fetch(): an
                    // old cache (10 hosts, no PL) must not
                    // shrink the fleet back to a subset.
                    servers = withFallback(servers),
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
            writeAtomic(
                File(context.filesDir, CACHE_FILE),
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
            // Trailing escaped quote required (v0.7.5):
            // without it "1.2.3.456" matched the head
            // of "1.2.3.4567" / "US" the head of
            // "USA", truncating a longer value. The
            // captured IP must also be a real public
            // IPv4, not 999-style page garbage.
            val ip = Regex(
                """ipAddress\\?"\s*:\s*\\?"(\d{1,3}(?:\.\d{1,3}){3})\\?"""",
            ).find(window)?.groupValues?.get(1)
                ?.takeIf { ResolverRacer.isPublicIpv4(it) }
            val cc = Regex(
                """countryCode\\?"\s*:\s*\\?"([A-Z]{2})\\?"""",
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
        // Visible table / FAQ hostnames ALWAYS unioned in
        // (was: only when the RSC net caught nothing) — a
        // partial RSC payload must not drop hosts the page
        // visibly lists. RSC entries keep their IP/country;
        // table-only hosts get ip=null (resolved later).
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
        if (servers.isEmpty()) return null
        val password = parsePassword(html) ?: return null
        val username = parseUsername(html) ?: "vpnbook"
        return VpnBookData(
            servers = servers.values.toList(),
            username = username,
            password = password,
            fromCache = false,
            fetchedAtMs = System.currentTimeMillis(),
        )
    }

    /**
     * Shared username (v0.6.5 P0): the live page has prose like
     * "Forgot your username and password?" BEFORE the real
     * credentials card, and the old `Username[:\s]*word` regex
     * parsed "and" as the username — every AUTH then failed.
     * Only two shapes count now: `Username: value` (colon
     * required, FAQ form) or a Username label immediately
     * followed by a <code>value</code> card. Stopwords are
     * rejected in both shapes; no match = the known default.
     */
    fun parseUsername(html: String): String? {
        val stopwords = setOf(
            "and", "or", "the", "a", "an", "is", "are", "was",
            "password", "forgot", "your", "you", "for", "to",
            "with", "what", "where", "when", "how", "if",
            "changed", "last", "free", "vpn", "openvpn",
        )
        val patterns = listOf(
            // Credentials card, live shape (v0.6.6):
            // Username</label><div ...><code>value</code> —
            // intervening wrapper tags allowed, but no text
            // between label and code (prose cannot match).
            Regex(
                """Username</[^>]+>(?:\s*<[^>]+>){0,4}\s*<code[^>]*>([A-Za-z0-9_-]{3,32})</code>""",
            ),
            // FAQ / RSC: "Username: vpnbook" / "username":"vpnbook"
            Regex(
                """[Uu]sername\\?"?\s*:\s*\\?"?([A-Za-z0-9_-]{3,32})""",
            ),
        )
        for (pattern in patterns) {
            for (match in pattern.findAll(html)) {
                val value = match.groupValues[1]
                if (value.lowercase() !in stopwords) return value
            }
        }
        return null
    }

    private fun parsePassword(html: String): String? {
        val patterns = listOf(
            // Credentials card first (live shape, v0.6.6):
            // Password</label><div ...><code>value</code>
            Regex(
                """Password</[^>]+>(?:\s*<[^>]+>){0,4}\s*<code[^>]*>([A-Za-z0-9]{4,32})</code>""",
            ),
            // FAQ: "Password: abc123." / "Password: abc123"
            Regex("""Password:\s*([A-Za-z0-9]{4,32})[.\s<]"""),

            // Trailing escaped quote required
            // (v0.7.5): a >32-char value must not
            // truncate into a wrong password.
            Regex(
                """password\\?"\s*:\s*\\?"([A-Za-z0-9]{4,32})\\?"""",
                RegexOption.IGNORE_CASE,
            ),
        )
        for (pattern in patterns) {
            for (match in pattern.findAll(html)) {
                val value = match.groupValues[1]
                if (value.isNotEmpty() &&
                    value.lowercase() !in setOf(
                        "the", "was", "last", "changed", "vpnbook",
                        "and", "your", "forgot", "username",
                    )
                ) {
                    return value
                }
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
        deadlineMs: Long = System.currentTimeMillis() + 60_000,
    ): String? = profileResult(
        context, server, protocol, deadlineMs,
    )?.text

    /**
     * Like [profile] but signals fresh vs cached (v0.6.6):
     * diagnostics PASS requires a FRESH profile, a cached
     * one is only partial proof.
     */
    fun profileResult(
        context: Context,
        server: VpnBookServer,
        protocol: String,
        deadlineMs: Long = System.currentTimeMillis() + 60_000,
    ): VpnBookProfile? {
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
        // Cache-first profile (v1.0.8), same reason
        // as the page: per-attempt network-first
        // fetches ate the whole route budget.
        if (cacheFile.exists() &&
            System.currentTimeMillis() -
            cacheFile.lastModified() < 6 * 3_600_000L
        ) {
            try {
                return VpnBookProfile(
                    pinRemote(
                        cacheFile.readText(), server,
                        deadlineMs,
                    ),
                    fromCache = true,
                )
            } catch (_: Throwable) {
            }
        }
        val body = fetchText(
            "https://$PAGE_HOST/api/openvpn?$query", deadlineMs,
        ) { it.contains("remote ") && it.contains("<ca>") }
        val profile = body?.takeIf {
            it.contains("remote ") && it.contains("<ca>")
        }
        if (profile != null) {
            try {
                cacheFile.parentFile?.mkdirs()
                writeAtomic(cacheFile, profile)
            } catch (_: Throwable) {
            }
            return VpnBookProfile(
                pinRemote(profile, server, deadlineMs),
                fromCache = false,
            )
        }
        DiagLog.log(
            "vpnbook profile fetch failed",
            "server=${server.hostName} protocol=$protocol " +
                "cached=${cacheFile.exists()}",
        )
        return try {
            if (cacheFile.exists()) {
                VpnBookProfile(
                    pinRemote(
                        cacheFile.readText(), server,
                        deadlineMs,
                    ),
                    fromCache = true,
                )
            } else {
                null
            }
        } catch (_: Throwable) {
            null
        }
    }

    /**
     * Replace remote hostname with its IP (page IP /
     * DoH). Deadline-threaded (v0.7.4): pinning used
     * to resolve with no bound after a deadline-capped
     * profile fetch, so the probe budget blew here.
     * A starved resolve leaves the hostname remote —
     * OpenVPN resolves it itself.
     */
    private fun pinRemote(
        profile: String,
        server: VpnBookServer,
        deadlineMs: Long,
    ): String {
        val ip = server.ip
            ?: IpInfoLookup.resolveServerIp(
                null, server.hostName,
                deadlineMs = deadlineMs,
            )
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

    // ------------------------------------------------------------ Outline

    private const val OUTLINE_PAGE_URL =
        "https://www.vpnbook.com/freevpn/outline-vpn"
    private const val OUTLINE_CACHE_FILE = "vpnbook-outline.json"

    /** Outline servers (live page 2026-12-12): PL x2 + CA.
     *  Keys rotate with the shared password every 1-2
     *  weeks and are fetched from the page at runtime —
     *  never bundled, same rule as the OpenVPN password. */
    val OUTLINE_SERVERS: List<VpnBookServer> = listOf(
        VpnBookServer("pl134.vpnbook.com", null, "PL", "Poland"),
        VpnBookServer("pl140.vpnbook.com", null, "PL", "Poland"),
        VpnBookServer("ca225.vpnbook.com", null, "CA", "Canada"),
    )

    /** One Outline access key (ss:// link) + its server. */
    data class OutlineKey(
        val server: VpnBookServer,
        val link: String,
        val fromCache: Boolean,
    )

    /**
     * Parse ss:// access keys out of the Outline page.
     * Keys live in the RSC payload (escaped) and/or the
     * visible copy fields; only keys pointing at a known
     * Outline host count. Pure — sim-tested.
     */
    fun parseOutlineKeys(html: String): List<OutlineKey> {
        val byHost = linkedMapOf<String, OutlineKey>()
        // Unescape every shape the RSC/HTML payload uses
        // for characters a ss:// link legitimately
        // contains (v0.7.45: PL/CA keys parsed but proof
        // failed on both). The old pass handled only \/
        // and \u0026: a base64 userinfo containing '/'
        // or '+' or '=' padding escaped as \u002f /
        // \u002b / \u003d truncated the regex match at
        // the backslash, yielding a shortened password
        // that Xray dials happily and the server
        // silently drops — proof timeout, not a parse
        // error. HTML entities (&amp; in a query) broke
        // the same way.
        val unescaped = html
            .replace("\\/", "/")
            .replace("\\u0026", "&")
            .replace("\\u002f", "/")
            .replace("\\u002F", "/")
            .replace("\\u002b", "+")
            .replace("\\u002B", "+")
            .replace("\\u003d", "=")
            .replace("\\u003D", "=")
            .replace("&amp;", "&")
            .replace("&#x2F;", "/")
            .replace("&#47;", "/")
        for (match in Regex(
            """ss://[^\s"'<>\\]+""",
        ).findAll(unescaped)) {
            val link = match.value.trimEnd('.', ',', ')', ']')
            // Exact authority host (v0.7.35): substring
            // in fragment/userinfo/attacker domain no
            // longer qualifies as VPNBook.
            val rawAuthority = link.substringAfter("ss://")
                .substringBefore('/').substringBefore('?')
                .substringBefore('#')
            val authority = rawAuthority
                .substringAfterLast('@')
                .substringBefore(':').lowercase()
            val server = OUTLINE_SERVERS.firstOrNull {
                authority == it.hostName
            } ?: continue
            // Shape-validate before first-per-host wins:
            // a truncated first copy (no userinfo, no
            // numeric port) must not poison the host
            // when a complete copy appears later in the
            // page. Port is required — Outline keys
            // always carry one, and a missing port means
            // the match was cut short.
            val userInfo = rawAuthority
                .substringBeforeLast('@', "")
            val port = rawAuthority.substringAfterLast('@')
                .substringAfter(':', "").toIntOrNull()
            if (userInfo.isEmpty() || port == null ||
                port !in 1..65535
            ) {
                DiagLog.log(
                    "vpnbook outline key malformed, skipping",
                    "host=${server.hostName} " +
                        "userinfo=${userInfo.isNotEmpty()} " +
                        "port=$port",
                )
                continue
            }
            if (server.hostName !in byHost) {
                byHost[server.hostName] = OutlineKey(
                    server, link, fromCache = false,
                )
            }
        }
        return OUTLINE_SERVERS.mapNotNull { byHost[it.hostName] }
    }

    /**
     * Fetch fresh Outline keys from the page; fall back
     * to the last-good on-device cache. Blocking — IO.
     */
    fun fetchOutlineKeys(
        context: Context,
        deadlineMs: Long = System.currentTimeMillis() + 60_000,
    ): List<OutlineKey> {
        val html = fetchText(OUTLINE_PAGE_URL, deadlineMs) {
            parseOutlineKeys(it).isNotEmpty()
        }
        val fresh = html?.let { parseOutlineKeys(it) }
            .orEmpty()
        if (fresh.isNotEmpty()) {
            // Merge, don't replace (v0.7.45): a partial
            // fresh page (e.g. PL only) used to drop the
            // cached CA key entirely, so a CA-pinned
            // probe failed "no keys" despite a usable
            // cache. Fresh wins per host; cache fills
            // only hosts the page did not yield.
            val freshHosts = fresh.map { it.server.hostName }
                .toSet()
            val merged = fresh + cachedOutlineKeys(context)
                .filter { it.server.hostName !in freshHosts }
            saveOutlineCache(context, merged)
            DiagLog.log(
                "vpnbook outline keys parsed",
                "hosts=${merged.map { it.server.hostName }} " +
                    "fresh=$freshHosts",
            )
            return merged
        }
        DiagLog.log("vpnbook outline fetch failed, using cache")
        return cachedOutlineKeys(context)
    }

    fun cachedOutlineKeys(context: Context): List<OutlineKey> =
        try {
            val file = File(context.filesDir, OUTLINE_CACHE_FILE)
            if (!file.exists()) {
                emptyList()
            } else {
                val array = JSONArray(file.readText())
                (0 until array.length()).mapNotNull { i ->
                    val o = array.optJSONObject(i)
                        ?: return@mapNotNull null
                    val server = OUTLINE_SERVERS.firstOrNull {
                        it.hostName == o.optString("host")
                    } ?: return@mapNotNull null
                    val link = o.optString("link")
                    if (!link.startsWith("ss://")) {
                        null
                    } else {
                        OutlineKey(server, link, fromCache = true)
                    }
                }
            }
        } catch (_: Throwable) {
            emptyList()
        }

    private fun saveOutlineCache(
        context: Context,
        keys: List<OutlineKey>,
    ) {
        try {
            val array = JSONArray()
            keys.forEach { key ->
                array.put(
                    JSONObject()
                        .put("host", key.server.hostName)
                        .put("link", key.link),
                )
            }
            writeAtomic(
                File(context.filesDir, OUTLINE_CACHE_FILE),
                array.toString(),
            )
        } catch (_: Throwable) {
        }
    }

    // ------------------------------------------------------------ fetch

    /**
     * GET [url] multi-path: plain HTTPS, tunnel SOCKS, then
     * DoH-resolved IP + SNI/Host (filtered-network pattern
     * shared with the config sources).
     */
    /**
     * Deadline-aware (v0.6.5): every attempt gets only the
     * remaining budget (capped at [TIMEOUT_MS]); no attempt
     * starts with <1.5 s left, so a probe budget is a real cap
     * instead of 9 attempts x 8 s past it.
     */
    private fun fetchText(
        url: String,
        deadlineMs: Long,
        // Content validator (v0.7.11 audit): a filtering
        // block page / captive portal answering 200 used to
        // win the ladder and skip SOCKS/DoH-IP paths.
        valid: (String) -> Boolean = { true },
    ): String? {
        // Per-attempt deadline (v0.6.6): capped by TIMEOUT
        // and the caller's remaining budget; readBody splits
        // it between connect and read.
        fun attemptDeadline(): Long? {
            val remaining = deadlineMs - System.currentTimeMillis()
            return if (remaining < 1_500) {
                null
            } else {
                System.currentTimeMillis() +
                    minOf(TIMEOUT_MS.toLong(), remaining)
            }
        }
        fun remainingTimeout(): Int? {
            val remaining = deadlineMs - System.currentTimeMillis()
            return if (remaining < 1_500) {
                null
            } else {
                minOf(TIMEOUT_MS.toLong(), remaining).toInt()
            }
        }
        attemptDeadline()?.let { fetchPlain(url, it) }
            ?.takeIf(valid)?.let { return it }
        for (port in listOf(
            Config.AETHER_SOCKS_PORT, Config.TOR_SOCKS_PORT,
            Config.BYEDPI_SOCKS_PORT, Config.XRAY_SOCKS_PORT,
        )) {
            val attempt = attemptDeadline() ?: return null
            fetchViaSocks(url, port, attempt)?.takeIf(valid)
                ?.let { return it }
        }
        val parsed = URL(url)
        val host = parsed.host
        val resolveTimeout = remainingTimeout() ?: return null
        val ips = try {
            ResolverRacer.resolveA(
                host,
                timeoutMs = minOf(5_000, resolveTimeout).toLong(),
            )
        } catch (_: Throwable) {
            emptyList()
        }
        for (ip in ips.take(3)) {
            val attempt = attemptDeadline() ?: return null
            fetchByIp(ip, host, parsed.file.ifEmpty { "/" }, attempt)
                ?.takeIf(valid)?.let { return it }
        }
        return null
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
            TIMEOUT_MS.toLong(), remaining,
        ).toInt()
        conn.readTimeout = minOf(
            TIMEOUT_MS.toLong(), remaining,
        ).toInt()
        conn.setRequestProperty(
            "User-Agent",
            "Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 " +
                "(KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36",
        )
        conn.setRequestProperty("Referer", PAGE_URL)
        conn.instanceFollowRedirects = true
        // Watchdog disconnect at the deadline
        // (v0.7.6) covers connect+headers+body.
        val body = HttpBody.withDeadline(
            conn, deadlineMs,
        ) {
            conn.connect()
            if (conn.responseCode != 200) return null
            HttpBody.readText(
                conn, deadlineMs, MAX_BODY_BYTES,
            )
        } ?: return null
        return body.takeIf { it.isNotBlank() }
    }

    private fun fetchPlain(url: String, deadlineMs: Long): String? = try {
        readBody(
            URL(url).openConnection() as HttpURLConnection, deadlineMs,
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
            readBody(conn, deadlineMs)
        } catch (_: Throwable) {
            null
        }
}
