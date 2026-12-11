package app.wallweb.vpn.configs

import android.content.Context
import app.wallweb.vpn.DiagLog
import app.wallweb.vpn.dns.ResolverRacer
import org.json.JSONObject
import java.io.File
import java.net.HttpURLConnection
import java.net.InetAddress
import java.net.URL

/**
 * ipin.io-style IP card, replicated keylessly (research
 * research-v050-configs.md §2): ipin.io itself has NO public API and
 * its Terms forbid scraping/bypassing its signed endpoint, so the
 * fields are rebuilt from free sources:
 *  - ip2location.io keyless: country/region/city + ASN (attribution
 *    required, shown in UI), is_proxy = open proxies only.
 *  - RIPEstat network-info: network range CIDR + announcing ASN.
 *  - ip-api.com (HTTP, non-commercial): hosting/proxy/mobile flags
 *    -> Data Center / Residential / Mobile badge.
 *  - Risk score 0-100: transparent local estimate (documented in UI),
 *    Low <34, Medium 34-66, High >66. Never claimed as ipin.io's.
 * Cached per IP for 7 days; lookups on demand only.
 */
data class IpInfo(
    val ip: String,
    val countryCode: String?,
    val countryName: String?,
    val region: String?,
    val city: String?,
    val asn: String?,
    val org: String?,
    /** Data Center | Residential | Mobile | Unknown (badge). */
    val typeBadge: String,
    val networkRange: String?,
    /** Likely Native | Likely Non-native (ipin.io published rule). */
    val nativeLabel: String,
    val riskScore: Int,
    val isProxy: Boolean,
    val isHosting: Boolean,
    val fetchedAtMs: Long,
) {
    val riskLabel: String
        get() = when {
            riskScore < 34 -> "Low Risk"
            riskScore <= 66 -> "Medium Risk"
            else -> "High Risk"
        }

    fun toJson(): JSONObject = JSONObject()
        .put("ip", ip)
        .put("countryCode", countryCode ?: JSONObject.NULL)
        .put("countryName", countryName ?: JSONObject.NULL)
        .put("region", region ?: JSONObject.NULL)
        .put("city", city ?: JSONObject.NULL)
        .put("asn", asn ?: JSONObject.NULL)
        .put("org", org ?: JSONObject.NULL)
        .put("typeBadge", typeBadge)
        .put("networkRange", networkRange ?: JSONObject.NULL)
        .put("nativeLabel", nativeLabel)
        .put("riskScore", riskScore)
        .put("isProxy", isProxy)
        .put("isHosting", isHosting)
        .put("fetchedAtMs", fetchedAtMs)

    companion object {
        fun fromJson(json: JSONObject): IpInfo = IpInfo(
            ip = json.optString("ip"),
            countryCode = json.optString("countryCode").ifEmpty { null },
            countryName = json.optString("countryName").ifEmpty { null },
            region = json.optString("region").ifEmpty { null },
            city = json.optString("city").ifEmpty { null },
            asn = json.optString("asn").ifEmpty { null },
            org = json.optString("org").ifEmpty { null },
            typeBadge = json.optString("typeBadge", "Unknown"),
            networkRange = json.optString("networkRange").ifEmpty { null },
            nativeLabel = json.optString("nativeLabel", "Likely Non-native"),
            riskScore = json.optInt("riskScore", 50),
            isProxy = json.optBoolean("isProxy"),
            isHosting = json.optBoolean("isHosting"),
            fetchedAtMs = json.optLong("fetchedAtMs"),
        )
    }
}

object IpInfoLookup {

    private const val CACHE_DIR = "ipinfo"
    private const val CACHE_TTL_MS = 7L * 24 * 60 * 60 * 1000
    private const val TIMEOUT_MS = 8_000

    /** Resolve a config server host to an IPv4 (DoH first, Iran-safe). */
    fun resolveServerIp(server: String): String? {
        if (server.matches(Regex("""\d{1,3}(\.\d{1,3}){3}"""))) return server
        if (server.contains(":")) return server // IPv6 literal
        try {
            ResolverRacer.resolveA(server).firstOrNull()?.let { return it }
        } catch (_: Throwable) {
        }
        return try {
            // System DNS last resort; drop Iran-filter sink answers
            // (10.10.34.x) so a hijacked reply never becomes the
            // server IP / country.
            InetAddress.getByName(server).hostAddress
                ?.takeIf { ResolverRacer.isPublicIpv4(it) }
        } catch (_: Throwable) {
            null
        }
    }

    fun cached(context: Context, ip: String): IpInfo? {
        val file = cacheFile(context, ip)
        if (!file.exists()) return null
        if (System.currentTimeMillis() - file.lastModified() > CACHE_TTL_MS) {
            return null
        }
        return try {
            IpInfo.fromJson(JSONObject(file.readText()))
        } catch (_: Throwable) {
            null
        }
    }

    /** Full lookup (3 keyless APIs). Blocking — IO dispatcher. */
    fun lookup(context: Context, ip: String): IpInfo? {
        cached(context, ip)?.let { return it }
        val ip2 = getJson("https://api.ip2location.io/?ip=$ip")
        val ripe = getJson(
            "https://stat.ripe.net/data/network-info/data.json" +
                "?resource=$ip&sourceapp=wallweb",
        )
        val ipApi = getJson(
            "http://ip-api.com/json/$ip?fields=status,country,countryCode," +
                "regionName,city,isp,org,as,asname,mobile,proxy,hosting,query",
        )
        if (ip2 == null && ripe == null && ipApi == null) {
            DiagLog.log("ip info lookup failed", "ip=$ip")
            return null
        }
        val hosting = ipApi?.optBoolean("hosting") == true
        val mobile = ipApi?.optBoolean("mobile") == true
        val proxyFlag = ipApi?.optBoolean("proxy") == true
        val openProxy = ip2?.optBoolean("is_proxy") == true
        val typeBadge = when {
            hosting -> "Data Center"
            mobile -> "Mobile"
            ipApi != null -> "Residential"
            else -> "Unknown"
        }
        val org = ipApi?.optString("org")?.ifEmpty { null }
            ?: ipApi?.optString("isp")?.ifEmpty { null }
            ?: ip2?.optString("as")?.ifEmpty { null }
            ?: ripe?.optJSONObject("data")?.optString("holder")
                ?.ifEmpty { null }
        val asn = ip2?.optString("asn")?.ifEmpty { null }
            ?: ripe?.optJSONObject("data")?.optJSONArray("asns")
                ?.optString(0)?.ifEmpty { null }
            ?: ipApi?.optString("as")?.substringBefore(" ")
                ?.removePrefix("AS")?.ifEmpty { null }
        val isProxy = proxyFlag || openProxy
        val native = !isProxy &&
            (typeBadge == "Residential" || typeBadge == "Mobile")
        val info = IpInfo(
            ip = ip,
            countryCode = ip2?.optString("country_code")?.ifEmpty { null }
                ?: ipApi?.optString("countryCode")?.ifEmpty { null },
            countryName = ip2?.optString("country_name")?.ifEmpty { null }
                ?: ipApi?.optString("country")?.ifEmpty { null },
            region = ip2?.optString("region_name")?.ifEmpty { null }
                ?: ipApi?.optString("regionName")?.ifEmpty { null },
            city = ip2?.optString("city_name")?.ifEmpty { null }
                ?: ipApi?.optString("city")?.ifEmpty { null },
            asn = asn,
            org = org,
            typeBadge = typeBadge,
            networkRange = ripe?.optJSONObject("data")
                ?.optString("prefix")?.ifEmpty { null },
            nativeLabel = if (native) "Likely Native" else "Likely Non-native",
            riskScore = riskScore(
                proxy = proxyFlag,
                hosting = hosting,
                openProxy = openProxy,
                org = org,
                residential = typeBadge == "Residential" ||
                    typeBadge == "Mobile",
            ),
            isProxy = isProxy,
            isHosting = hosting,
            fetchedAtMs = System.currentTimeMillis(),
        )
        try {
            val file = cacheFile(context, ip)
            file.parentFile?.mkdirs()
            file.writeText(info.toJson().toString())
        } catch (_: Throwable) {
        }
        DiagLog.log(
            "ip info",
            "ip=$ip country=${info.countryCode} type=${info.typeBadge} " +
                "risk=${info.riskScore} range=${info.networkRange}",
        )
        return info
    }

    /**
     * Transparent local risk estimate (not ipin.io's fraud_score):
     * proxy/VPN flag and datacenter hosting dominate; residential
     * non-proxy is cleanest. Documented in the UI detail sheet.
     */
    fun riskScore(
        proxy: Boolean,
        hosting: Boolean,
        openProxy: Boolean,
        org: String?,
        residential: Boolean,
    ): Int {
        var score = 5
        if (proxy) score += 35
        if (hosting) score += 25
        if (openProxy) score += 10
        val orgLower = org?.lowercase().orEmpty()
        val vpnBrands = listOf(
            "vpn", "proxy", "hosting", "cloud", "datacenter",
            "data center", "server", "amazon", "google", "microsoft",
            "digitalocean", "ovh", "hetzner", "linode", "vultr",
            "cloudflare", "m247", "datacamp",
        )
        if (vpnBrands.any { orgLower.contains(it) }) score += 15
        if (residential && !proxy) score -= 20
        return score.coerceIn(0, 100)
    }

    /**
     * Batch country/type lookup for grouping (ip-api /batch, up to
     * 100 IPs per call). Returns ip -> partial IpInfo (no network
     * range; full card via [lookup] on demand). Blocking — IO.
     * Cached entries are reused and not re-queried.
     */
    fun batchLookup(context: Context, ips: List<String>): Map<String, IpInfo> {
        val result = mutableMapOf<String, IpInfo>()
        val missing = mutableListOf<String>()
        for (ip in ips.distinct()) {
            val cachedInfo = cached(context, ip)
            if (cachedInfo != null) result[ip] = cachedInfo else missing += ip
        }
        for (chunk in missing.chunked(100)) {
            try {
                val body = org.json.JSONArray(chunk).toString()
                // v0.6.0: ip-api.com via DoH-resolved IP + Host header.
                // Field log: system DNS cannot resolve ip-api.com in
                // Iran (UnknownHost), so every batch lookup failed and
                // risk badges/country grouping were empty.
                val text = fetchText(
                    "http://ip-api.com/batch?fields=status,country," +
                        "countryCode,regionName,city,isp,org,as,mobile," +
                        "proxy,hosting,query",
                    postBody = body,
                ) ?: continue
                val array = org.json.JSONArray(text)
                for (i in 0 until array.length()) {
                    val item = array.optJSONObject(i) ?: continue
                    if (item.optString("status") != "success") continue
                    val ip = item.optString("query")
                    if (ip.isEmpty()) continue
                    val hosting = item.optBoolean("hosting")
                    val mobile = item.optBoolean("mobile")
                    val proxyFlag = item.optBoolean("proxy")
                    val typeBadge = when {
                        hosting -> "Data Center"
                        mobile -> "Mobile"
                        else -> "Residential"
                    }
                    val org = item.optString("org").ifEmpty { null }
                        ?: item.optString("isp").ifEmpty { null }
                    val info = IpInfo(
                        ip = ip,
                        countryCode = item.optString("countryCode")
                            .ifEmpty { null },
                        countryName = item.optString("country")
                            .ifEmpty { null },
                        region = item.optString("regionName")
                            .ifEmpty { null },
                        city = item.optString("city").ifEmpty { null },
                        asn = item.optString("as").substringBefore(" ")
                            .removePrefix("AS").ifEmpty { null },
                        org = org,
                        typeBadge = typeBadge,
                        networkRange = null,
                        nativeLabel = if (
                            !proxyFlag && typeBadge != "Data Center"
                        ) {
                            "Likely Native"
                        } else {
                            "Likely Non-native"
                        },
                        riskScore = riskScore(
                            proxy = proxyFlag,
                            hosting = hosting,
                            openProxy = false,
                            org = org,
                            residential = typeBadge != "Data Center",
                        ),
                        isProxy = proxyFlag,
                        isHosting = hosting,
                        fetchedAtMs = System.currentTimeMillis(),
                    )
                    result[ip] = info
                    try {
                        val file = cacheFile(context, ip)
                        file.parentFile?.mkdirs()
                        file.writeText(info.toJson().toString())
                    } catch (_: Throwable) {
                    }
                }
            } catch (t: Throwable) {
                DiagLog.log("ip batch lookup failed", t.toString())
            }
        }
        DiagLog.log(
            "ip batch lookup",
            "ips=${ips.distinct().size} resolved=${result.size}",
        )
        return result
    }

    private fun cacheFile(context: Context, ip: String): File =
        File(
            File(context.filesDir, CACHE_DIR),
            ip.replace(Regex("[^0-9A-Za-z.]"), "_") + ".json",
        )

    private fun getJson(url: String): JSONObject? =
        fetchText(url)?.let {
            try {
                JSONObject(it)
            } catch (_: Throwable) {
                null
            }
        }

    /**
     * GET/POST [url] connecting to a DoH-resolved IP with the real
     * Host header (and SNI + hostname verification for HTTPS), so a
     * filtered system resolver cannot break IP-risk lookups
     * (v0.5.0 field log: ip-api.com UnknownHost). Falls back to a
     * plain connection when resolution yields nothing.
     */
    private fun fetchText(url: String, postBody: String? = null): String? {
        val parsed = URL(url)
        val host = parsed.host
        val ips = try {
            ResolverRacer.resolveA(host)
        } catch (_: Throwable) {
            emptyList()
        }
        // Known IP fallback for ip-api.com (country grouping died
        // in v0.6.0 when its hostname would not resolve); Host
        // header below keeps virtual hosting correct.
        val fallbackIps = when (host) {
            "ip-api.com" -> listOf("208.95.112.1")
            else -> emptyList()
        }
        val targets = (ips.take(3) + fallbackIps + host).distinct()
        for (target in targets) {
            try {
                val targetUrl = URL(
                    parsed.protocol, target, parsed.port,
                    parsed.file.ifEmpty { "/" },
                )
                val conn = targetUrl.openConnection() as HttpURLConnection
                conn.connectTimeout = TIMEOUT_MS
                conn.readTimeout = TIMEOUT_MS
                conn.setRequestProperty("User-Agent", "WallWeb-Android")
                conn.setRequestProperty("Host", host)
                if (conn is javax.net.ssl.HttpsURLConnection &&
                    target != host
                ) {
                    val defaultFactory =
                        javax.net.ssl.SSLSocketFactory.getDefault()
                            as javax.net.ssl.SSLSocketFactory
                    conn.sslSocketFactory =
                        object : javax.net.ssl.SSLSocketFactory() {
                            override fun getDefaultCipherSuites() =
                                defaultFactory.defaultCipherSuites
                            override fun getSupportedCipherSuites() =
                                defaultFactory.supportedCipherSuites
                            override fun createSocket(
                                s: java.net.Socket, h: String,
                                port: Int, autoClose: Boolean,
                            ): java.net.Socket {
                                val socket = defaultFactory.createSocket(
                                    s, h, port, autoClose,
                                ) as javax.net.ssl.SSLSocket
                                socket.sslParameters =
                                    javax.net.ssl.SSLParameters().apply {
                                        serverNames = listOf(
                                            javax.net.ssl.SNIHostName(host),
                                        )
                                    }
                                return socket
                            }
                            override fun createSocket(h: String, port: Int) =
                                defaultFactory.createSocket(h, port)
                            override fun createSocket(
                                h: String, port: Int,
                                lh: java.net.InetAddress, lp: Int,
                            ) = defaultFactory.createSocket(h, port, lh, lp)
                            override fun createSocket(
                                a: java.net.InetAddress, port: Int,
                            ) = defaultFactory.createSocket(a, port)
                            override fun createSocket(
                                a: java.net.InetAddress, port: Int,
                                la: java.net.InetAddress, lp: Int,
                            ) = defaultFactory.createSocket(a, port, la, lp)
                        }
                    conn.hostnameVerifier =
                        javax.net.ssl.HostnameVerifier { _, session ->
                            javax.net.ssl.HttpsURLConnection
                                .getDefaultHostnameVerifier()
                                .verify(host, session)
                        }
                }
                if (postBody != null) {
                    conn.requestMethod = "POST"
                    conn.doOutput = true
                    conn.setRequestProperty(
                        "Content-Type", "application/json",
                    )
                    conn.outputStream.use {
                        it.write(postBody.toByteArray())
                    }
                }
                if (conn.responseCode != 200) continue
                return conn.inputStream.bufferedReader()
                    .use { it.readText() }
            } catch (_: Throwable) {
                // next resolved IP
            }
        }
        return null
    }
}
