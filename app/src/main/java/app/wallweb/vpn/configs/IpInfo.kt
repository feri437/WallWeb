package app.wallweb.vpn.configs

import android.content.Context
import app.wallweb.vpn.DiagLog
import app.wallweb.vpn.dns.ResolverRacer
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.io.File
import java.net.HttpURLConnection
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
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
    /**
     * True only for a full [IpInfoLookup.lookup] result. Batch
     * results are partial (no network range / open-proxy flag) and
     * must not be served as the full card for 7 days.
     */
    val complete: Boolean = false,
    /** True if a full lookup was attempted (vs batch partial). */
    val lookupAttempted: Boolean = false,
) {
    /** riskScore -1 = unknown (flag source missing, audit). */
    val riskLabel: String
        get() = when {
            riskScore < 0 -> "Unknown Risk"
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
        .put("complete", complete)
        .put("lookupAttempted", lookupAttempted)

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
            // Entries cached before this field existed are partial.
            complete = json.optBoolean("complete", false),
            lookupAttempted = json.optBoolean("lookupAttempted", false),
        )
    }
}

object IpInfoLookup {

    private const val CACHE_DIR = "ipinfo"
    private const val CACHE_TTL_MS = 7L * 24 * 60 * 60 * 1000
    private const val TIMEOUT_MS = 5_000
    private const val INCOMPLETE_REUSE_MS = 60L * 60 * 1000

    /**
     * Manual refresh (v0.6.5): drop host->IP and ipinfo caches
     * too, not just the config list — stale country/risk data
     * must not survive an explicit refresh.
     */
    fun clearCaches(context: Context) {
        for (dir in listOf("hostip", CACHE_DIR)) {
            try {
                File(context.filesDir, dir).listFiles()
                    ?.forEach { it.delete() }
            } catch (_: Throwable) {
            }
        }
        ResolverRacer.clearCache()
        DiagLog.log("ip caches cleared", "hostip+ipinfo (manual refresh)")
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

    /** ip2location/ip-api "-" placeholder = no data (v0.6.6). */
    private fun cleanField(value: String?): String? =
        value?.trim()?.takeIf { it.isNotEmpty() && it != "-" }

    private fun cleanCountryCode(value: String?): String? =
        cleanField(value)?.uppercase()
            ?.takeIf { it.length == 2 && it.all { c -> c.isLetter() } }

    /**
     * Resolve a config server host to an IPv4, multi-path
     * (v0.6.4 country P0): IP literal = zero DNS; persistent
     * host cache; DoH-IP racer; DNS through an already-up
     * tunnel SOCKS; system resolver last (filter-sink answers
     * dropped). Dead configs still resolve/country this way.
     */
    fun resolveServerIp(server: String): String? =
        resolveServerIp(null, server)

    /**
     * True for a private/reserved IP LITERAL server (v0.6.7):
     * valid IPv4 octets that are not public, or a loopback/
     * ULA/link-local/multicast/unspecified/documentation
     * IPv6 literal. Hostnames and invalid literals are false
     * (those stay dns-failed). Single source for both the
     * resolve rejection and the 'private-ip' dead reason.
     */
    fun isPrivateIpLiteral(server: String): Boolean {
        val host = server.trim().trim('[', ']')
        if (host.matches(Regex("""\d{1,3}(\.\d{1,3}){3}"""))) {
            val valid = host.split(".")
                .all { (it.toIntOrNull() ?: 256) in 0..255 }
            return valid && !ResolverRacer.isPublicIpv4(host)
        }
        if (!host.contains(":")) return false
        val lower = host.lowercase()
        return lower == "::" || lower == "::1" ||
            lower.startsWith("fc") || lower.startsWith("fd") ||
            lower.startsWith("fe8") || lower.startsWith("fe9") ||
            lower.startsWith("fea") || lower.startsWith("feb") ||
            lower.startsWith("ff") ||
            // Documentation 2001:db8::/32 (v0.6.8): second
            // hextet EXACTLY db8/0db8 — 2001:db80:: is a
            // public address, 2001:0db8:: is documentation.
            lower.startsWith("2001:db8:") ||
            lower.startsWith("2001:0db8:")
    }

    fun resolveServerIp(context: Context?, server: String): String? {
        val host = server.trim().trim('[', ']')
        if (host.matches(Regex("""\d{1,3}(\.\d{1,3}){3}"""))) {
            // IP literal: country needs zero DNS, but a
            // private/reserved literal is never a real exit
            // (v0.6.6) — reject instead of geolocating it.
            return host.takeIf { ResolverRacer.isPublicIpv4(it) }
        }
        if (host.contains(":")) {
            return if (isPrivateIpLiteral(host)) null else host
        }
        context?.let { hostCacheRead(it, host) }?.let { return it.second }
        var resolved: String? = null
        try {
            resolved = ResolverRacer.resolveA(host, timeoutMs = 6_000)
                .firstOrNull()
        } catch (_: Throwable) {
        }
        if (resolved == null) {
            // Tunnel SOCKS DNS (only ports that answer quickly).
            for (port in listOf(
                app.wallweb.vpn.Config.AETHER_SOCKS_PORT,
                app.wallweb.vpn.Config.TOR_SOCKS_PORT,
                app.wallweb.vpn.Config.BYEDPI_SOCKS_PORT,
                app.wallweb.vpn.Config.XRAY_SOCKS_PORT,
            )) {
                resolved = ResolverRacer.resolveViaSocks(host, port)
                    .firstOrNull()
                if (resolved != null) break
            }
        }
        if (resolved == null) {
            resolved = try {
                InetAddress.getByName(host).hostAddress
                    ?.takeIf { ResolverRacer.isPublicIpv4(it) }
            } catch (_: Throwable) {
                null
            }
        }
        context?.let { hostCacheWrite(it, host, resolved) }
        return resolved
    }

    private fun hostCacheFile(context: Context, host: String): File =
        File(
            File(context.filesDir, "hostip"),
            host.lowercase().replace(Regex("[^0-9A-Za-z.-]"), "_") +
                ".txt",
        )

    /**
     * Cached host->IP (24 h positive, 10 min negative).
     * Returns (hit, ip); a negative hit returns ip=null so the
     * caller stops instead of re-racing dead hosts.
     */
    private fun hostCacheRead(
        context: Context,
        host: String,
    ): Pair<Boolean, String?>? {
        return try {
            val file = hostCacheFile(context, host)
            if (!file.exists()) return null
            val parts = file.readText().trim().split("|")
            if (parts.size != 2) return null
            val atMs = parts[1].toLongOrNull() ?: return null
            val age = System.currentTimeMillis() - atMs
            val ip = parts[0].ifEmpty { null }
                ?.takeIf { ResolverRacer.isPublicIpv4(it) }
            val ttl = if (ip != null) 24L * 3600 * 1000 else 600_000L
            if (age > ttl) null else true to ip
        } catch (_: Throwable) {
            null
        }
    }

    private fun hostCacheWrite(
        context: Context,
        host: String,
        ip: String?,
    ) {
        try {
            writeAtomic(
                hostCacheFile(context, host),
                "${ip ?: ""}|${System.currentTimeMillis()}",
            )
        } catch (_: Throwable) {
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

    /**
     * Full lookup (3 keyless APIs). Blocking — IO dispatcher.
     * A partial (batch) cache entry is NOT served as the full card:
     * it is refetched and used only as fallback field values. A
     * still-incomplete result is re-served for 1 h to avoid
     * hammering the APIs on every detail-sheet open.
     */
    fun lookup(context: Context, ip: String): IpInfo? {
        val cachedInfo = cached(context, ip)
        if (cachedInfo != null && cachedInfo.complete) return cachedInfo
        if (cachedInfo != null && cachedInfo.lookupAttempted &&
            System.currentTimeMillis() - cachedInfo.fetchedAtMs <
            INCOMPLETE_REUSE_MS
        ) {
            return cachedInfo
        }
        val ip2 = getJson("https://api.ip2location.io/?ip=$ip")
        val ripe = getJson(
            "https://stat.ripe.net/data/network-info/data.json" +
                "?resource=$ip&sourceapp=wallweb",
        )
        // ip-api answers HTTP 200 with status=fail for private/
        // reserved IPs; only status=success carries real flags.
        // Treating a fail body as flags made hosting/proxy/mobile
        // all false -> fake "Residential / Low Risk" (audit).
        val ipApi = getJson(
            "http://ip-api.com/json/$ip?fields=status,country,countryCode," +
                "regionName,city,isp,org,as,asname,mobile,proxy,hosting,query",
        )?.takeIf { it.optString("status") == "success" }
        if (ip2 == null && ripe == null && ipApi == null) {
            DiagLog.log("ip info lookup failed", "ip=$ip")
            return cachedInfo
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
        val org = cleanField(ipApi?.optString("org"))
            ?: cleanField(ipApi?.optString("isp"))
            ?: cleanField(ip2?.optString("as"))
            ?: cleanField(
                ripe?.optJSONObject("data")?.optString("holder"),
            )
        val asn = cleanField(ip2?.optString("asn"))
            ?: ripe?.optJSONObject("data")?.optJSONArray("asns")
                ?.optString(0)?.ifEmpty { null }
            ?: ipApi?.optString("as")?.substringBefore(" ")
                ?.removePrefix("AS")?.ifEmpty { null }
        val isProxy = proxyFlag || openProxy
        val native = !isProxy &&
            (typeBadge == "Residential" || typeBadge == "Mobile")
        // Name/region/city come from the SAME provider as
        // the code (v0.6.8): per-field fallback mixed an
        // ip2location NL code with an ip-api "Germany" name
        // (and vice versa). A provider that gave the code
        // but no name/region/city leaves them null; cached
        // fields travel only with the cached code, when
        // neither provider gave one.
        val ip2Code = cleanCountryCode(ip2?.optString("country_code"))
        val ipApiCode = cleanCountryCode(
            ipApi?.optString("countryCode"),
        )
        val countryCode = ip2Code ?: ipApiCode
            ?: cachedInfo?.countryCode
        val countryName = when {
            ip2Code != null ->
                cleanField(ip2?.optString("country_name"))
            ipApiCode != null ->
                cleanField(ipApi?.optString("country"))
            else -> cachedInfo?.countryName
        }
        val region = when {
            ip2Code != null ->
                cleanField(ip2?.optString("region_name"))
            ipApiCode != null ->
                cleanField(ipApi?.optString("regionName"))
            else -> cachedInfo?.region
        }
        val city = when {
            ip2Code != null ->
                cleanField(ip2?.optString("city_name"))
            ipApiCode != null ->
                cleanField(ipApi?.optString("city"))
            else -> cachedInfo?.city
        }
        val info = IpInfo(
            ip = ip,
            countryCode = countryCode,
            countryName = countryName,
            region = region,
            city = city,
            asn = asn ?: cachedInfo?.asn,
            org = org ?: cachedInfo?.org,
            typeBadge = typeBadge,
            networkRange = ripe?.optJSONObject("data")
                ?.optString("prefix")?.ifEmpty { null }
                ?: cachedInfo?.networkRange,
            // No flag source: native/risk are unknown, never
            // "Likely Native" / Low by default (audit).
            nativeLabel = when {
                ipApi == null -> "Unknown"
                native -> "Likely Native"
                else -> "Likely Non-native"
            },
            riskScore = if (ipApi == null) -1 else riskScore(
                proxy = proxyFlag,
                hosting = hosting,
                openProxy = openProxy,
                org = org ?: cachedInfo?.org,
                residential = typeBadge == "Residential" ||
                    typeBadge == "Mobile",
            ),
            isProxy = isProxy,
            isHosting = hosting,
            fetchedAtMs = System.currentTimeMillis(),
            // Complete only when the flag source (ip-api) and the
            // range source (RIPEstat) both answered; otherwise the
            // next lookup refetches instead of caching a partial
            // card as full for 7 days.
            complete = ipApi != null &&
                (ripe?.optJSONObject("data")
                    ?.optString("prefix")?.isNotEmpty() == true ||
                    cachedInfo?.networkRange != null),
            lookupAttempted = true,
        )
        try {
            writeAtomic(cacheFile(context, ip), info.toJson().toString())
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
     * Batch outcome (v0.6.8): [truncated] is true when the
     * deadline cut the batch/fallback short, so the catalog
     * must not mark the load complete on partial countries.
     * Provider failures before the deadline are not
     * truncation — the pipeline finished, country unknown.
     */
    data class BatchLookupResult(
        val infos: Map<String, IpInfo>,
        val truncated: Boolean,
    )

    /**
     * Batch country/type lookup for grouping (ip-api /batch, up to
     * 100 IPs per call). Returns ip -> partial IpInfo (no network
     * range; full card via [lookup] on demand). Blocking — IO.
     * Cached entries are reused and not re-queried.
     */
    fun batchLookup(
        context: Context,
        ips: List<String>,
        deadlineMs: Long = System.currentTimeMillis() + 180_000,
        onProgress: (Map<String, IpInfo>) -> Unit = {},
    ): BatchLookupResult {
        var truncated = false
        val result = mutableMapOf<String, IpInfo>()
        val missing = mutableListOf<String>()
        for (ip in ips.distinct()) {
            val cachedInfo = cached(context, ip)
            if (cachedInfo != null) result[ip] = cachedInfo
            // A cached entry without a country still needs the
            // providers — country is the grouping key (v0.6.4).
            if (cachedInfo?.countryCode == null) missing += ip
        }
        if (result.isNotEmpty()) onProgress(result.toMap())
        for (chunk in missing.chunked(100)) {
            if (System.currentTimeMillis() >= deadlineMs) {
                truncated = true
                break
            }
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
                    val batchInfo = IpInfo(
                        ip = ip,
                        countryCode = cleanCountryCode(
                            item.optString("countryCode"),
                        ),
                        countryName = cleanField(
                            item.optString("country"),
                        ),
                        region = cleanField(
                            item.optString("regionName"),
                        ),
                        city = cleanField(item.optString("city")),
                        asn = item.optString("as").substringBefore(" ")
                            .removePrefix("AS").ifEmpty { null },
                        org = org ?: result[ip]?.org,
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
                            org = org ?: result[ip]?.org,
                            residential = typeBadge != "Data Center",
                        ),
                        isProxy = proxyFlag,
                        isHosting = hosting,
                        fetchedAtMs = System.currentTimeMillis(),
                    )
                    // Never overwrite a COMPLETE entry with a
                    // batch partial (v0.6.6): keep its network
                    // range / completeness and its coherent
                    // hosting/proxy/risk/type/native pair-set
                    // (batch flags would need a risk recompute
                    // without the open-proxy signal, v0.6.7).
                    // Only the country travels from the batch,
                    // and its name/region/city travel WITH the
                    // code: a changed code must never keep the
                    // old country's name (NL code + "Germany").
                    val existing = result[ip]
                    val info = if (existing?.complete == true) {
                        val batchCode = batchInfo.countryCode
                        val countryChanged = batchCode != null &&
                            !batchCode.equals(
                                existing.countryCode,
                                ignoreCase = true,
                            )
                        existing.copy(
                            countryCode = batchCode
                                ?: existing.countryCode,
                            countryName = if (countryChanged) {
                                batchInfo.countryName
                            } else {
                                existing.countryName
                                    ?: batchInfo.countryName
                            },
                            region = if (countryChanged) {
                                batchInfo.region
                            } else {
                                existing.region
                                    ?: batchInfo.region
                            },
                            city = if (countryChanged) {
                                batchInfo.city
                            } else {
                                existing.city ?: batchInfo.city
                            },
                        )
                    } else if (existing != null) {
                        batchInfo.copy(
                            networkRange = existing.networkRange,
                            complete = existing.complete,
                            lookupAttempted =
                                existing.lookupAttempted,
                        )
                    } else {
                        batchInfo
                    }
                    result[ip] = info
                    try {
                        writeAtomic(
                            cacheFile(context, ip),
                            info.toJson().toString(),
                        )
                    } catch (_: Throwable) {
                    }
                }
            } catch (t: Throwable) {
                DiagLog.log("ip batch lookup failed", t.toString())
            }
            // Progressive grouping: UI renders countries as each
            // chunk lands instead of all-or-nothing (v0.6.4).
            onProgress(result.toMap())
        }
        // Provider fallbacks for IPs ip-api missed (v0.6.4):
        // ip2location keyless per-IP, then RIPEstat geoloc.
        // Country-only partials keep risk honestly unknown.
        // v0.6.5: capped + deadline-bound; [ips] arrives
        // alive-first from the catalog, so the cap spends the
        // fallback budget on configs that can actually connect.
        fun missingCapped(): List<String> = ips.distinct()
            .filter { result[it]?.countryCode == null }
            .take(MAX_FALLBACK_IPS)
        var stillMissing = missingCapped()
        if (stillMissing.isNotEmpty() &&
            System.currentTimeMillis() >= deadlineMs
        ) {
            truncated = true
        }
        if (stillMissing.isNotEmpty() &&
            System.currentTimeMillis() < deadlineMs
        ) {
            val found = parallelCountryLookup(
                stillMissing, deadlineMs,
            ) { ip ->
                val json = getJson("https://api.ip2location.io/?ip=$ip")
                val code = cleanCountryCode(
                    json?.optString("country_code"),
                )
                code?.let {
                    CountryHit(
                        code = it,
                        countryName = cleanField(
                            json?.optString("country_name"),
                        ),
                        city = null,
                    )
                }
            }
            mergeCountryFallback(context, result, found)
            onProgress(result.toMap())
            stillMissing = missingCapped()
        }
        if (stillMissing.isNotEmpty() &&
            System.currentTimeMillis() >= deadlineMs
        ) {
            truncated = true
        }
        if (stillMissing.isNotEmpty() &&
            System.currentTimeMillis() < deadlineMs
        ) {
            val found = parallelCountryLookup(
                stillMissing, deadlineMs,
            ) { ip ->
                val json = getJson(
                    "https://stat.ripe.net/data/geoloc/data.json" +
                        "?resource=$ip&sourceapp=wallweb",
                )
                val locations = json?.optJSONObject("data")
                    ?.optJSONArray("locations")
                var hit: CountryHit? = null
                if (locations != null) {
                    for (i in 0 until locations.length()) {
                        val loc = locations.optJSONObject(i)
                            ?: continue
                        val code = loc.optString("country")
                            .ifEmpty { null }
                            ?.takeIf { it.length == 2 }
                        if (code != null) {
                            // RIPE geoloc gives a CITY, not a
                            // country name (v0.6.5): storing it
                            // as countryName showed "Frankfurt"
                            // as the country.
                            hit = CountryHit(
                                code = code,
                                countryName = null,
                                city = loc.optString("city")
                                    .ifEmpty { null },
                            )
                            break
                        }
                    }
                }
                hit
            }
            mergeCountryFallback(context, result, found)
            onProgress(result.toMap())
            stillMissing = missingCapped()
            if (stillMissing.isNotEmpty() &&
                System.currentTimeMillis() >= deadlineMs
            ) {
                truncated = true
            }
        }
        val withCountry = result.values.count { it.countryCode != null }
        DiagLog.log(
            "ip batch lookup",
            "ips=${ips.distinct().size} resolved=${result.size} " +
                "country=$withCountry " +
                "unknown=${ips.distinct().size - withCountry} " +
                "truncated=$truncated",
        )
        return BatchLookupResult(result, truncated)
    }

    /** One country fallback hit; city is NOT a country name. */
    private data class CountryHit(
        val code: String,
        val countryName: String?,
        val city: String?,
    )

    private const val MAX_FALLBACK_IPS = 120

    /** Parallel per-IP country lookup, bounded (16 workers). */
    private fun parallelCountryLookup(
        ips: List<String>,
        deadlineMs: Long,
        lookup: (String) -> CountryHit?,
    ): Map<String, CountryHit> {
        val pool = java.util.concurrent.Executors
            .newFixedThreadPool(16)
        try {
            val futures = ips.map { ip ->
                ip to pool.submit(
                    java.util.concurrent.Callable {
                        try {
                            lookup(ip)
                        } catch (_: Throwable) {
                            null
                        }
                    },
                )
            }
            val out = mutableMapOf<String, CountryHit>()
            for ((ip, future) in futures) {
                val hit = try {
                    val remaining = deadlineMs -
                        System.currentTimeMillis()
                    if (remaining <= 0) {
                        null
                    } else {
                        future.get(
                            minOf(12_000L, remaining),
                            java.util.concurrent.TimeUnit.MILLISECONDS,
                        )
                    }
                } catch (_: Throwable) {
                    null
                }
                if (hit != null) out[ip] = hit
            }
            return out
        } finally {
            pool.shutdownNow()
        }
    }

    /** Merge country-only fallback results into [result]+cache. */
    private fun mergeCountryFallback(
        context: Context,
        result: MutableMap<String, IpInfo>,
        found: Map<String, CountryHit>,
    ) {
        for ((ip, hit) in found) {
            val existing = result[ip]
            // Name travels with the fallback code too
            // (v0.6.7): existing had no country, so its name
            // (if any) cannot be trusted for the new code.
            // Region clears too (v0.6.8): the fallback hit
            // carries no region, and the old one belonged to
            // whatever country the partial entry implied.
            val info = existing?.copy(
                countryCode = hit.code,
                countryName = hit.countryName,
                region = null,
                city = hit.city ?: existing.city,
            ) ?: IpInfo(
                ip = ip,
                countryCode = hit.code,
                countryName = hit.countryName,
                region = null,
                city = hit.city,
                asn = null,
                org = null,
                typeBadge = "Unknown",
                networkRange = null,
                nativeLabel = "Unknown",
                // No flag source: risk unknown, never fake-low.
                riskScore = -1,
                isProxy = false,
                isHosting = false,
                fetchedAtMs = System.currentTimeMillis(),
            )
            result[ip] = info
            try {
                writeAtomic(cacheFile(context, ip), info.toJson().toString())
            } catch (_: Throwable) {
            }
        }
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
        if (parsed.protocol.equals("http", true)) {
            // ip-api.com free tier is HTTP-only, and connecting by IP
            // literal makes HttpURLConnection a cleartext-to-IP
            // request that Android's network security config blocks
            // outright — country/risk batch silently returned
            // nothing. A raw socket is not subject to the cleartext
            // policy, so speak HTTP/1.1 manually.
            return fetchHttpRaw(parsed, host, postBody)
        }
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

    /** Plain HTTP/1.1 over a raw socket to a DoH-resolved IP. */
    private fun fetchHttpRaw(
        parsed: URL,
        host: String,
        postBody: String?,
    ): String? {
        val ips = try {
            ResolverRacer.resolveA(host)
        } catch (_: Throwable) {
            emptyList()
        }
        val fallbackIps = when (host) {
            "ip-api.com" -> listOf("208.95.112.1")
            else -> emptyList()
        }
        val port = if (parsed.port > 0) parsed.port else 80
        val path = parsed.file.ifEmpty { "/" }
        for (target in (ips.take(3) + fallbackIps).distinct()) {
            val result = try {
                Socket().use { socket ->
                    socket.connect(
                        InetSocketAddress(target, port), TIMEOUT_MS,
                    )
                    socket.soTimeout = TIMEOUT_MS
                    val bodyBytes = postBody?.toByteArray(Charsets.UTF_8)
                    val request = buildString {
                        append(
                            if (bodyBytes != null) "POST" else "GET",
                        )
                        append(" ").append(path).append(" HTTP/1.1\r\n")
                        append("Host: ").append(host).append("\r\n")
                        append("User-Agent: WallWeb-Android\r\n")
                        append("Accept: application/json\r\n")
                        append("Connection: close\r\n")
                        if (bodyBytes != null) {
                            append(
                                "Content-Type: application/json\r\n",
                            )
                            append("Content-Length: ")
                                .append(bodyBytes.size).append("\r\n")
                        }
                        append("\r\n")
                    }
                    val out = socket.getOutputStream()
                    out.write(request.toByteArray(Charsets.US_ASCII))
                    if (bodyBytes != null) out.write(bodyBytes)
                    out.flush()
                    val raw = ByteArrayOutputStream()
                    val buffer = ByteArray(8192)
                    val input = socket.getInputStream()
                    while (true) {
                        val read = input.read(buffer)
                        if (read < 0) break
                        raw.write(buffer, 0, read)
                        if (raw.size() > 1024 * 1024) break
                    }
                    val response = raw.toByteArray()
                    val headerEnd = indexOfHeaderEnd(response)
                    if (headerEnd < 0) return@use null
                    val headers = String(
                        response, 0, headerEnd, Charsets.US_ASCII,
                    )
                    val status = headers.lineSequence().firstOrNull()
                        ?.split(" ")?.getOrNull(1)?.toIntOrNull()
                    if (status != 200) return@use null
                    var body = response.copyOfRange(
                        headerEnd + 4, response.size,
                    )
                    if (headers.contains(
                            "transfer-encoding: chunked", true,
                        )
                    ) {
                        body = decodeChunked(body)
                    }
                    String(body, Charsets.UTF_8)
                }
            } catch (_: Throwable) {
                null // next resolved IP
            }
            if (result != null) return result
        }
        return null
    }

    private fun indexOfHeaderEnd(bytes: ByteArray): Int {
        for (i in 0 until bytes.size - 3) {
            if (bytes[i] == '\r'.code.toByte() &&
                bytes[i + 1] == '\n'.code.toByte() &&
                bytes[i + 2] == '\r'.code.toByte() &&
                bytes[i + 3] == '\n'.code.toByte()
            ) {
                return i
            }
        }
        return -1
    }

    private fun decodeChunked(body: ByteArray): ByteArray {
        val out = ByteArrayOutputStream()
        var offset = 0
        while (offset < body.size) {
            var lineEnd = offset
            while (lineEnd + 1 < body.size &&
                !(body[lineEnd] == '\r'.code.toByte() &&
                    body[lineEnd + 1] == '\n'.code.toByte())
            ) {
                lineEnd++
            }
            if (lineEnd + 1 >= body.size) break
            val sizeText = String(
                body, offset, lineEnd - offset, Charsets.US_ASCII,
            ).substringBefore(';').trim()
            val size = sizeText.toIntOrNull(16) ?: break
            if (size <= 0) break
            val chunkStart = lineEnd + 2
            val chunkEnd = minOf(chunkStart + size, body.size)
            out.write(body, chunkStart, chunkEnd - chunkStart)
            offset = chunkEnd + 2 // trailing CRLF
        }
        return out.toByteArray()
    }
}
