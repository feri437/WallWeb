package app.wallweb.vpn.configs

import android.content.Context
import app.wallweb.vpn.DiagLog
import app.wallweb.vpn.HttpBody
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
            ip = json.optStringOrEmpty("ip"),
            countryCode = json.optStringOrEmpty("countryCode").ifEmpty { null },
            countryName = json.optStringOrEmpty("countryName").ifEmpty { null },
            region = json.optStringOrEmpty("region").ifEmpty { null },
            city = json.optStringOrEmpty("city").ifEmpty { null },
            asn = json.optStringOrEmpty("asn").ifEmpty { null },
            org = json.optStringOrEmpty("org").ifEmpty { null },
            typeBadge = json.optStringOrEmpty("typeBadge").ifEmpty { "Unknown" },
            networkRange = json.optStringOrEmpty("networkRange")
                .ifEmpty { null },
            nativeLabel = json.optStringOrEmpty("nativeLabel")
                .ifEmpty { "Likely Non-native" },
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

    /**
     * ip2location/ip-api "-" placeholder = no data
     * (v0.6.6); literal "null" likewise (v0.7.6):
     * provider string placeholders and stale cache
     * entries written before optStringOrEmpty turned
     * JSON null into the string "null" (org/asn/range
     * showed as "null").
     */
    private fun cleanField(value: String?): String? =
        value?.trim()?.takeIf {
            it.isNotEmpty() && it != "-" &&
                !it.equals("null", ignoreCase = true)
        }

    private fun cleanCountryCode(value: String?): String? =
        cleanField(value)?.uppercase()
            ?.takeIf {
                it.length == 2 && it.all { c -> c.isLetter() } &&
                    it != "XX" && it != "EU" && it != "T1"
            }

    /**
     * No name/region/city without a valid code (v0.7.0):
     * stale cached entries (and a lookup whose providers
     * gave a name but no usable code) carried e.g.
     * "Germany" with countryCode=null, which then showed
     * as the unknown country's name. Sanitized on cache
     * read and on the final lookup result alike; a valid
     * code is normalized to uppercase.
     *
     * Nulling the code also clears complete +
     * lookupAttempted (v0.7.1): a country-less entry is
     * incomplete by definition, so it must never be
     * served as the full card for 7 days nor suppress a
     * refetch for the 1 h incomplete-reuse window.
     */
    private fun sanitize(info: IpInfo): IpInfo {
        val code = cleanCountryCode(info.countryCode)
        // Literal-"null" fields from stale cache /
        // providers are no-data too (v0.7.6), in every
        // branch — org/asn/range/badge included.
        val cleaned = info.copy(
            asn = cleanField(info.asn),
            org = cleanField(info.org),
            typeBadge = cleanField(info.typeBadge)
                ?: "Unknown",
            networkRange = cleanField(info.networkRange),
            nativeLabel = cleanField(info.nativeLabel)
                ?: "Likely Non-native",
        )
        return if (code == null) {
            cleaned.copy(
                countryCode = null, countryName = null,
                region = null, city = null,
                complete = false, lookupAttempted = false,
            )
        } else {
            cleaned.copy(
                countryCode = code,
                countryName = cleanField(info.countryName),
                region = cleanField(info.region),
                city = cleanField(info.city),
            )
        }
    }

    /**
     * Merge a full-lookup [info] over the [existing]
     * (batch) entry without losing a valid country
     * (v0.7.1): a null-code lookup result must not
     * overwrite the batch country grouping relies on —
     * the existing code/name/region/city travel onto the
     * new range/risk/type fields. A valid new code wins
     * outright (name travels with its code); the same
     * code fills only the name fields the lookup missed.
     * The merged entry keeps the lookup's (cleared)
     * complete/lookupAttempted flags: the on-disk cache
     * is still country-less and must refetch.
     */
    fun mergeCountryFallback(
        existing: IpInfo?,
        info: IpInfo,
    ): IpInfo {
        val clean = sanitize(info)
        if (existing == null) return clean
        val existingCode =
            cleanCountryCode(existing.countryCode)
                ?: return clean
        return when {
            clean.countryCode == null -> clean.copy(
                countryCode = existingCode,
                countryName = cleanField(existing.countryName),
                region = cleanField(existing.region),
                city = cleanField(existing.city),
            )
            clean.countryCode == existingCode -> clean.copy(
                countryName = clean.countryName
                    ?: cleanField(existing.countryName),
                region = clean.region
                    ?: cleanField(existing.region),
                city = clean.city
                    ?: cleanField(existing.city),
            )
            else -> clean
        }
    }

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
            // Strict octets (v0.7.5): "01.2.3.4" is a
            // malformed literal (dns-failed), not a
            // private IP.
            val valid = host.split(".").all { part ->
                part.length in 1..3 &&
                    part.all { it.isDigit() } &&
                    !(part.length > 1 && part[0] == '0') &&
                    part.toInt() in 0..255
            }
            return valid && !ResolverRacer.isPublicIpv4(host)
        }
        if (!host.contains(":")) return false
        // Parse hextets properly (v0.6.9): prefix string
        // checks missed expanded forms — 0:0:0:0:0:0:0:1
        // and 0::1 loopback, 00fd:: is NOT ULA, and the
        // IPv4-mapped ::ffff:127.0.0.1 (or ::ffff:7f00:1)
        // is as private as the IPv4 it embeds.
        val (hextets, embeddedV4) = parseIpv6(host) ?: return false
        val first = hextets[0]
        // IPv4-mapped ::ffff:a.b.c.d / ::ffff:xxxx:xxxx and
        // IPv4-compatible ::a.b.c.d: judge the embedded IPv4.
        val mapped = hextets.take(5).all { it == 0 } &&
            hextets[5] == 0xffff
        val compatible = embeddedV4 &&
            hextets.take(6).all { it == 0 }
        if (mapped || compatible) {
            val v4 = "${hextets[6] shr 8}.${hextets[6] and 0xff}." +
                "${hextets[7] shr 8}.${hextets[7] and 0xff}"
            return !ResolverRacer.isPublicIpv4(v4)
        }
        return hextets.all { it == 0 } || // :: unspecified
            (hextets.take(7).all { it == 0 } &&
                hextets[7] == 1) || // ::1 loopback, any form
            (first and 0xfe00) == 0xfc00 || // fc00::/7 ULA
            (first and 0xffc0) == 0xfe80 || // fe80::/10 link-local
            (first and 0xff00) == 0xff00 || // ff00::/8 multicast
            // Documentation 2001:db8::/32: second hextet
            // EXACTLY db8 — 2001:db80:: is public.
            (first == 0x2001 && hextets[1] == 0x0db8)
    }

    /**
     * Expand an IPv6 literal to 8 hextets, or null when it
     * is not a valid literal. Second value: an embedded
     * dotted IPv4 tail was present (::ffff:127.0.0.1).
     */
    private fun parseIpv6(host: String): Pair<List<Int>, Boolean>? {
        var addr = host.substringBefore('%').lowercase()
        var embeddedV4 = false
        if (addr.contains('.')) {
            val cut = addr.lastIndexOf(':')
            if (cut < 0) return null
            // Digits only (v0.7.4): toIntOrNull accepts
            // a sign, so ::ffff:+1.2.3.4 parsed as a
            // valid embedded IPv4.
            val octets = addr.substring(cut + 1).split(".")
                .map { part ->
                    part.takeIf {
                        it.length in 1..3 &&
                            it.all { c -> c.isDigit() } &&
                            !(it.length > 1 && it[0] == '0')
                    }?.toIntOrNull() ?: return null
                }
            if (octets.size != 4 ||
                octets.any { it !in 0..255 }
            ) {
                return null
            }
            embeddedV4 = true
            addr = addr.substring(0, cut + 1) +
                ((octets[0] shl 8) or octets[1]).toString(16) +
                ":" +
                ((octets[2] shl 8) or octets[3]).toString(16)
        }
        fun hextet(part: String): Int? =
            part.takeIf { it.length in 1..4 }
                ?.toIntOrNull(16)
        val halves = addr.split("::")
        if (halves.size > 2) return null
        val head = if (halves[0].isEmpty()) {
            emptyList()
        } else {
            halves[0].split(":").map { hextet(it) ?: return null }
        }
        if (halves.size == 1) {
            return if (head.size == 8) head to embeddedV4 else null
        }
        val tail = if (halves[1].isEmpty()) {
            emptyList()
        } else {
            halves[1].split(":").map { hextet(it) ?: return null }
        }
        if (head.size + tail.size >= 8) return null
        return (head + List(8 - head.size - tail.size) { 0 } +
            tail) to embeddedV4
    }

    /**
     * [deadlineMs] bounds every phase (v0.7.4): the
     * racer, each tunnel-SOCKS port and the system
     * fallback used to run back-to-back at full
     * nominal timeouts (6 s + 4x4 s + unbounded
     * system) inside callers that had already given
     * this lookup a deadline — tryConfigOnce and
     * VpnBook pinRemote among them. Default keeps a
     * 20 s total cap for deadline-less callers.
     */
    fun resolveServerIp(
        context: Context?,
        server: String,
        deadlineMs: Long =
            System.currentTimeMillis() + 20_000,
        // Background country retry (v0.7.11) bypasses a
        // negative host-cache entry: the first failure may
        // have been a transient filtered-resolver moment.
        force: Boolean = false,
    ): String? {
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
        if (!force) {
            context?.let { hostCacheRead(it, host) }
                ?.let { return it.second }
        }
        fun remaining(): Long =
            deadlineMs - System.currentTimeMillis()
        val startBudget = remaining()
        var resolved: String? = null
        if (startBudget >= 300) {
            try {
                // Racer gets 3/5 of the budget (capped at
                // its old 6 s) so the SOCKS/system phases
                // below still get a real slice instead of
                // whatever a full-length race leaves.
                resolved = ResolverRacer.resolveA(
                    host,
                    timeoutMs = minOf(
                        6_000L, startBudget * 3 / 5,
                    ).coerceAtLeast(300),
                ).firstOrNull()
            } catch (_: Throwable) {
            }
        }
        if (resolved == null) {
            // Tunnel SOCKS DNS (only ports that answer
            // quickly), each port capped by its fair
            // share of what remains.
            val ports = listOf(
                app.wallweb.vpn.Config.AETHER_SOCKS_PORT,
                app.wallweb.vpn.Config.TOR_SOCKS_PORT,
                app.wallweb.vpn.Config.BYEDPI_SOCKS_PORT,
                app.wallweb.vpn.Config.XRAY_SOCKS_PORT,
            )
            for ((index, port) in ports.withIndex()) {
                val left = remaining()
                if (left < 300) break
                val share = left / (ports.size - index + 1)
                resolved = ResolverRacer.resolveViaSocks(
                    host, port,
                    timeoutMs = minOf(2_500L, share)
                        .coerceAtLeast(200).toInt(),
                ).firstOrNull()
                if (resolved != null) break
            }
        }
        var systemPhaseRan = false
        if (resolved == null && remaining() >= 1_000) {
            systemPhaseRan = true
            // System resolver last, and never started
            // with <1 s left (v0.7.4): it has no timeout
            // knob, so a starved start only guarantees
            // blowing the caller's deadline for an
            // answer that arrives too late to use.
            resolved = try {
                InetAddress.getByName(host).hostAddress
                    ?.takeIf { ResolverRacer.isPublicIpv4(it) }
            } catch (_: Throwable) {
                null
            }
        }
        if (resolved == null && remaining() >= 1_500) {
            // AAAA last (v0.7.11): an IPv6-only host still
            // gets a country (providers answer for v6);
            // without this it was unknown forever.
            resolved = try {
                ResolverRacer.resolveAAAA(
                    host,
                    timeoutMs = minOf(6_000L, remaining()),
                ).firstOrNull()
            } catch (_: Throwable) {
                null
            }
        }
        // Negative host-cache only on a full-budget
        // failure where the SYSTEM phase actually ran
        // (v0.7.4, v0.7.5): when the racer/SOCKS
        // phases ate the budget and the system
        // fallback was skipped (<1 s left), the miss
        // proves nothing about the host — pinning it
        // dead for 10 min was wrong.
        if (resolved != null ||
            (startBudget >= 4_000 && systemPhaseRan)
        ) {
            context?.let { hostCacheWrite(it, host, resolved) }
        }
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
                ?.takeIf {
                    ResolverRacer.isPublicIpv4(it) ||
                        ResolverRacer.isPublicIpv6(it)
                }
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
            // Cached entries sanitized on read (v0.7.0):
            // no name-without-code leaves the cache.
            sanitize(IpInfo.fromJson(JSONObject(file.readText())))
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
        // A null code is incomplete (v0.7.1), however the
        // entry was flagged: sanitize already clears
        // complete/lookupAttempted on cache read, and
        // these guards keep a country-less entry from
        // ever being served as the full card or from
        // suppressing the refetch that could find one.
        if (cachedInfo != null && cachedInfo.complete &&
            cachedInfo.countryCode != null
        ) {
            return cachedInfo
        }
        if (cachedInfo != null && cachedInfo.lookupAttempted &&
            cachedInfo.countryCode != null &&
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
        )?.takeIf { it.optStringOrEmpty("status") == "success" }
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
        val org = cleanField(ipApi?.optStringOrEmpty("org"))
            ?: cleanField(ipApi?.optStringOrEmpty("isp"))
            ?: cleanField(ip2?.optStringOrEmpty("as"))
            ?: cleanField(
                ripe?.optJSONObject("data")?.optStringOrEmpty("holder"),
            )
        val asn = cleanField(ip2?.optStringOrEmpty("asn"))
            ?: ripe?.optJSONObject("data")?.optJSONArray("asns")
                ?.optStringOrEmpty(0)?.ifEmpty { null }
            ?: ipApi?.optStringOrEmpty("as")?.substringBefore(" ")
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
        val ip2Code = cleanCountryCode(ip2?.optStringOrEmpty("country_code"))
        val ipApiCode = cleanCountryCode(
            ipApi?.optStringOrEmpty("countryCode"),
        )
        val countryCode = ip2Code ?: ipApiCode
            ?: cachedInfo?.countryCode
        val countryName = when {
            ip2Code != null ->
                cleanField(ip2?.optStringOrEmpty("country_name"))
            ipApiCode != null ->
                cleanField(ipApi?.optStringOrEmpty("country"))
            else -> cachedInfo?.countryName
        }
        val region = when {
            ip2Code != null ->
                cleanField(ip2?.optStringOrEmpty("region_name"))
            ipApiCode != null ->
                cleanField(ipApi?.optStringOrEmpty("regionName"))
            else -> cachedInfo?.region
        }
        val city = when {
            ip2Code != null ->
                cleanField(ip2?.optStringOrEmpty("city_name"))
            ipApiCode != null ->
                cleanField(ipApi?.optStringOrEmpty("city"))
            else -> cachedInfo?.city
        }
        // Final result sanitized too (v0.7.0): providers
        // giving a name but no valid code (and no cached
        // code) must not persist/return name-without-code.
        val info = sanitize(IpInfo(
            ip = ip,
            countryCode = countryCode,
            countryName = countryName,
            region = region,
            city = city,
            asn = asn ?: cachedInfo?.asn,
            org = org ?: cachedInfo?.org,
            typeBadge = typeBadge,
            networkRange = ripe?.optJSONObject("data")
                ?.optStringOrEmpty("prefix")?.ifEmpty { null }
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
            // Complete only with a country code AND when
            // the flag source (ip-api) and the range
            // source (RIPEstat) both answered (v0.7.1:
            // null code = incomplete); otherwise the next
            // lookup refetches instead of caching a
            // partial card as full for 7 days.
            complete = countryCode != null && ipApi != null &&
                (ripe?.optJSONObject("data")
                    ?.optStringOrEmpty("prefix")?.isNotEmpty() == true ||
                    cachedInfo?.networkRange != null),
            lookupAttempted = true,
        ))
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
            // Offline DB-IP country first (v0.7.21): instant,
            // no rate limit; online providers only fill the
            // gaps (IPv6/ZZ) and risk/type on demand. This
            // is what makes grouping work at catalog scale.
            val offlineCode = OfflineGeoIp.countryCode(context, ip)
            if (offlineCode != null) {
                result[ip] = IpInfo(
                    ip = ip, countryCode = offlineCode,
                    countryName = null, region = null, city = null,
                    asn = null, org = null, typeBadge = "Unknown",
                    networkRange = null,
                    nativeLabel = "Likely Non-native",
                    riskScore = -1, isProxy = false,
                    isHosting = false,
                    fetchedAtMs = System.currentTimeMillis(),
                )
                continue
            }
            val cachedInfo = cached(context, ip)
            if (cachedInfo != null) {
                // No name/region/city without a code
                // (v0.6.9): a stale cached "Germany" with
                // no code grouped/shown as the unknown
                // country's name.
                result[ip] = if (cachedInfo.countryCode == null) {
                    cachedInfo.copy(
                        countryName = null, region = null,
                        city = null,
                    )
                } else {
                    cachedInfo
                }
            }
            // A cached entry without a country still needs the
            // providers — country is the grouping key (v0.6.4).
            if (cachedInfo?.countryCode == null) missing += ip
        }
        if (result.isNotEmpty()) onProgress(result.toMap())
        for ((chunkIndex, chunk) in missing.chunked(100).withIndex()) {
            // v0.7.20 audit: ip-api free batch allows
            // 15/min/IP; cap3000 needs ~24 chunks. Pace
            // chunks instead of 429-ing into fallback storm.
            if (chunkIndex > 0) {
                val paceMs = 4_300L
                if (System.currentTimeMillis() + paceMs >= deadlineMs) {
                    truncated = true
                    break
                }
                try { Thread.sleep(paceMs) } catch (_: InterruptedException) { break }
            }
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
                // Retry with backoff (v0.7.11): one 429/timeout
                // used to leave the whole 100-IP chunk country-
                // unknown until manual refresh.
                var text: String? = null
                for (attempt in 0..2) {
                    text = fetchText(
                        "http://ip-api.com/batch?fields=status,country," +
                            "countryCode,regionName,city,isp,org,as,mobile," +
                            "proxy,hosting,query",
                        postBody = body,
                        deadlineMs = deadlineMs,
                    )
                    if (text != null) break
                    val backoffMs = 1_500L * (attempt + 1)
                    if (System.currentTimeMillis() + backoffMs >=
                        deadlineMs
                    ) {
                        break
                    }
                    Thread.sleep(backoffMs)
                }
                if (text == null) continue
                val array = org.json.JSONArray(text)
                for (i in 0 until array.length()) {
                    val item = array.optJSONObject(i) ?: continue
                    if (item.optStringOrEmpty("status") != "success") continue
                    val ip = item.optStringOrEmpty("query")
                    if (ip.isEmpty()) continue
                    val hosting = item.optBoolean("hosting")
                    val mobile = item.optBoolean("mobile")
                    val proxyFlag = item.optBoolean("proxy")
                    val typeBadge = when {
                        hosting -> "Data Center"
                        mobile -> "Mobile"
                        else -> "Residential"
                    }
                    val org = cleanField(
                        item.optStringOrEmpty("org"),
                    ) ?: cleanField(
                        item.optStringOrEmpty("isp"),
                    )
                    val batchCode0 = cleanCountryCode(
                        item.optStringOrEmpty("countryCode"),
                    )
                    val batchInfo = IpInfo(
                        ip = ip,
                        countryCode = batchCode0,
                        // Name/region/city only WITH a code
                        // (v0.6.9): a nameless-code partial
                        // must not carry a country name.
                        countryName = batchCode0?.let {
                            cleanField(item.optStringOrEmpty("country"))
                        },
                        region = batchCode0?.let {
                            cleanField(item.optStringOrEmpty("regionName"))
                        },
                        city = batchCode0?.let {
                            cleanField(item.optStringOrEmpty("city"))
                        },
                        asn = cleanField(
                            item.optStringOrEmpty("as")
                                .substringBefore(" ")
                                .removePrefix("AS"),
                        ),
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
                            countryName = when {
                                countryChanged ->
                                    batchInfo.countryName
                                // No code anywhere: no name
                                // either (v0.6.9).
                                batchCode == null &&
                                    existing.countryCode == null ->
                                    null
                                else -> existing.countryName
                                    ?: batchInfo.countryName
                            },
                            region = when {
                                countryChanged -> batchInfo.region
                                batchCode == null &&
                                    existing.countryCode == null ->
                                    null
                                else -> existing.region
                                    ?: batchInfo.region
                            },
                            city = when {
                                countryChanged -> batchInfo.city
                                batchCode == null &&
                                    existing.countryCode == null ->
                                    null
                                else -> existing.city
                                    ?: batchInfo.city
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
        // Provider fallbacks for IPs ip-api missed (v0.6.4,
        // widened v0.7.11): ip2location keyless per-IP,
        // RIPEstat geoloc, ipwho.is, freeipapi — all keyless
        // HTTPS. Country-only partials keep risk honestly
        // unknown. Each provider only sees IPs still missing
        // a country, alive-first via [ips] order.
        fun missingAll(): List<String> = ips.distinct()
            .filter { result[it]?.countryCode == null }
        fun missingCapped(): List<String> =
            missingAll().take(MAX_FALLBACK_IPS)
        // Cap exceeded (v0.6.9): IPs past MAX_FALLBACK_IPS
        // were never offered to a fallback provider; if any
        // are still country-less at the end that is
        // truncation, not a provider failure.
        var fallbackCapExceeded = false
        val providerHits = mutableMapOf<String, Int>()
        val providers: List<Pair<String, (String) -> CountryHit?>> =
            listOf(
                "ip2location" to { ip ->
                    val json = getJson(
                        "https://api.ip2location.io/?ip=$ip",
                        deadlineMs = deadlineMs,
                    )
                    cleanCountryCode(
                        json?.optStringOrEmpty("country_code"),
                    )?.let { code ->
                        CountryHit(
                            code = code,
                            countryName = cleanField(
                                json?.optStringOrEmpty(
                                    "country_name",
                                ),
                            ),
                            city = cleanField(
                                json?.optStringOrEmpty("city_name"),
                            ),
                        )
                    }
                },
                "ripe-geoloc" to { ip ->
                    val json = getJson(
                        "https://stat.ripe.net/data/geoloc/data.json" +
                            "?resource=$ip&sourceapp=wallweb",
                        deadlineMs = deadlineMs,
                    )
                    // Real RIPEstat shape (v0.6.9):
                    // data.located_resources[0].locations[0]
                    // .country — the old data.locations path
                    // never existed, so this fallback never hit.
                    val resources = json?.optJSONObject("data")
                        ?.optJSONArray("located_resources")
                    var hit: CountryHit? = null
                    if (resources != null) {
                        outer@ for (r in 0 until resources.length()) {
                            val locations = resources
                                .optJSONObject(r)
                                ?.optJSONArray("locations")
                                ?: continue
                            for (i in 0 until locations.length()) {
                                val loc =
                                    locations.optJSONObject(i)
                                        ?: continue
                                val code = cleanCountryCode(
                                    loc.optStringOrEmpty("country"),
                                )
                                if (code != null) {
                                    // RIPE geoloc gives a CITY,
                                    // not a country name.
                                    hit = CountryHit(
                                        code = code,
                                        countryName = null,
                                        city = cleanField(
                                            loc.optStringOrEmpty(
                                                "city",
                                            ),
                                        ),
                                    )
                                    break@outer
                                }
                            }
                        }
                    }
                    hit
                },
                "ipwho" to { ip ->
                    val json = getJson(
                        "https://ipwho.is/$ip",
                        deadlineMs = deadlineMs,
                    )?.takeIf { it.optBoolean("success", true) }
                    cleanCountryCode(
                        json?.optStringOrEmpty("country_code"),
                    )?.let { code ->
                        CountryHit(
                            code = code,
                            countryName = cleanField(
                                json?.optStringOrEmpty("country"),
                            ),
                            city = cleanField(
                                json?.optStringOrEmpty("city"),
                            ),
                        )
                    }
                },
                "freeipapi" to { ip ->
                    val json = getJson(
                        "https://freeipapi.com/api/json/$ip",
                        deadlineMs = deadlineMs,
                    )
                    cleanCountryCode(
                        json?.optStringOrEmpty("countryCode"),
                    )?.let { code ->
                        CountryHit(
                            code = code,
                            countryName = cleanField(
                                json?.optStringOrEmpty("countryName"),
                            ),
                            city = cleanField(
                                json?.optStringOrEmpty("cityName"),
                            ),
                        )
                    }
                },
            )
        for ((providerName, provider) in providers) {
            val stillMissing = missingCapped()
            if (stillMissing.isEmpty()) break
            if (System.currentTimeMillis() >= deadlineMs) {
                truncated = true
                break
            }
            if (missingAll().size > MAX_FALLBACK_IPS) {
                fallbackCapExceeded = true
            }
            // Progressive publish (v0.7.14): phone log
            // showed every alive config grouped as
            // "Unknown country" for ~100 s because the
            // fallback merged only after ALL 288 per-IP
            // lookups finished. Merge+publish every
            // chunk of hits so country groups/chips
            // appear within seconds and fill in live.
            val found = parallelCountryLookup(
                stillMissing, deadlineMs, provider,
            ) { chunk ->
                mergeCountryFallback(context, result, chunk)
                onProgress(result.toMap())
            }
            providerHits[providerName] = found.size
            mergeCountryFallback(context, result, found)
            onProgress(result.toMap())
        }
        if (missingAll().isNotEmpty() &&
            System.currentTimeMillis() >= deadlineMs
        ) {
            truncated = true
        }
        DiagLog.log(
            "ip country providers",
            "hits=$providerHits missing=${missingAll().size}",
        )
        if (fallbackCapExceeded && missingAll().isNotEmpty()) {
            truncated = true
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

    // Raised 120 -> 400 (v0.7.11): the catalog caps at 400
    // configs, so every missing IP can be offered to the
    // fallback providers; the deadline still bounds time.
    private const val MAX_FALLBACK_IPS = 3200

    /** Parallel per-IP country lookup, bounded (24 workers).
     *  [onChunk] receives hits as they land (v0.7.14). */
    private fun parallelCountryLookup(
        ips: List<String>,
        deadlineMs: Long,
        lookup: (String) -> CountryHit?,
        onChunk: (Map<String, CountryHit>) -> Unit = {},
    ): Map<String, CountryHit> {
        val pool = java.util.concurrent.Executors
            .newFixedThreadPool(24)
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
                if (hit != null) {
                    out[ip] = hit
                    // v0.7.16: batch publishes (was per-IP:
                    // 282 full UI renders flooded the main
                    // thread and the Configs tab stayed on
                    // the Unknown snapshot on the phone).
                    if (out.size % 20 == 0) {
                        onChunk(out.toMap())
                    }
                }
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
                // City from the hit only (v0.6.9): the old
                // city belonged to no/unknown country.
                city = hit.city,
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

    private fun getJson(
        url: String,
        deadlineMs: Long = Long.MAX_VALUE,
    ): JSONObject? =
        fetchText(url, deadlineMs = deadlineMs)?.let {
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
    /**
     * [deadlineMs] is a hard wall-clock bound (v0.7.3):
     * batchLookup checked it only BETWEEN chunks /
     * providers, while one fetchText could run
     * resolveA (9 s) + up to 4 targets x connect+read
     * (5 s each) past it — and the parallel fallback
     * workers kept running after their future timed
     * out. Every phase below is capped by the
     * remaining budget; the single-lookup default
     * (MAX_VALUE) keeps the old per-phase caps.
     */
    private fun fetchText(
        url: String,
        postBody: String? = null,
        deadlineMs: Long = Long.MAX_VALUE,
    ): String? {
        if (deadlineMs - System.currentTimeMillis() < 300) {
            return null
        }
        val parsed = URL(url)
        val host = parsed.host
        if (parsed.protocol.equals("http", true)) {
            // ip-api.com free tier is HTTP-only, and connecting by IP
            // literal makes HttpURLConnection a cleartext-to-IP
            // request that Android's network security config blocks
            // outright — country/risk batch silently returned
            // nothing. A raw socket is not subject to the cleartext
            // policy, so speak HTTP/1.1 manually.
            return fetchHttpRaw(parsed, host, postBody, deadlineMs)
        }
        val ips = try {
            ResolverRacer.resolveA(
                host,
                timeoutMs = minOf(
                    9_000L,
                    // Half the remaining budget: resolution
                    // must leave time for the fetch itself.
                    ((deadlineMs - System.currentTimeMillis())
                        .coerceAtLeast(0)) / 2,
                ),
            )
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
            // No target starts with <300 ms left; each
            // target's phases split what remains.
            val remaining0 = deadlineMs - System.currentTimeMillis()
            if (remaining0 < 300) return null
            try {
                val targetUrl = URL(
                    parsed.protocol, target, parsed.port,
                    parsed.file.ifEmpty { "/" },
                )
                val conn = targetUrl.openConnection() as HttpURLConnection
                // Inactivity caps set before connect
                // (v0.7.4); the total deadline is the
                // HttpBody watchdog below (v0.7.6) —
                // halving the budget per phase failed
                // slow-but-in-budget connects and
                // fast-connect slow headers alike.
                val remaining1 = deadlineMs -
                    System.currentTimeMillis()
                if (remaining1 < 100) return null
                conn.connectTimeout = minOf(
                    TIMEOUT_MS.toLong(), remaining1,
                ).toInt()
                conn.readTimeout = minOf(
                    TIMEOUT_MS.toLong(), remaining1,
                ).toInt()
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
                }
                // Watchdog disconnect at the deadline
                // (v0.7.6) covers the POST write,
                // headers and body (no-op for the
                // MAX_VALUE single-lookup deadline,
                // where per-phase caps apply). A
                // trickling body cannot block past the
                // deadline, and an over-size body is
                // incomplete, not silently truncated
                // JSON. A cut body tries the next
                // target inside the same deadline.
                val text = HttpBody.withDeadline(
                    conn, deadlineMs,
                ) {
                    if (postBody != null) {
                        conn.outputStream.use {
                            it.write(postBody.toByteArray())
                        }
                    } else {
                        conn.connect()
                    }
                    if (conn.responseCode != 200) {
                        null
                    } else {
                        HttpBody.readText(
                            conn, deadlineMs, 1024 * 1024,
                        )
                    }
                }
                if (text != null) return text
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
        deadlineMs: Long = Long.MAX_VALUE,
    ): String? {
        val ips = try {
            ResolverRacer.resolveA(
                host,
                timeoutMs = minOf(
                    9_000L,
                    // Half the remaining budget: resolution
                    // must leave time for the fetch itself.
                    ((deadlineMs - System.currentTimeMillis())
                        .coerceAtLeast(0)) / 2,
                ),
            )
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
            if (deadlineMs - System.currentTimeMillis() < 300) {
                return null
            }
            val result = try {
                Socket().use { socket ->
                    // Connect cap + read gets the
                    // remainder (v0.7.4), old cap kept.
                    val remaining1 = deadlineMs -
                        System.currentTimeMillis()
                    if (remaining1 < 100) return@use null
                    socket.connect(
                        InetSocketAddress(target, port),
                        minOf(
                            TIMEOUT_MS.toLong(), remaining1,
                        ).toInt(),
                    )
                    val readRemaining = deadlineMs -
                        System.currentTimeMillis()
                    if (readRemaining < 100) return@use null
                    socket.soTimeout = minOf(
                        TIMEOUT_MS.toLong(), readRemaining,
                    ).toInt()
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
                        // Deadline per chunk (v0.7.3):
                        // soTimeout is inactivity only.
                        if (System.currentTimeMillis() >=
                            deadlineMs
                        ) {
                            return@use null
                        }
                        val read = input.read(buffer)
                        if (read < 0) break
                        raw.write(buffer, 0, read)
                        if (raw.size() > 1024 * 1024) break
                        val left = deadlineMs -
                            System.currentTimeMillis()
                        if (left < 100) return@use null
                        socket.soTimeout = minOf(
                            TIMEOUT_MS.toLong(), left,
                        ).toInt()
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
