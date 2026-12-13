package app.wallweb.vpn.configs

import android.content.Context
import app.wallweb.vpn.DiagLog
import app.wallweb.vpn.HttpBody
import app.wallweb.vpn.dns.ResolverRacer
import org.json.JSONObject
import java.io.File
import java.net.HttpURLConnection
import java.net.InetAddress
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
 *  - ipwho.is (HTTPS): country/region/city + connection
 *    ASN/org; hosting/proxy flags when its security
 *    object is present, else honestly Unknown.
 *    (v0.7.23: cleartext HTTP ip-api dropped — the
 *    queried IPs must not travel in plain text.)
 *  - Batch grouping: offline DB-IP first, then HTTPS
 *    ip2location / RIPEstat geoloc / ipwho.is /
 *    freeipapi per-IP fallbacks.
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
    /**
     * Which site the exact [riskScore] came from
     * ("proxycheck.io" | "ipquery.io"), null when
     * risk is unknown or the score predates source
     * recording. The score is that site's own number
     * verbatim, so the source is part of its meaning
     * and is shown/logged with it (audit).
     */
    val riskSource: String? = null,
    /**
     * When the exact [riskScore] was actually fetched
     * (0 = unknown/legacy). Separate from
     * [fetchedAtMs]: a transient refetch failure
     * preserves the last exact score, and that must
     * not age-launder it — expiry runs from here.
     */
    val riskFetchedAtMs: Long = 0L,
) {
    /**
     * Cleanliness percent (ipin.io-style headline):
     * 100 - riskScore. Null when risk is unknown — the UI
     * shows "?" then, never a fabricated percent. It is
     * an estimate from public signals (see riskScore),
     * labelled as such in the detail sheet.
     */
    val cleanlinessPercent: Int?
        get() = riskScore.takeIf { it >= 0 }
            ?.let { 100 - it }

    /**
     * riskScore -1 = unknown (flag source missing,
     * audit). A known score names its source site:
     * "Low Risk (proxycheck.io)".
     */
    val riskLabel: String
        get() {
            val base = when {
                riskScore < 0 -> "Unknown Risk"
                riskScore < 34 -> "Low Risk"
                riskScore <= 66 -> "Medium Risk"
                else -> "High Risk"
            }
            return if (riskScore >= 0 && riskSource != null) {
                "$base ($riskSource)"
            } else {
                base
            }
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
        .put("riskSource", riskSource ?: JSONObject.NULL)
        .put("riskFetchedAtMs", riskFetchedAtMs)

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
                .takeIf {
                    it.isNotEmpty() &&
                        !it.equals("null", true)
                } ?: "Unknown",
            riskScore = json.optInt("riskScore", -1)
                .coerceIn(-1, 100),
            isProxy = json.optBoolean("isProxy"),
            isHosting = json.optBoolean("isHosting"),
            fetchedAtMs = json.optLong("fetchedAtMs")
                .takeIf {
                    it > 0 &&
                        it <= System.currentTimeMillis() + 60_000
                } ?: 0L,
            // Entries cached before this field existed are partial.
            complete = json.optBoolean("complete", false),
            lookupAttempted = json.optBoolean("lookupAttempted", false),
            riskSource = json.optStringOrEmpty("riskSource")
                .ifEmpty { null },
            riskFetchedAtMs = json.optLong("riskFetchedAtMs")
                .takeIf {
                    it > 0 &&
                        it <= System.currentTimeMillis() + 60_000
                } ?: 0L,
        )
    }
}

object IpInfoLookup {

    private const val CACHE_DIR = "ipinfo-exact"
    private const val CACHE_TTL_MS = 7L * 24 * 60 * 60 * 1000
    private const val TIMEOUT_MS = 5_000
    // Unknown-risk attempt suppression: 15 min, not
    // 1 h — a rate-limited fill left every badge
    // unknown for an hour with no retry path.
    private const val INCOMPLETE_REUSE_MS = 15L * 60 * 1000

    /**
     * Manual refresh (v0.6.5): drop host->IP and ipinfo caches
     * too, not just the config list — stale country/risk data
     * must not survive an explicit refresh.
     */
    // In-memory LRU over the per-IP disk cache:
    // batchLookup read+parsed one file per distinct
    // IP (up to 1500) on every load, and fill/lookup
    // re-read them again. Bounded 512; TTL still
    // judged by fetchedAt in cached().
    private val memoryCache =
        object : LinkedHashMap<String, IpInfo>(
            128, 0.75f, true,
        ) {
            override fun removeEldestEntry(
                eldest: MutableMap.MutableEntry<String, IpInfo>,
            ): Boolean = size > 512
        }

    private fun memoryPut(info: IpInfo) {
        synchronized(memoryCache) { memoryCache[info.ip] = info }
    }

    fun clearCaches(context: Context) {
        // Host->IP only. The per-IP info/risk cache is
        // keyed by IP with its own 7-day TTL; wiping it
        // on every manual refresh destroyed known risk
        // scores and forced ~300 rate-limited refills,
        // which is why badges stayed unknown.
        try {
            File(context.filesDir, "hostip").listFiles()
                ?.forEach { it.delete() }
        } catch (_: Throwable) {
        }
        ResolverRacer.clearCache()
        DiagLog.log(
            "ip caches cleared",
            "hostip only; ipinfo risk cache kept (7d TTL)",
        )
    }

    /** Write via temp file + rename: no torn cache on kill. */
    private fun writeAtomic(file: File, text: String) {
        file.parentFile?.let {
            if (!it.exists()) it.mkdirs()
        }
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
        // Cap: provider fields retained in catalog +
        // disk cache; a junk 100 KB "org" must not ride.
        value?.trim()?.take(256)?.takeIf {
            it.isNotEmpty() && it != "-" &&
                !it.equals("null", ignoreCase = true)
        }

    private fun cleanCountryCode(value: String?): String? =
        cleanField(value)?.uppercase()
            ?.let { if (it == "UK") "GB" else it }
            ?.takeIf {
                it.length == 2 && it.all { c -> c.isLetter() } &&
                    it !in setOf("XX", "EU", "T1", "ZZ", "A1", "A2")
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
                ?: "Unknown",
        )
        // Pre-v0.7.62 risk scores were a 35-floor
        // fabrication; cached/catalog copies must not
        // keep showing them for 7 days. Drop to unknown
        // so the real-signal fill refetches.
        val riskCleaned = if (
            cleaned.fetchedAtMs in 1 until 1_797_167_007_445L &&
            cleaned.riskScore >= 0
        ) {
            cleaned.copy(
                riskScore = -1, riskSource = null,
                riskFetchedAtMs = 0L,
                nativeLabel = "Unknown",
                complete = false, lookupAttempted = false,
            )
        } else if (cleaned.riskScore < 0) {
            // No score = no source, no fetch time.
            cleaned.copy(
                riskSource = null, riskFetchedAtMs = 0L,
            )
        } else {
            // Known score: source must be one of the
            // two real sites (a restored/tampered entry
            // must not invent provenance), and expiry
            // runs from when the SCORE was fetched —
            // a preserved score kept through transient
            // failures (fetchedAtMs refreshed) still
            // expires on its own clock (audit). Legacy
            // entries without riskFetchedAtMs age from
            // fetchedAtMs.
            val riskAt = cleaned.riskFetchedAtMs
                .takeIf { it > 0 } ?: cleaned.fetchedAtMs
            val riskAge = System.currentTimeMillis() - riskAt
            if (riskAt <= 0 || riskAge > CACHE_TTL_MS) {
                cleaned.copy(
                    riskScore = -1, riskSource = null,
                    riskFetchedAtMs = 0L,
                )
            } else {
                // Exact-score provenance (v1.0.7 fake
                // check): blended flag-base scores from
                // v0.7.62-v1.0.3 (the repeated 15) carry
                // no source site; a number without its
                // site is not the site's number. Drop
                // to unknown so the fill refetches the
                // exact proxycheck/ipquery score.
                if (cleaned.riskSource == "proxycheck.io" ||
                    cleaned.riskSource == "ipquery.io"
                ) {
                    cleaned.copy(riskFetchedAtMs = riskAt)
                } else {
                    cleaned.copy(
                        riskScore = -1, riskSource = null,
                        riskFetchedAtMs = 0L,
                    )
                }
            }
        }
        return if (code == null) {
            riskCleaned.copy(
                countryCode = null, countryName = null,
                region = null, city = null,
                complete = false, lookupAttempted = false,
            )
        } else {
            riskCleaned.copy(
                countryCode = code,
                countryName = cleanField(info.countryName),
                region = cleanField(info.region),
                city = cleanField(info.city),
            )
        }
    }

    /**
     * Strict IP-literal validation for restored data
     * (v0.7.23): dotted-quad with strict octets, or a
     * parseable IPv6 literal. The literal string "null",
     * hostnames and malformed quads are rejected.
     */
    fun isValidIpLiteral(value: String): Boolean {
        val host = value.trim().trim('[', ']')
        if (host.isEmpty() ||
            host.equals("null", ignoreCase = true)
        ) {
            return false
        }
        if (host.contains(":")) {
            return parseIpv6(host) != null
        }
        val parts = host.split(".")
        return parts.size == 4 && parts.all { part ->
            part.length in 1..3 &&
                part.all { it.isDigit() } &&
                !(part.length > 1 && part[0] == '0') &&
                part.toInt() in 0..255
        }
    }

    /**
     * Sanitize an IpInfo restored from the disk catalog
     * (v0.7.23): full field cleaning, and an entry whose
     * ip does not match the row's server IP is dropped
     * (stale pairing must not group/rank the config).
     */
    fun sanitizeRestored(
        info: IpInfo,
        serverIp: String?,
    ): IpInfo? {
        if (!isValidIpLiteral(info.ip)) return null
        if (serverIp != null &&
            !info.ip.equals(serverIp, ignoreCase = true)
        ) {
            return null
        }
        return sanitize(info)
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
    /**
     * Preserve the last EXACT risk score across a
     * transient failure (audit): when [incoming]
     * carries no score (risk source down/rate-limited,
     * or answered flags without a score) but
     * [existing] has an unexpired exact score for the
     * same IP, the score + its source + its fetch
     * time travel onto [incoming] instead of the
     * badge collapsing to Unknown. Likewise an
     * incoming Unknown type/native (missing flags)
     * never erases a known classification. A fresh
     * exact score in [incoming] always wins; an
     * expired existing score is never preserved
     * (sanitize drops it).
     */
    fun preserveExactRisk(
        existing: IpInfo?,
        incoming: IpInfo,
    ): IpInfo {
        if (existing == null ||
            !existing.ip.equals(incoming.ip, ignoreCase = true)
        ) {
            return incoming
        }
        val cleanExisting = sanitize(existing)
        var out = incoming
        if (out.riskScore < 0 && cleanExisting.riskScore >= 0) {
            out = out.copy(
                riskScore = cleanExisting.riskScore,
                riskSource = cleanExisting.riskSource,
                riskFetchedAtMs = cleanExisting.riskFetchedAtMs,
            )
        }
        if (out.typeBadge == "Unknown" &&
            cleanExisting.typeBadge != "Unknown"
        ) {
            out = out.copy(
                typeBadge = cleanExisting.typeBadge,
                nativeLabel = cleanExisting.nativeLabel,
                isProxy = cleanExisting.isProxy,
                isHosting = cleanExisting.isHosting,
            )
        } else if (out.nativeLabel == "Unknown" &&
            cleanExisting.nativeLabel != "Unknown" &&
            out.typeBadge == cleanExisting.typeBadge
        ) {
            out = out.copy(
                nativeLabel = cleanExisting.nativeLabel,
            )
        }
        return out
    }

    fun mergeCountryFallback(
        existing: IpInfo?,
        info: IpInfo,
    ): IpInfo {
        // A lookup whose risk source transiently
        // failed must not wipe the exact score the
        // batch/catalog entry already had (audit).
        val clean = preserveExactRisk(existing, sanitize(info))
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
                    // Config-server names: encrypted only,
                    // never plain DNS (v0.7.31).
                    allowPlain = false,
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
        // v0.7.31: NO system-resolver fallback for config
        // servers — it leaks the name to the filtered local
        // resolver and accepts hijacked public answers.
        // Encrypted racer + tunnel SOCKS + AAAA only.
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
            (startBudget >= 4_000)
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
            if (!file.exists() || file.length() > 256) {
                return null
            }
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

    /**
     * Delete expired cache files (v0.7.23 M9): ipinfo /
     * hostip entries older than the TTL were only
     * ignored on read, never removed, so the dirs grew
     * forever. Call off the main thread.
     */
    fun pruneExpired(context: Context) {
        try {
            val now = System.currentTimeMillis()
            // Per-dir TTL (hostip entries expire in
            // 10 min/24 h, not 7 d) + count cap: one
            // file per host/IP grew unbounded between
            // prunes (batch = up to 1500 IPs + hosts).
            val dirs = listOf(
                "hostip" to 24L * 3600 * 1000,
                CACHE_DIR to CACHE_TTL_MS,
            )
            for ((dirName, ttlMs) in dirs) {
                val dir = File(context.filesDir, dirName)
                val files = dir.listFiles() ?: continue
                val alive = files.filter { file ->
                    if (now - file.lastModified() > ttlMs) {
                        try {
                            file.delete()
                        } catch (_: Throwable) {
                        }
                        false
                    } else {
                        true
                    }
                }
                if (alive.size > 3_000) {
                    alive.sortedBy { it.lastModified() }
                        .take(alive.size - 3_000)
                        .forEach { file ->
                            try {
                                file.delete()
                            } catch (_: Throwable) {
                            }
                        }
                }
            }
        } catch (_: Throwable) {
        }
    }

    fun cached(context: Context, ip: String): IpInfo? {
        synchronized(memoryCache) {
            memoryCache[ip]?.let { info ->
                val ageMs = System.currentTimeMillis() -
                    info.fetchedAtMs
                if (info.fetchedAtMs > 0 &&
                    ageMs in -60_000..CACHE_TTL_MS
                ) {
                    return info
                }
                memoryCache.remove(ip)
            }
        }
        val file = cacheFile(context, ip)
        if (!file.exists() || file.length() > 65_536) {
            return null
        }
        if (System.currentTimeMillis() - file.lastModified() > CACHE_TTL_MS) {
            return null
        }
        return try {
            // Cached entries sanitized on read (v0.7.0):
            // no name-without-code leaves the cache.
            val info = sanitize(
                IpInfo.fromJson(JSONObject(file.readText())),
            )
            // TTL runs from fetchedAt, not file mtime:
            // merges rewrote the file with an old
            // fetchedAt and refreshed the mtime, so a
            // stale risk/country could renew itself for
            // another 7 days on every merge.
            val ageMs = System.currentTimeMillis() -
                info.fetchedAtMs
            if (info.fetchedAtMs <= 0 ||
                ageMs !in -60_000..CACHE_TTL_MS
            ) {
                null
            } else {
                memoryPut(info)
                info
            }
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
        // HTTPS only (v0.7.23): cleartext ip-api dropped.
        val ipApi = getJson("https://ipwho.is/$ip")
            ?.takeIf { it.optBoolean("success", true) }
        if (ip2 == null && ripe == null && ipApi == null) {
            DiagLog.log("ip info lookup failed", "ip=$ip")
            return cachedInfo
        }
        // Real risk signals (v0.7.62, live-verified):
        // ipquery.io flags+score primary, proxycheck.io
        // v2 real 0-100 risk as enrichment. The old
        // sources were fake differentiation: ipwho
        // security is absent keyless, ip2location/
        // freeipapi is_proxy=false even for Mullvad and
        // Tor exits, and a maxOf(35,...) floor made
        // nearly every config risk=35.
        val signals = fetchRiskSignals(
            context, ip, Long.MAX_VALUE,
            allowProxycheck = true,
        )
        // Complete only when classification flags are
        // all present, or an exact score arrived WITH
        // a known type; a score-only partial answer
        // (type Unknown) is not the full card and must
        // not suppress classification refetch for 7 d.
        val flagsKnown = signals != null &&
            (signals.flagsKnown ||
                (estimateRisk(signals) >= 0 &&
                    typeBadgeOf(signals) != "Unknown"))
        val hosting = signals?.isDatacenter == true
        val proxyFlag = signals?.isProxy == true ||
            signals?.isVpn == true || signals?.isTor == true
        val typeBadge = signals?.let { typeBadgeOf(it) }
            ?: "Unknown"
        val org = cleanField(
            ipApi?.optJSONObject("connection")
                ?.optStringOrEmpty("org"),
        ) ?: cleanField(
            ipApi?.optJSONObject("connection")
                ?.optStringOrEmpty("isp"),
        )
            ?: cleanField(ip2?.optStringOrEmpty("as"))
            ?: cleanField(signals?.org)
            ?: cleanField(
                ripe?.optJSONObject("data")?.optStringOrEmpty("holder"),
            )
        val asn = cleanField(ip2?.optStringOrEmpty("asn"))
            ?: ripe?.optJSONObject("data")?.optJSONArray("asns")
                ?.optStringOrEmpty(0)?.ifEmpty { null }
            ?: ipApi?.optJSONObject("connection")
                ?.optLong("asn")?.takeIf { it > 0 }
                ?.toString()
            ?: cleanField(signals?.asn)
                ?.removePrefix("AS")?.removePrefix("as")
        val isProxy = proxyFlag
        // Native only from complete flags (audit):
        // missing flags are Unknown, never residential/
        // native by default. See nativeLabelOf.
        val nativeLabel = signals?.let {
            nativeLabelOf(it, typeBadge)
        } ?: "Unknown"
        // Name/region/city come from the SAME provider as
        // the code (v0.6.8): per-field fallback mixed an
        // ip2location NL code with an ip-api "Germany" name
        // (and vice versa). A provider that gave the code
        // but no name/region/city leaves them null; cached
        // fields travel only with the cached code, when
        // neither provider gave one.
        val ip2Code = cleanCountryCode(ip2?.optStringOrEmpty("country_code"))
        val ipApiCode = cleanCountryCode(
            ipApi?.optStringOrEmpty("country_code"),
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
                cleanField(ipApi?.optStringOrEmpty("region"))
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
        // Transient risk-source failure (signals null,
        // or flags without a score) preserves the last
        // exact score + source + classification from
        // cache instead of collapsing to Unknown
        // (audit); preserveExactRisk also refuses an
        // expired score. flagsKnown now means complete
        // flags or an exact score, not merely "some
        // answer arrived".
        val exactScore = signals?.let { estimateRisk(it) } ?: -1
        val info = preserveExactRisk(cachedInfo, sanitize(IpInfo(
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
            // No complete flag source: native is
            // Unknown, never "Likely Native" by
            // default (audit).
            nativeLabel = nativeLabel,
            riskScore = exactScore,
            isProxy = isProxy,
            isHosting = hosting,
            fetchedAtMs = System.currentTimeMillis(),
            riskSource = if (exactScore >= 0) {
                signals?.scoreSource
            } else {
                null
            },
            riskFetchedAtMs = if (exactScore >= 0) {
                System.currentTimeMillis()
            } else {
                0L
            },
            // Complete only with a country code AND when
            // the flag source (ip-api) and the range
            // source (RIPEstat) both answered (v0.7.1:
            // null code = incomplete); otherwise the next
            // lookup refetches instead of caching a
            // partial card as full for 7 days.
            complete = countryCode != null &&
                flagsKnown &&
                (ripe?.optJSONObject("data")
                    ?.optStringOrEmpty("prefix")?.isNotEmpty() == true ||
                    cachedInfo?.networkRange != null),
            lookupAttempted = true,
        )))
        try {
            writeAtomic(cacheFile(context, ip), info.toJson().toString())
            memoryPut(info)
        } catch (_: Throwable) {
        }
        DiagLog.log(
            "ip info",
            "ip=$ip country=${info.countryCode} type=${info.typeBadge} " +
                "risk=${info.riskScore} source=${info.riskSource} " +
                "range=${info.networkRange}",
        )
        return info
    }

    /** Real per-IP risk signals (v0.7.62). */
    data class RiskSignals(
        val isVpn: Boolean,
        val isProxy: Boolean,
        val isTor: Boolean,
        val isDatacenter: Boolean,
        val isMobile: Boolean,
        /** ipquery.io risk_score 0-100, compressed. */
        val ipqueryScore: Int?,
        /** proxycheck.io v2 risk 0-100, when enriched. */
        val proxycheckRisk: Int?,
        val org: String?,
        val asn: String?,
        val countryCode: String?,
        /**
         * True only when ipquery actually SENT every
         * classification flag (is_vpn/is_proxy/is_tor/
         * is_datacenter/is_mobile) as a boolean.
         * Missing flags used to read as false via
         * optBoolean, fabricating "Likely Residential"
         * + "Likely Native" from no data (audit):
         * negative conclusions require [flagsKnown];
         * a positive flag still counts on its own.
         */
        val flagsKnown: Boolean = false,
        /** proxycheck.io "type" verbatim, when present. */
        val proxycheckType: String? = null,
    ) {
        /** Site whose exact score [estimateRisk] shows. */
        val scoreSource: String?
            get() = when {
                proxycheckRisk != null -> "proxycheck.io"
                ipqueryScore != null -> "ipquery.io"
                else -> null
            }
    }

    /**
     * EXACT site score (v1.0.4, Farham order): the
     * number shown is the source site's own number,
     * verbatim — proxycheck.io risk when enriched,
     * else ipquery.io risk_score. No flag base, no
     * blending, no floor: the old estimate made nearly
     * every datacenter config read exactly 15, which
     * looked (and was) invented. -1 = neither site
     * gave a score; risk stays honestly unknown.
     */
    fun estimateRisk(s: RiskSignals): Int =
        s.proxycheckRisk ?: s.ipqueryScore ?: -1

    fun typeBadgeOf(s: RiskSignals): String = when {
        // Positive flags are real even when other
        // flags are missing.
        s.isTor -> "Tor"
        s.isVpn -> "VPN"
        s.isProxy -> "Proxy"
        s.isDatacenter -> "Data Center"
        s.isMobile -> "Mobile"
        // Residential is a NEGATIVE conclusion (not
        // vpn/proxy/tor/datacenter): only from
        // complete flags, or proxycheck explicitly
        // typing it Residential. Missing flags =
        // Unknown, never residential by default.
        s.flagsKnown -> "Likely Residential"
        s.proxycheckType.equals("Residential", true) ->
            "Likely Residential"
        else -> "Unknown"
    }

    /**
     * Native label from [s] + its [badge]: "Likely
     * Native" only when every flag is known and the
     * type is residential/mobile (ipin.io rule).
     * A positive VPN/Proxy/Tor/Data-Center badge is
     * honestly non-native; anything partial (mobile
     * or residential-typed with vpn/proxy flags
     * missing) stays Unknown.
     */
    fun nativeLabelOf(s: RiskSignals, badge: String): String =
        when {
            s.flagsKnown &&
                (badge == "Likely Residential" ||
                    badge == "Mobile") -> "Likely Native"
            badge == "VPN" || badge == "Proxy" ||
                badge == "Tor" || badge == "Data Center" ->
                "Likely Non-native"
            s.flagsKnown -> "Likely Non-native"
            else -> "Unknown"
        }

    private val proxycheckLock = Any()

    /**
     * proxycheck.io v2 keyless quota is 100/day per
     * querying IP (CGNAT may already have spent it).
     * Local budget 80/day, persisted; denied = spent
     * until next UTC day. Never retry-loop.
     */
    private fun proxycheckBudgetTake(context: Context): Boolean {
        synchronized(proxycheckLock) {
            return try {
                val file = File(
                    context.filesDir, "proxycheck-budget.txt",
                )
                val today = java.time.LocalDate.now(
                    java.time.ZoneOffset.UTC,
                ).toString()
                var count = 0
                if (file.exists() && file.length() < 256) {
                    val parts = file.readText().trim().split("|")
                    if (parts.size == 2 && parts[0] == today) {
                        count = parts[1].toIntOrNull() ?: 0
                    }
                }
                if (count >= 80) return false
                writeAtomic(file, "$today|${count + 1}")
                true
            } catch (_: Throwable) {
                false
            }
        }
    }

    private fun proxycheckMarkSpent(context: Context) {
        synchronized(proxycheckLock) {
            try {
                val today = java.time.LocalDate.now(
                    java.time.ZoneOffset.UTC,
                ).toString()
                writeAtomic(
                    File(context.filesDir, "proxycheck-budget.txt"),
                    "$today|999",
                )
            } catch (_: Throwable) {
            }
        }
    }

    /**
     * ipquery.io (flags + score, keyless HTTPS) always;
     * proxycheck.io v2 enrichment when [allowProxycheck]
     * and the daily budget allows. Null = neither
     * answered; risk stays honestly unknown.
     */
    fun fetchRiskSignals(
        context: Context,
        ip: String,
        deadlineMs: Long,
        allowProxycheck: Boolean,
    ): RiskSignals? {
        val iq = getJson(
            "https://api.ipquery.io/$ip",
            deadlineMs = deadlineMs,
        )
        val risk = iq?.optJSONObject("risk")
        var pcRisk: Int? = null
        var pcType: String? = null
        if (allowProxycheck &&
            deadlineMs - System.currentTimeMillis() > 800 &&
            proxycheckBudgetTake(context)
        ) {
            val pc = getJson(
                "https://proxycheck.io/v2/$ip" +
                    "?vpn=1&risk=1&asn=1",
                deadlineMs = deadlineMs,
            )
            val status = pc?.optStringOrEmpty("status")
            if (status == "denied" || status == "error") {
                proxycheckMarkSpent(context)
            } else {
                val entry = pc?.optJSONObject(ip)
                if (entry != null) {
                    // Score only when actually numeric:
                    // a present-but-junk "risk" must not
                    // read as an exact 0/-1 score.
                    pcRisk = (entry.opt("risk") as? Number)
                        ?.toInt()?.takeIf { it in 0..100 }
                    pcType = cleanField(
                        entry.optStringOrEmpty("type"),
                    )
                }
            }
        }
        if (risk == null && pcRisk == null &&
            pcType == null
        ) {
            return null
        }
        val isp = iq?.optJSONObject("isp")
        val loc = iq?.optJSONObject("location")
        // A flag counts only when ipquery sent it as a
        // boolean; absent/non-boolean = unknown, and
        // flagsKnown requires every flag present
        // (audit: optBoolean defaults fabricated
        // residential/native from missing data).
        fun flag(key: String): Boolean? =
            risk?.opt(key) as? Boolean
        val flagsKnown = listOf(
            "is_vpn", "is_proxy", "is_tor",
            "is_datacenter", "is_mobile",
        ).all { flag(it) != null }
        return RiskSignals(
            isVpn = flag("is_vpn") == true ||
                pcType.equals("VPN", true),
            isProxy = flag("is_proxy") == true ||
                pcType.equals("PROXY", true) ||
                pcType.equals("SOCKS", true),
            isTor = flag("is_tor") == true ||
                pcType.equals("TOR", true),
            isDatacenter = flag("is_datacenter") == true,
            isMobile = flag("is_mobile") == true,
            ipqueryScore = (risk?.opt("risk_score") as? Number)
                ?.toInt()?.takeIf { it in 0..100 },
            proxycheckRisk = pcRisk,
            org = cleanField(isp?.optStringOrEmpty("org")),
            asn = cleanField(isp?.optStringOrEmpty("asn")),
            countryCode = cleanCountryCode(
                loc?.optStringOrEmpty("country_code"),
            ),
            flagsKnown = flagsKnown,
            proxycheckType = pcType,
        )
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
     * Batch country lookup for grouping (offline DB-IP +
     * cache + HTTPS providers). Returns ip -> partial IpInfo (no network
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
        // Distinct once: missingAll()/logs re-distincted
        // the input on every provider pass.
        val distinctIps = ips.distinct()
        for (ip in distinctIps) {
            // Offline DB-IP country first (v0.7.21): instant,
            // no rate limit; online providers only fill the
            // gaps (IPv6/ZZ) and risk/type on demand. This
            // is what makes grouping work at catalog scale.
            val offlineCode = OfflineGeoIp.countryCode(context, ip)
            if (offlineCode != null) {
                // Merge the cached rich entry (v0.7.23):
                // the offline branch used to discard
                // cached org/risk/type/range and fabricate
                // "Likely Non-native" with no flag source.
                val cachedRich = cached(context, ip)
                result[ip] = if (cachedRich != null) {
                    val sameCountry = offlineCode.equals(
                        cachedRich.countryCode,
                        ignoreCase = true,
                    )
                    cachedRich.copy(
                        countryCode = offlineCode,
                        countryName = if (sameCountry) {
                            cachedRich.countryName
                        } else {
                            null
                        },
                        region = if (sameCountry) {
                            cachedRich.region
                        } else {
                            null
                        },
                        city = if (sameCountry) {
                            cachedRich.city
                        } else {
                            null
                        },
                    )
                } else {
                    IpInfo(
                        ip = ip, countryCode = offlineCode,
                        countryName = null, region = null,
                        city = null, asn = null, org = null,
                        typeBadge = "Unknown",
                        networkRange = null,
                        nativeLabel = "Unknown",
                        riskScore = -1, isProxy = false,
                        isHosting = false,
                        fetchedAtMs = System.currentTimeMillis(),
                    )
                }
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
        }
        if (result.isNotEmpty()) onProgress(result.toMap())
        // v0.7.23: the cleartext ip-api /batch stage is
        // gone (queried IPs in plain HTTP). IPs the
        // offline DB and cache missed go straight to the
        // HTTPS provider fallbacks below; risk/type stay
        // honestly Unknown without a flag source.
        // Provider fallbacks for IPs offline/cache missed (v0.6.4,
        // widened v0.7.11): ip2location keyless per-IP,
        // RIPEstat geoloc, ipwho.is, freeipapi — all keyless
        // HTTPS. Country-only partials keep risk honestly
        // unknown. Each provider only sees IPs still missing
        // a country, alive-first via [ips] order.
        fun missingAll(): List<String> = distinctIps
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
                        "https://free.freeipapi.com/api/v1/json/$ip",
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
                "country.is" to { ip ->
                    val json = getJson(
                        "https://api.country.is/$ip",
                        deadlineMs = deadlineMs,
                    )
                    cleanCountryCode(
                        json?.optStringOrEmpty("country"),
                    )?.let { code ->
                        CountryHit(code, null, null)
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
            // Delta progress: chunk = only new hits.
            // Cumulative maps re-merged + re-wrote every
            // earlier IP's cache file on every chunk
            // (O(n^2/20) file writes) and re-published
            // the whole catalog each time.
            val mergedKeys = mutableSetOf<String>()
            val found = parallelCountryLookup(
                stillMissing, deadlineMs, provider,
            ) { chunk ->
                mergedKeys += chunk.keys
                val delta = mergeCountryFallback(
                    context, result, chunk,
                )
                if (delta.isNotEmpty()) onProgress(delta)
            }
            providerHits[providerName] = found.size
            val remainder = found.filterKeys {
                it !in mergedKeys
            }
            if (remainder.isNotEmpty()) {
                val delta = mergeCountryFallback(
                    context, result, remainder,
                )
                if (delta.isNotEmpty()) onProgress(delta)
            }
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
            "ips=${distinctIps.size} resolved=${result.size} " +
                "country=$withCountry " +
                "unknown=${distinctIps.size - withCountry} " +
                "truncated=$truncated",
        )
        return BatchLookupResult(result, truncated)
    }

    /**
     * Fill risk/cleanliness for catalog rows whose batch
     * entry has no flag source (offline-country rows carry
     * riskScore=-1, so every row badge read "unknown").
     * One ipwho.is call per distinct IP — its security
     * object is the same flag source [lookup] uses — for
     * the CAPPED catalog only (caller passes kept rows),
     * parallel and deadline-bounded, progressive via
     * [onProgress]. Results merge into the existing entry
     * (batch country stays authoritative) and persist in
     * the 7-day per-IP cache; the caller also persists
     * them in the catalog file. Row rendering never
     * touches the network: it reads the cached percent.
     * A missing security object stays honestly unknown
     * (attempt remembered for 1 h, like [lookup]).
     * Returns ip -> merged info for every filled/attempted
     * IP. Blocking — IO dispatcher.
     */
    fun fillRiskBatch(
        context: Context,
        infos: Map<String, IpInfo?>,
        deadlineMs: Long,
        onProgress: (Map<String, IpInfo>) -> Unit = {},
    ): Map<String, IpInfo> {
        val now = System.currentTimeMillis()
        val targets = infos.filter { (_, info) ->
            info == null ||
                // Known risk expires too: a catalog
                // restored from disk months later carried
                // its cleanliness percent forever, since
                // only unknown risk was ever refilled.
                // Expiry runs from when the SCORE was
                // fetched (riskFetchedAtMs), so preserving
                // it through transient failures cannot
                // age-launder it (audit).
                (info.riskScore >= 0 &&
                    now - (info.riskFetchedAtMs
                        .takeIf { it > 0 }
                        ?: info.fetchedAtMs) !in
                    -60_000..CACHE_TTL_MS) ||
                (info.riskScore < 0 &&
                    !(info.lookupAttempted &&
                        now - info.fetchedAtMs in
                        0..INCOMPLETE_REUSE_MS))
        }.keys.toList()
        if (targets.isEmpty()) return emptyMap()
        // 12 workers (v0.7.63): 6 left most badges
        // unknown inside connect/tab deadlines (log:
        // targets=227 filled=0; background round only
        // 25 filled). ipquery is one small HTTPS GET;
        // the burst-sensitive proxycheck call is capped
        // to the head below + its daily budget.
        val pool = java.util.concurrent.Executors
            .newFixedThreadPool(12)
        val out = mutableMapOf<String, IpInfo>()
        val pending = mutableMapOf<String, IpInfo>()
        try {
            val futures = targets.mapIndexed { index, ip ->
                ip to pool.submit(
                    java.util.concurrent.Callable {
                        fillRiskOne(
                            context, ip, infos[ip], deadlineMs,
                            // proxycheck enrichment for the
                            // head of the pool only (daily
                            // budget inside fetchRiskSignals).
                            allowProxycheck = index < 16,
                        )
                    },
                )
            }
            for ((ip, future) in futures) {
                val remaining = deadlineMs -
                    System.currentTimeMillis()
                val info = try {
                    if (future.isDone) {
                        future.get()
                    } else if (remaining > 0) {
                        future.get(
                            minOf(12_000L, remaining),
                            java.util.concurrent.TimeUnit.MILLISECONDS,
                        )
                    } else {
                        null
                    }
                } catch (_: Throwable) {
                    null
                }
                if (info != null) {
                    out[ip] = info
                    pending[ip] = info
                    // Delta chunk (see batchLookup).
                    if (pending.size >= 20) {
                        onProgress(pending.toMap())
                        pending.clear()
                    }
                }
            }
        } finally {
            pool.shutdownNow()
        }
        if (pending.isNotEmpty()) onProgress(pending.toMap())
        DiagLog.log(
            "ip risk fill",
            "targets=${targets.size} filled=" +
                "${out.values.count { it.riskScore >= 0 }} " +
                "unknown=${out.values.count { it.riskScore < 0 }}",
        )
        return out
    }

    /** One risk fill; null = nothing learned, keep old. */
    private fun fillRiskOne(
        context: Context, ip: String, existing: IpInfo?,
        deadlineMs: Long,
        allowProxycheck: Boolean = false,
    ): IpInfo? {
        val signals = fetchRiskSignals(
            context, ip, deadlineMs, allowProxycheck,
        )
        if (signals == null) {
            // Transient failure: preserve the last exact
            // score + source + classification (audit).
            // sanitize drops the score only once it is
            // expired on its own riskFetchedAtMs clock.
            // fetchedAtMs refreshes ONLY as the 15-min
            // attempt marker for unknown risk; with a
            // preserved exact score it stays put, so
            // repeated failures cannot age-launder the
            // entry (and a fresh exact score is not a
            // fill target again until it expires).
            val cleanExisting = existing?.let { sanitize(it) }
                ?: return null
            val attempted = cleanExisting.copy(
                lookupAttempted = true,
                fetchedAtMs = if (cleanExisting.riskScore >= 0) {
                    cleanExisting.fetchedAtMs
                } else {
                    System.currentTimeMillis()
                },
            )
            try {
                writeAtomic(
                    cacheFile(context, ip),
                    attempted.toJson().toString(),
                )
                memoryPut(attempted)
            } catch (_: Throwable) {
            }
            return attempted
        }
        val badge = typeBadgeOf(signals)
        val isProxy = signals.isProxy || signals.isVpn ||
            signals.isTor
        // Flags without a score (or partial flags)
        // preserve the last exact score/classification
        // via preserveExactRisk; missing flags stay
        // Unknown, never residential/native (audit).
        val exactScore = estimateRisk(signals)
        val info = preserveExactRisk(existing, sanitize(IpInfo(
            ip = ip,
            // Batch/offline country stays authoritative;
            // ipquery only fills a missing code.
            countryCode = existing?.countryCode
                ?: signals.countryCode,
            countryName = existing?.countryName,
            region = existing?.region,
            city = existing?.city,
            asn = existing?.asn
                ?: cleanField(signals.asn)
                    ?.removePrefix("AS")?.removePrefix("as"),
            org = existing?.org ?: signals.org,
            typeBadge = badge,
            networkRange = existing?.networkRange,
            nativeLabel = nativeLabelOf(signals, badge),
            riskScore = exactScore,
            isProxy = isProxy,
            isHosting = signals.isDatacenter,
            fetchedAtMs = System.currentTimeMillis(),
            complete = existing?.complete ?: false,
            lookupAttempted = true,
            riskSource = if (exactScore >= 0) {
                signals.scoreSource
            } else {
                null
            },
            riskFetchedAtMs = if (exactScore >= 0) {
                System.currentTimeMillis()
            } else {
                0L
            },
        )))
        try {
            writeAtomic(cacheFile(context, ip), info.toJson().toString())
            memoryPut(info)
        } catch (_: Throwable) {
        }
        return info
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
            val pending = mutableMapOf<String, CountryHit>()
            for ((ip, future) in futures) {
                val hit = try {
                    // isDone first (v0.7.23).
                    if (future.isDone) {
                        future.get()
                    } else {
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
                    }
                } catch (_: Throwable) {
                    null
                }
                if (hit != null) {
                    out[ip] = hit
                    pending[ip] = hit
                    // v0.7.16: batch publishes (was per-IP).
                    // Delta chunk only (see batchLookup).
                    if (pending.size >= 20) {
                        onChunk(pending.toMap())
                        pending.clear()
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
    ): Map<String, IpInfo> {
        val delta = mutableMapOf<String, IpInfo>()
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
            if (existing == info) continue
            result[ip] = info
            delta[ip] = info
            try {
                writeAtomic(
                    cacheFile(context, ip),
                    info.toJson().toString(),
                )
                memoryPut(info)
            } catch (_: Throwable) {
            }
        }
        return delta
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
        if (!parsed.protocol.equals("https", true)) {
            // HTTPS only (v0.7.23): no cleartext fetch
            // path remains for IP lookups.
            return null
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
        val targets = (ips.take(3) + host).distinct()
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
                            conn, deadlineMs, 512 * 1024,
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

}
