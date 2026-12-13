package app.wallweb.vpn.configs

import android.util.Base64
import org.json.JSONArray
import org.json.JSONObject
import java.io.ByteArrayOutputStream

/**
 * JSON-null-safe string read (v0.7.6): org.json
 * optString coerces a present JSON null to the literal
 * string "null" (and optString(name, fallback) does
 * NOT use the fallback for it), so a vmess link or a
 * provider/cache field carrying `"sni": null` parsed
 * as sni="null", host="null", cipher="null"… Absent
 * and JSON-null both read as ""; a real string "null"
 * is kept as-is. Numbers/booleans still coerce via
 * optString (vmess port/aid as numbers).
 */
internal fun JSONObject.optStringOrEmpty(name: String): String =
    if (isNull(name)) "" else optString(name)

internal fun JSONArray.optStringOrEmpty(index: Int): String =
    if (isNull(index)) "" else optString(index)

/**
 * One public V2Ray config link (Farham's explicit order 2026-12-12:
 * «یه بخش اضافه کن واسه کانفیگ v2ray که از سایت‌های مختلف بگیره»).
 * This section is the ONE exception to the free-methods-only rule;
 * configs are fetched live from public sources, never bundled.
 */
data class V2RayConfig(
    val link: String,
    val protocol: String, // vless | vmess | trojan | ss | hysteria2
    val name: String,
    val server: String,
    val port: Int,
    /** Source label shown honestly in UI (repo/site name). */
    val source: String,
    // Parsed fields for Xray outbound building.
    val uuid: String = "",
    val password: String = "",
    val method: String = "", // ss cipher / vmess security
    val alterId: Int = 0,
    val network: String = "tcp", // tcp|ws|grpc|httpupgrade|xhttp|kcp|hysteria (+removed quic/http/h2)
    val security: String = "none", // none|tls|reality (xtls normalized to tls)
    val sni: String = "",
    val host: String = "",
    val path: String = "",
    val serviceName: String = "",
    val flow: String = "",
    val fingerprint: String = "",
    val publicKey: String = "",
    val shortId: String = "",
    val spiderX: String = "",
    val headerType: String = "",
    val alpn: String = "",
    val allowInsecure: Boolean = false,
    /** VLESS PQ encryption string (mlkem768x25519plus.…), "" = none. */
    val encryption: String = "",
    /** pcs= pinnedPeerCertSha256 (hex, colons allowed). */
    val pinnedPeerCertSha256: String = "",
    /** vcn= verifyPeerCertByName. */
    val verifyPeerCertByName: String = "",
    /** xhttp mode= (auto|packet-up|stream-up|stream-one), "" = default. */
    val xhttpMode: String = "",
    val grpcAuthority: String = "",
    val grpcMultiMode: Boolean = false,
    /** packetEncoding= (none|xudp|packet); share-link only, see builder. */
    val packetEncoding: String = "",
    /**
     * ss plugin= that could NOT be mapped to a native
     * transport (v2ray-plugin websocket and simple-obfs
     * http are mapped at parse time and clear this);
     * anything left here is unsupported, never dropped.
     */
    val plugin: String = "",
    /** Outline ss prefix= salt disguise; Xray has no such
     *  field (wrong-type probe loads = silently ignored),
     *  so a non-empty prefix is explicit unsupported. */
    val ssPrefix: String = "",
    /** ss uot= UDP-over-TCP; no Xray JSON field (same
     *  wrong-type probe), explicit unsupported when set. */
    val ssUot: Boolean = false,
    /** v2ray-plugin mux=N mapped to outbound mux, 0 = off. */
    val muxConcurrency: Int = 0,
    /**
     * pqv= REALITY ML-DSA-65 verify key, normalized to
     * unpadded base64url (1952 bytes); emitted as
     * realitySettings.mldsa65Verify. Malformed = explicit
     * unsupported (core refuses the whole config).
     */
    val mldsa65Verify: String = "",
    /**
     * xhttp extra= canonical JSON of whitelisted scalar
     * fields only; downloadSettings (a second endpoint
     * that would bypass country/IP checks) and unknown
     * keys become unsupportedHint, never dropped.
     */
    val xhttpExtra: String = "",
    /** kcp seed=. */
    val seed: String = "",
    /** hysteria2 obfs= type ("" = none; salamander and
     *  gecko supported — gecko is the salamander mask
     *  plus packetSize in Xray finalmask). */
    val obfsType: String = "",
    /** hysteria2 obfs-password= (or fm= salamander password). */
    val obfsPassword: String = "",
    /**
     * hysteria2 port-hopping spec (mport=/ports= or a hopping
     * authority port): comma list of ports/ranges, e.g.
     * "20000-30000" or "443,8443"; "" = single [port].
     */
    val portHopping: String = "",
    /** gecko packet-size bounds, 0 = default (512/1200). */
    val obfsMinPacketSize: Int = 0,
    val obfsMaxPacketSize: Int = 0,
    /** udphop interval seconds or range ("10-15"), "" = core default. */
    val hopInterval: String = "",
    /** hy2 upmbps=/downmbps= brutal bandwidth, 0 = unset. */
    val brutalUpMbps: Int = 0,
    val brutalDownMbps: Int = 0,
    /** hy2 fm quicParams congestion (brutal/bbr/…), "" = default. */
    val hy2Congestion: String = "",
    /**
     * Parser-recorded unsupported shape (unknown fm= mask,
     * malformed port spec…) that has no dedicated field;
     * surfaced verbatim by [unsupportedReason].
     */
    val unsupportedHint: String = "",
    /** cs= TLS cipherSuites verbatim (sanitized), "" = core default. */
    val cipherSuites: String = "",
    /** ech= ECH config list / query form verbatim (sanitized). */
    val echConfigList: String = "",
    /**
     * fm= TCP finalmask, canonical JSON array of validated
     * fragment masks only (Narcic lesson, v1.0.7); "" = none.
     * Unknown mask types become unsupportedHint, never dropped.
     */
    val finalMaskTcp: String = "",
) {
    /**
     * UDP transport (kcp, hysteria2/QUIC): a TCP connect ping
     * says nothing about reachability, so the checker skips
     * it and the real-delay probe decides alive/dead.
     */
    val isUdpTransport: Boolean
        get() = network == "kcp" || protocol == "hysteria2"
    /**
     * Dedupe key: every outbound-affecting field, so two links that
     * would build different Xray outbounds never collapse into one.
     */
    // Derived-value caches: dedupeKey/endpointKey/
    // unsupportedReason were recomputed (listOf+join,
    // lowercases, full validation + base64 decodes) on
    // EVERY access — comparators, map keys and filters
    // read them O(n log n) times per publish. Benign
    // race: concurrent first reads compute the same
    // immutable value; last write wins.
    @Volatile private var cachedDedupeKey: String? = null
    @Volatile private var cachedEndpointKey: String? = null
    @Volatile private var cachedUnsupported: String? = null
    @Volatile private var unsupportedComputed = false

    val dedupeKey: String
        get() = cachedDedupeKey ?: buildString {
            append(protocol); append('\u001F')
            append(server.lowercase()); append('\u001F')
            append(port); append('\u001F')
            append(uuid); append('\u001F')
            append(password); append('\u001F')
            append(method.lowercase()); append('\u001F')
            append(alterId); append('\u001F')
            append(network); append('\u001F')
            append(security); append('\u001F')
            append(sni); append('\u001F')
            append(host); append('\u001F')
            append(path); append('\u001F')
            append(serviceName); append('\u001F')
            append(flow); append('\u001F')
            append(fingerprint); append('\u001F')
            append(publicKey); append('\u001F')
            append(shortId); append('\u001F')
            append(spiderX); append('\u001F')
            append(headerType); append('\u001F')
            append(plugin); append('\u001F')
            append(alpn); append('\u001F')
            append(encryption); append('\u001F')
            append(pinnedPeerCertSha256); append('\u001F')
            append(verifyPeerCertByName); append('\u001F')
            append(xhttpMode); append('\u001F')
            append(grpcAuthority); append('\u001F')
            append(grpcMultiMode); append('\u001F')
            append(packetEncoding); append('\u001F')
            append(seed); append('\u001F')
            append(allowInsecure); append('\u001F')
            append(obfsType); append('\u001F')
            append(obfsPassword); append('\u001F')
            append(portHopping); append('\u001F')
            append(unsupportedHint); append('\u001F')
            append(cipherSuites); append('\u001F')
            append(echConfigList); append('\u001F')
            append(finalMaskTcp); append('\u001F')
            append(ssPrefix); append('\u001F')
            append(ssUot); append('\u001F')
            append(muxConcurrency); append('\u001F')
            append(mldsa65Verify); append('\u001F')
            append(xhttpExtra); append('\u001F')
            append(obfsMinPacketSize); append('\u001F')
            append(obfsMaxPacketSize); append('\u001F')
            append(hopInterval); append('\u001F')
            append(brutalUpMbps); append('\u001F')
            append(brutalDownMbps); append('\u001F')
            append(hy2Congestion)
        }.also { cachedDedupeKey = it }

    /**
     * Endpoint identity (v0.7.22, refined v0.7.23):
     * protocol + server + port + transport + security +
     * SNI/host/path hash. Two links to the same endpoint
     * with different credentials share it — phone log
     * attempts 1-2 were the same IP:port and both
     * proof-failed, burning ~18 s. But a ws+tls link and
     * a tcp+reality link to the same IP:port are NOT the
     * same endpoint: one proof-failing must not blacklist
     * the other for 24 h. Credentials stay out (rotating
     * uuid/password must not resurrect a dead endpoint).
     */
    val endpointSuffix: String
        get() = network.lowercase() + "|" +
            security.lowercase() + "|" +
            (sni.lowercase() + "|" + host.lowercase() +
                "|" + path + "|" + serviceName)
                .hashCode().toString(16)

    fun endpointKeyFor(hostOrIp: String): String =
        protocol.lowercase() + "|" +
            hostOrIp.lowercase() + "|" + port + "|" +
            endpointSuffix

    val endpointKey: String
        get() = cachedEndpointKey
            ?: endpointKeyFor(server)
                .also { cachedEndpointKey = it }

    val isIpServer: Boolean
        get() = server.contains(":") ||
            (server.count { it == '.' } == 3 &&
                server.all { it.isDigit() || it == '.' })

    /**
     * IP/SNI/domain reputation keys (ACTIONABLE rank 2):
     * a burnt IP or SNI poisons every config behind it,
     * whatever the credential — CDN fronting hides the IP
     * but the SNI is still visible and gets blocked.
     * [serverIp] is the resolved IP when known; the server
     * domain itself is a key when it is not an IP literal.
     */
    fun reputationKeys(serverIp: String?): List<String> {
        val keys = mutableListOf<String>()
        val ip = serverIp?.trim()?.lowercase()
            ?.takeIf { it.isNotEmpty() }
            ?: server.trim().lowercase()
                .takeIf { isIpServer }
        if (ip != null) keys += "ip|$ip"
        val sniKey = sni.trim().lowercase()
            .takeIf { it.isNotEmpty() }
        if (sniKey != null) keys += "sni|$sniKey"
        val hostKey = host.trim().lowercase()
            .takeIf { it.isNotEmpty() && it != sniKey }
        if (hostKey != null) keys += "host|$hostKey"
        if (!isIpServer) {
            val domain = server.trim().lowercase()
            if (domain.isNotEmpty() && domain != sniKey &&
                domain != hostKey
            ) {
                keys += "host|$domain"
            }
        }
        return keys.distinct()
    }

    /**
     * Why Xray v26 cannot use this config, or null if usable.
     * Verified against the Xray v26.11.9 binary (run -test):
     * vless/trojan without TLS/other encryption is prohibited,
     * allowInsecure / QUIC / HTTP(h2) / legacy XTLS / Trojan flow
     * were removed, unknown fingerprint/cipher/flow fails load,
     * malformed mlkem encryption PANICS the core. Unusable configs
     * must never count as alive, be offered as connectable, or
     * enter the real-ping batch (one bad outbound fails the whole
     * batch instance load).
     */
    /** Core UUID rules (v0.7.32): 32 hex, or 36 with
     *  dashes in canonical places; anything else is
     *  load-fatal and poisons a whole ping chunk. */
    private fun isValidCoreUuid(u: String): Boolean {
        val t = u.trim()
        return when (t.length) {
            32 -> t.all { it in "0123456789abcdefABCDEF" }
            36 -> t.withIndex().all { (i, c) ->
                if (i in setOf(8, 13, 18, 23)) c == '-'
                else c in "0123456789abcdefABCDEF"
            }
            else -> false
        }
    }

    val unsupportedReason: String?
        get() {
            if (unsupportedComputed) return cachedUnsupported
            val computed = computeUnsupportedReason()
            cachedUnsupported = computed
            unsupportedComputed = true
            return computed
        }

    private fun computeUnsupportedReason(): String? {
            if (port !in 1..65535) return "port out of range"
            if (unsupportedHint.isNotEmpty()) return unsupportedHint
            if (server.isBlank()) return "empty server"
            if (!isValidServerHost(server)) {
                return "invalid server host"
            }
            if (isNonPublicServerHost(server)) {
                // Loopback/private/link-local/localhost
                // server (v0.7.10): a public config must
                // never point Xray at the phone or the LAN
                // behind it. Legit public hosts/IPs pass.
                return "non-public server host"
            }
            when (network) {
                "quic", "http", "h2" -> return "removed transport: $network"
                "tcp", "raw", "ws", "websocket", "grpc", "httpupgrade",
                "xhttp", "splithttp", "kcp", "hysteria" -> Unit
                else -> return "unknown transport: $network"
            }
            when (security) {
                "none", "tls", "reality" -> Unit
                else -> return "unknown security: $security"
            }
            if (security == "reality") {
                // REALITY only loads on RAW/XHTTP/gRPC in Xray
                // v26 (run -test exit 23 on ws/httpupgrade/kcp,
                // core audit P1): reject here instead of wasting
                // a connect try / killing a real-ping chunk.
                if (network !in setOf(
                        "tcp", "raw", "xhttp", "splithttp", "grpc",
                    )
                ) {
                    return "reality on unsupported transport: $network"
                }
                if (publicKey.isBlank()) return "reality without pbk"
                if (base64DecodedLength(publicKey) != 32) {
                    return "reality pbk malformed"
                }
                if (shortId.isNotEmpty() &&
                    (shortId.length > 16 || shortId.length % 2 != 0 ||
                        !shortId.all { it in "0123456789abcdefABCDEF" })
                ) {
                    return "reality sid malformed"
                }
            }
            if (spiderX.isNotEmpty() && !spiderX.startsWith("/")) {
                // spiderX must be a path; anything else is load-fatal
                // in Xray v26 (audit).
                return "spiderX not a path"
            }
            if (mldsa65Verify.isNotEmpty()) {
                if (security != "reality") {
                    return "pqv without reality"
                }
                if (!isValidPqv(mldsa65Verify)) {
                    return "reality pqv malformed"
                }
            }
            if (xhttpExtra.isNotEmpty()) {
                if (network !in setOf("xhttp", "splithttp")) {
                    return "xhttp extra without xhttp"
                }
                val extraReason = xhttpExtraUnsupported(xhttpExtra)
                if (extraReason != null) return extraReason
            }
            if (muxConcurrency != 0 &&
                (protocol != "ss" || network !in
                    setOf("ws", "websocket") ||
                    muxConcurrency !in 1..1024)
            ) {
                return "mux unsupported shape"
            }
            if (security == "tls" && allowInsecure &&
                pinnedPeerCertSha256.isBlank()
            ) {
                // allowInsecure was removed in v26; without a pcs pin
                // there is no loadable equivalent. TLS only (v0.7.7):
                // REALITY links carrying allowInsecure=1 (70 live)
                // never emit it — realitySettings has no such field —
                // and were wrongly dropped.
                return "allowInsecure without pcs pin"
            }
            if ((security == "tls" || security == "reality") &&
                sni.isNotBlank() && !isValidSni(sni)
            ) {
                // Wildcard/junk SNI (v0.7.7): "*.gsmarena.com",
                // "/?TELEGRAM---" as serverName can never verify /
                // REALITY-handshake; drop instead of mystery-dead.
                return "invalid sni"
            }
            // Host header / SNI fallback must be a plain
            // hostname too (PART B): comma host lists and
            // host:port loaded fine in Xray, then failed
            // the handshake mysteriously. Parsers now
            // normalize to the first host without a port;
            // anything still junk is rejected here.
            if (host.isNotBlank() && !isValidSni(host)) {
                return "invalid host"
            }
            if ((security == "tls" || security == "reality") &&
                pinnedPeerCertSha256.isBlank() &&
                verifyPeerCertByName.isBlank()
            ) {
                // Effective serverName (builder: sni, else
                // host, else server) is an IP literal:
                // TLS certs are essentially never issued
                // for the bare IP and a REALITY dest site
                // is a name, so the handshake is a
                // deterministic cert-mismatch / reality
                // failure (v0.7.63 log: WS/TLS rows burned
                // sequential proof tries on exactly this).
                // Reject at parse/merge instead of letting
                // TCP-alive ranking fill cap slots with
                // rows that can never prove. A pcs pin or
                // vcn name replaces verification and stays.
                val effectiveName = sni.ifBlank { host }
                    .ifBlank { server }
                if (isIpLiteralName(effectiveName)) {
                    return "tls serverName is IP literal"
                }
            }
            if (pinnedPeerCertSha256.isNotBlank()) {
                val hex = pinnedPeerCertSha256.replace(":", "")
                if (hex.length != 64 ||
                    !hex.all { it in "0123456789abcdefABCDEF" }
                ) {
                    return "pcs pin malformed"
                }
            }
            when (protocol) {
                "vless" -> {
                    if (!isValidCoreUuid(uuid)) {
                        return "vless uuid malformed"
                    }
                    if (encryption.isNotEmpty() &&
                        !encryption.equals("none", true) &&
                        !isValidPqEncryption(encryption)
                    ) {
                        return "malformed PQ encryption"
                    }
                    if (security == "none" && !isValidPqEncryption(encryption)) {
                        return "vless without TLS or PQ encryption"
                    }
                    if (flow.isNotEmpty() && flow !in KNOWN_FLOWS) {
                        return "unknown flow: $flow"
                    }
                }
                "trojan" -> {
                    if (password.isEmpty()) return "trojan without password"
                    if (security == "none") return "trojan without TLS"
                }
                "vmess" -> {
                    if (!isValidCoreUuid(uuid)) {
                        return "vmess uuid malformed"
                    }
                    // Core ignores alterId / weak scy
                    // (v0.7.32): reject instead of silent
                    // normalize + unexplained proof-fail.
                    if (alterId > 0) return "vmess alterId unsupported"
                    if (method.lowercase() in
                        setOf("none", "zero")
                    ) return "vmess scy unsupported: $method"
                }
                "ss" -> {
                    if (ssPrefix.isNotEmpty()) {
                        return "ss prefix unsupported"
                    }
                    if (ssUot) return "ss uot unsupported"
                    if (plugin.isNotBlank()) {
                        return "ss plugin unsupported: " +
                            plugin.substringBefore(';')
                    }
                    val cipher = method.lowercase()
                    if (cipher !in KNOWN_SS_CIPHERS) {
                        return "unknown ss cipher: $method"
                    }
                    val keyBytes = when (cipher) {
                        "2022-blake3-aes-128-gcm" -> 16
                        "2022-blake3-aes-256-gcm",
                        "2022-blake3-chacha20-poly1305" -> 32
                        else -> 0
                    }
                    if (keyBytes > 0) {
                        // SIP022: password may be serverKey:userKey.
                        val parts = password.split(":")
                        if (parts.any {
                                base64DecodedLength(it) != keyBytes
                            }
                        ) {
                            return "ss-2022 key malformed"
                        }
                        // PART B (host run -test): Xray
                        // refuses multi-key for the chacha20
                        // 2022 cipher at load ("multi-key is
                        // not supported for chacha20-poly1305",
                        // exit 23) — one such config killed
                        // its whole real-ping batch chunk.
                        if (cipher == "2022-blake3-chacha20-poly1305" &&
                            parts.size > 1
                        ) {
                            return "ss-2022 chacha multi-key unsupported"
                        }
                    }
                    if (password.isEmpty()) return "ss without password"
                }
                "hysteria2" -> {
                    // Xray v26 hysteria outbound (run -test
                    // verified shapes): settings{version:2,
                    // address, port} + streamSettings network
                    // hysteria / security tls / hysteriaSettings
                    // {version:2, auth} + finalmask salamander /
                    // udphop. allowInsecure without a pin is
                    // already rejected by the TLS rule above
                    // (pinSHA256= in the link maps to pcs).
                    if (password.isEmpty()) {
                        return "hysteria2 without auth"
                    }
                    if (security != "tls") {
                        return "hysteria2 security: $security"
                    }
                    if (obfsType.isNotEmpty() &&
                        obfsType !in setOf("salamander", "gecko")
                    ) {
                        return "hysteria2 obfs unsupported: $obfsType"
                    }
                    if (obfsType.isNotEmpty() &&
                        obfsPassword.isEmpty()
                    ) {
                        return "hysteria2 $obfsType without password"
                    }
                    if (obfsType == "gecko") {
                        val lo = if (obfsMinPacketSize == 0) {
                            512
                        } else {
                            obfsMinPacketSize
                        }
                        val hi = if (obfsMaxPacketSize == 0) {
                            1200
                        } else {
                            obfsMaxPacketSize
                        }
                        // Core load-fails outside 1..2048
                        // and on a zero bound (run -test).
                        if (lo !in 1..2048 || hi !in lo..2048) {
                            return "hysteria2 gecko packet " +
                                "size malformed"
                        }
                    } else if (obfsMinPacketSize != 0 ||
                        obfsMaxPacketSize != 0
                    ) {
                        return "hysteria2 packet size without gecko"
                    }
                    if (hopInterval.isNotEmpty() &&
                        !isValidHopInterval(hopInterval)
                    ) {
                        return "hysteria2 hop interval malformed"
                    }
                    if (brutalUpMbps !in 0..10000 ||
                        brutalDownMbps !in 0..10000
                    ) {
                        return "hysteria2 brutal bandwidth malformed"
                    }
                    if (hy2Congestion.isNotEmpty() &&
                        hy2Congestion !in setOf(
                            "brutal", "force-brutal", "bbr", "reno",
                        )
                    ) {
                        return "hysteria2 congestion unsupported: " +
                            hy2Congestion
                    }
                    if (hy2Congestion == "force-brutal" &&
                        brutalUpMbps <= 0
                    ) {
                        // Core load-fails force-brutal
                        // without brutalUp (run -test).
                        return "hysteria2 force-brutal without upmbps"
                    }
                    if (portHopping.isNotEmpty() &&
                        !isValidPortHopping(portHopping)
                    ) {
                        return "hysteria2 port hopping malformed"
                    }
                    val alpnTokens = alpn.split(",")
                        .map { it.trim().removePrefix("+").trim() }
                        .filter { it.isNotEmpty() }
                    if (alpnTokens.isNotEmpty() &&
                        alpnTokens.none {
                            it.equals("h3", ignoreCase = true)
                        }
                    ) {
                        // QUIC negotiates h3; an alpn list
                        // without it can never handshake.
                        return "hysteria2 alpn without h3"
                    }
                }
                else -> return "unknown protocol: $protocol"
            }
            return null
        }

    val isUsable: Boolean get() = unsupportedReason == null

    companion object {
        val KNOWN_FLOWS = setOf("xtls-rprx-vision", "xtls-rprx-vision-udp443")

        // uTLS fingerprints Xray v26.11.9 accepts (run -test verified;
        // chrome_psk / chrome_pq / firefox_psk etc. are rejected).
        val KNOWN_FINGERPRINTS = setOf(
            "chrome", "firefox", "safari", "ios", "android", "edge",
            "360", "qq", "random", "randomized", "hellogolang", "unsafe",
        )

        val KNOWN_SS_CIPHERS = setOf(
            "aes-128-gcm", "aes-256-gcm", "chacha20-poly1305",
            "chacha20-ietf-poly1305", "xchacha20-ietf-poly1305",
            "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm",
            "2022-blake3-chacha20-poly1305",
        )

        /** Unknown fingerprint -> "" (dropped, never load-fatal). */
        fun sanitizeFingerprint(fp: String): String =
            fp.trim().lowercase().takeIf { it in KNOWN_FINGERPRINTS } ?: ""

        /**
         * Server host validity (v0.7.3): a colon host is
         * only an IPv6 literal (brackets already stripped
         * by the parsers) — "a:b" / ":443" / "host:443:x"
         * used to parse with the colon inside the host
         * and fail later as a mystery dead config.
         * Hostnames stay permissive (underscores and a
         * trailing dot occur in public configs); IPv4
         * octets must be real.
         */
        fun isValidServerHost(host: String): Boolean {
            val h = host.trim()
            if (h.isEmpty() || h.length > 253) return false
            if (h.any { it.isWhitespace() || it in "/?#@[]\\%" }) {
                return false
            }
            if (h.contains(":")) return isValidIpv6(h)
            if (h.matches(Regex("""\d{1,3}(\.\d{1,3}){3}"""))) {
                // Strict octets (v0.7.5), same rule as
                // ResolverRacer.isPublicIpv4.
                return h.split(".").all { part ->
                    part.length in 1..3 &&
                        part.all { it.isDigit() } &&
                        !(part.length > 1 && part[0] == '0') &&
                        part.toInt() in 0..255
                }
            }
            val labels = h.removeSuffix(".").split(".")
            return labels.all { label ->
                label.isNotEmpty() && label.length <= 63 &&
                    !label.startsWith("-") &&
                    !label.endsWith("-") &&
                    label.all {
                        it.isLetterOrDigit() || it == '-' || it == '_'
                    }
            }
        }

        /**
         * Non-public server host (v0.7.10): loopback,
         * private, link-local, CGNAT/shared, multicast,
         * reserved/documentation IPs, IPv4-mapped forms of
         * those, localhost / *.localhost / *.local names,
         * and inet_aton-style numeric forms (127.1,
         * 2130706433, 0x7f000001) that some resolvers read
         * as loopback. Ordinary public hostnames and IPs —
         * including 172.15/172.32, 192.169, 100.63/100.128,
         * 169.253 and public IPv6 — are NOT rejected.
         * Assumes isValidServerHost already passed.
         */
        fun isNonPublicServerHost(host: String): Boolean {
            val h = host.trim().lowercase().removeSuffix(".")
            if (h == "localhost" || h.endsWith(".localhost") ||
                h.endsWith(".local")
            ) {
                return true
            }
            if (h.contains(":")) {
                val groups = expandIpv6(h) ?: return true
                // :: (unspecified) and ::1 (loopback).
                if (groups.all { it == 0 }) return true
                if (groups.dropLast(1).all { it == 0 } &&
                    groups.last() == 1
                ) {
                    return true
                }
                // IPv4-mapped/compatible ::ffff:a.b.c.d and
                // ::a.b.c.d: judge the embedded IPv4.
                if (groups.take(5).all { it == 0 } &&
                    (groups[5] == 0xffff || groups[5] == 0)
                ) {
                    return isNonPublicIpv4(
                        groups[6] shr 8, groups[6] and 0xff,
                        groups[7] shr 8, groups[7] and 0xff,
                    )
                }
                val first = groups[0]
                return when {
                    // fc00::/7 unique-local (fc/fd).
                    first and 0xfe00 == 0xfc00 -> true
                    // fe80::/10 link-local (fe80..febf).
                    first and 0xffc0 == 0xfe80 -> true
                    // fec0::/10 deprecated site-local.
                    first and 0xffc0 == 0xfec0 -> true
                    // 100::/64 discard-only.
                    first == 0x0100 &&
                        groups.subList(1, 4).all { it == 0 } -> true
                    // 64:ff9b:1::/48 local-use NAT64.
                    first == 0x0064 && groups[1] == 0xff9b &&
                        groups[2] == 0x0001 -> true
                    // ff00::/8 multicast.
                    first and 0xff00 == 0xff00 -> true
                    // 2001:db8::/32 documentation.
                    first == 0x2001 && groups[1] == 0x0db8 -> true
                    // 64:ff9b::/96 NAT64 embedding a
                    // non-public IPv4.
                    first == 0x0064 && groups[1] == 0xff9b &&
                        groups.subList(2, 6).all { it == 0 } ->
                        isNonPublicIpv4(
                            groups[6] shr 8, groups[6] and 0xff,
                            groups[7] shr 8, groups[7] and 0xff,
                        )
                    else -> false
                }
            }
            if (h.matches(Regex("""\d{1,3}(\.\d{1,3}){3}"""))) {
                val o = h.split(".").map { it.toInt() }
                return isNonPublicIpv4(o[0], o[1], o[2], o[3])
            }
            // Numeric forms that are not a strict dotted
            // quad (127.1, 2130706433, 0x7f000001): never a
            // legit public hostname (all-numeric TLD), and
            // inet_aton-style resolvers read them as IPs.
            if (h.all { it.isDigit() || it == '.' } ||
                h.matches(Regex("""0x[0-9a-f]+"""))
            ) {
                return true
            }
            return false
        }

        private fun isNonPublicIpv4(
            a: Int, b: Int, c: Int, d: Int,
        ): Boolean = when {
            a == 0 -> true // 0.0.0.0/8 "this network"
            a == 10 -> true // private
            a == 127 -> true // loopback /8
            a == 100 && b in 64..127 -> true // CGNAT /10
            a == 169 && b == 254 -> true // link-local
            a == 172 && b in 16..31 -> true // private /12
            a == 192 && b == 168 -> true // private
            a == 192 && b == 0 && c == 0 -> true // IETF special
            a == 192 && b == 0 && c == 2 -> true // TEST-NET-1
            a == 198 && b in 18..19 -> true // benchmarking
            a == 198 && b == 51 && c == 100 -> true // TEST-NET-2
            a == 203 && b == 0 && c == 113 -> true // TEST-NET-3
            a >= 224 -> true // multicast + reserved + broadcast
            else -> false
        }

        /** Expand a valid IPv6 literal to 8 hextet values. */
        private fun expandIpv6(host: String): List<Int>? {
            var addr = host.lowercase()
            if (addr.contains('.')) {
                val cut = addr.lastIndexOf(':')
                if (cut < 0) return null
                val octets = addr.substring(cut + 1).split(".")
                    .map { it.toIntOrNull() ?: return null }
                if (octets.size != 4 ||
                    octets.any { it !in 0..255 }
                ) {
                    return null
                }
                addr = addr.substring(0, cut + 1) +
                    ((octets[0] shl 8) or octets[1]).toString(16) +
                    ":" +
                    ((octets[2] shl 8) or octets[3]).toString(16)
            }
            val halves = addr.split("::")
            if (halves.size > 2) return null
            fun part(s: String): List<Int>? = if (s.isEmpty()) {
                emptyList()
            } else {
                s.split(":").map {
                    it.toIntOrNull(16) ?: return null
                }
            }
            val head = part(halves[0]) ?: return null
            if (halves.size == 1) {
                return head.takeIf { it.size == 8 }
            }
            val tail = part(halves[1]) ?: return null
            val missing = 8 - head.size - tail.size
            if (missing < 1) return null
            return head + List(missing) { 0 } + tail
        }

        /**
         * SNI shape (v0.7.7): a plain hostname (or IP).
         * A colon means a leftover :port / IPv6 literal —
         * parsers strip a trailing :port first, anything
         * still carrying one is junk as a serverName.
         */
        fun isValidSni(sni: String): Boolean =
            !sni.contains(":") && isValidServerHost(sni.trim())

        /** IPv4/IPv6 literal as a TLS serverName. */
        fun isIpLiteralName(name: String): Boolean {
            val h = name.trim().trim('[', ']')
            if (h.contains(":")) return isValidIpv6(h)
            val parts = h.split(".")
            return parts.size == 4 && parts.all { part ->
                part.length in 1..3 &&
                    part.all { it.isDigit() } &&
                    (part.toIntOrNull() ?: -1) in 0..255
            }
        }

        /** Strict IPv6 literal: :: at most once, hextets
         *  1-4 hex, optional embedded IPv4 tail. */
        private fun isValidIpv6(host: String): Boolean {
            var addr = host.lowercase()
            if (addr.contains('.')) {
                val cut = addr.lastIndexOf(':')
                if (cut < 0) return false
                // Digits only (v0.7.4): toIntOrNull
                // accepts a sign, so ::ffff:+1.2.3.4
                // passed as a valid embedded IPv4.
                val octets = addr.substring(cut + 1).split(".")
                    .map { part ->
                        part.takeIf {
                            it.length in 1..3 &&
                                it.all { c -> c.isDigit() } &&
                                !(it.length > 1 && it[0] == '0')
                        }?.toIntOrNull() ?: return false
                    }
                if (octets.size != 4 ||
                    octets.any { it !in 0..255 }
                ) {
                    return false
                }
                addr = addr.substring(0, cut + 1) +
                    ((octets[0] shl 8) or octets[1]).toString(16) +
                    ":" +
                    ((octets[2] shl 8) or octets[3]).toString(16)
            }
            fun hextet(part: String): Boolean =
                part.length in 1..4 &&
                    part.all { it in "0123456789abcdef" }
            val halves = addr.split("::")
            if (halves.size > 2) return false
            val head = if (halves[0].isEmpty()) {
                emptyList()
            } else {
                halves[0].split(":")
            }
            if (!head.all { hextet(it) }) return false
            if (halves.size == 1) return head.size == 8
            val tail = if (halves[1].isEmpty()) {
                emptyList()
            } else {
                halves[1].split(":")
            }
            return tail.all { hextet(it) } &&
                head.size + tail.size < 8
        }

        /**
         * mlkem768x25519plus.<native|xorpub|random>.<0rtt|1rtt>.<...>
         * Xray 26.11.9 forms (audit: 6 live Alirewa configs were
         * dropped by the old exactly-4-segments rule): after mode/rtt
         * there may be several segments — a short segment (<20 chars)
         * is padding (e.g. a length range), a long segment must
         * decode to 32 bytes (x25519) or 1184 bytes (mlkem768), and
         * at least one key segment must be present. Anything else is
         * load-fatal — a short/garbled key panics v26.
         */
        fun isValidPqEncryption(encryption: String): Boolean {
            val parts = encryption.trim().split(".")
            if (parts.size < 4) return false
            if (parts[0] != "mlkem768x25519plus") return false
            if (parts[1] !in setOf("native", "xorpub", "random")) return false
            if (parts[2] !in setOf("0rtt", "1rtt")) return false
            var keySegments = 0
            for (segment in parts.drop(3)) {
                if (segment.isEmpty()) return false
                if (segment.length < 20) continue // padding segment
                if (base64DecodedLength(segment) !in setOf(32, 1184)) {
                    return false
                }
                keySegments++
            }
            return keySegments >= 1
        }

        /**
         * Hysteria2 port-hopping spec: comma list of ports
         * and lo-hi ranges ("443,8443", "20000-30000").
         * Bounded (<=16 entries) so a junk spec cannot make
         * Xray's udphop mask allocate a huge port list;
         * every port must be real (udphop load-fails on
         * 99999, run -test verified).
         */
        fun isValidPortHopping(spec: String): Boolean {
            val entries = spec.split(",").map { it.trim() }
            if (entries.isEmpty() || entries.size > 16) return false
            return entries.all { entry ->
                val bounds = entry.split("-")
                when (bounds.size) {
                    1 -> bounds[0].toIntOrNull()
                        ?.let { it in 1..65535 } ?: false
                    2 -> {
                        val lo = bounds[0].toIntOrNull()
                        val hi = bounds[1].toIntOrNull()
                        lo != null && hi != null &&
                            lo in 1..65535 && hi in lo..65535
                    }
                    else -> false
                }
            }
        }

        /** First port of a hopping spec (the dial port). */
        fun portHoppingFirstPort(spec: String): Int? =
            spec.substringBefore(',').substringBefore('-')
                .trim().toIntOrNull()?.takeIf { it in 1..65535 }

        /**
         * pqv= ML-DSA-65 public key: exactly 1952 bytes as
         * unpadded base64url — the only form the core reads
         * (standard alphabet/padding load-fails, run -test
         * on v26.11.9). Parser normalizes std->urlsafe and
         * strips padding before this check.
         */
        fun isValidPqv(value: String): Boolean =
            value.length in 2600..2604 &&
                value.all {
                    it.isLetterOrDigit() || it == '-' || it == '_'
                } &&
                base64DecodedLength(value) == 1952

        /** udphop interval: seconds or lo-hi range, 1..3600. */
        fun isValidHopInterval(spec: String): Boolean {
            val bounds = spec.trim().split("-")
            if (bounds.size !in 1..2) return false
            val nums = bounds.map { it.toIntOrNull() ?: return false }
            return nums.all { it in 1..3600 } &&
                (nums.size == 1 || nums[0] <= nums[1])
        }

        /** Whitelisted xhttp extra keys (scalar shapes only). */
        val XHTTP_EXTRA_KEYS = setOf(
            "xPaddingBytes", "xPaddingObfsMode", "xPaddingKey",
            "xPaddingHeader", "xPaddingPlacement",
            "xPaddingMethod", "uplinkHTTPMethod",
            "sessionPlacement", "sessionKey", "seqPlacement",
            "seqKey", "uplinkDataPlacement", "uplinkDataKey",
            "uplinkChunkSize", "noGRPCHeader", "noSSEHeader",
            "scMaxEachPostBytes", "scMinPostsIntervalMs",
            "scMaxBufferedPosts", "scStreamUpServerSecs",
            "xmux",
        )

        fun xhttpExtraUnsupported(extra: String): String? =
            try {
                val json = JSONObject(extra)
                val keys = json.keys().asSequence().toList()
                when {
                    "downloadSettings" in keys ->
                        "xhttp downloadSettings unsupported"
                    keys.any { it !in XHTTP_EXTRA_KEYS } ->
                        "xhttp extra unsupported: " +
                            keys.first { it !in XHTTP_EXTRA_KEYS }
                    else -> null
                }
            } catch (_: Throwable) {
                "xhttp extra malformed"
            }

        fun base64DecodedLength(value: String): Int {
            // Arithmetic, no decode allocation: this ran
            // a full Base64.decode (bytes + padded copy,
            // twice on failure) per validation, incl.
            // the ~1.6 KB mlkem segment. Same verdicts:
            // whitespace ignored, '=' padding only at
            // the end (<=2, total %4==0 when present),
            // standard and URL-safe alphabets never mix.
            var compact = value.trim()
            if (compact.isEmpty()) return -1
            if (compact.any { it.isWhitespace() }) {
                compact = compact.filterNot { it.isWhitespace() }
            }
            if (compact.length % 4 == 1) return -1
            val padding = compact.takeLastWhile { it == '=' }.length
            if (padding > 2) return -1
            if (padding > 0 && compact.length % 4 != 0) return -1
            var standard = false
            var urlSafe = false
            for (i in 0 until compact.length - padding) {
                when (val c = compact[i]) {
                    in 'A'..'Z', in 'a'..'z', in '0'..'9' -> Unit
                    '+', '/' -> standard = true
                    '-', '_' -> urlSafe = true
                    else -> return -1
                }
            }
            if (standard && urlSafe) return -1
            val paddedLength =
                compact.length + (4 - compact.length % 4) % 4
            val addedPadding = paddedLength - compact.length
            return paddedLength / 4 * 3 - padding - addedPadding
        }
    }
}

object V2RayConfigParser {

    private const val MAX_PARSED_PER_SOURCE = 20_000
    /** Link cap: PQ-encryption links run ~2 KB; a
     *  longer "link" is junk whose fields (name/path/
     *  password) would be retained in catalog + disk. */
    private const val MAX_LINK_CHARS = 8_192
    private const val MAX_NAME_CHARS = 200

    // tuic/shadowtls/anytls/ssconf are recognized only so
    // they are counted with an explicit unsupported reason
    // (bundled Xray v26.11.9: "unknown config id", run
    // -test) instead of silently vanishing from sources.
    private val linkRegex = Regex(
        """(vless|vmess|trojan|ssconf|ss|hysteria2|hy2|tuic|shadowtls|anytls)://[^\s"'<>]+""",
        RegexOption.IGNORE_CASE,
    )

    /** Extract + parse every config link in a text blob (sub body). */
    fun parseAll(text: String, source: String): List<V2RayConfig> {
        // HTML-escaped bodies (aggregator pages) carry &amp; in query
        // strings; unescape before splitting params or every param
        // after the first is lost.
        // Double-escaped bodies (&amp;amp;) need unescaping until
        // stable; each pass strictly shrinks the text, so this ends.
        fun unescapeAll(raw: String): String {
            var unescaped = raw
            while (true) {
                val next = unescaped
                    .replace("&amp;", "&")
                    .replace("&#38;", "&")
                    .replace("&#x26;", "&")
                    // Literal JSON escape as separator (v0.7.7):
                    // 7 live links join query params with the
                    // six characters \u0026 instead of &.
                    .replace("\\u0026", "&")
                if (next == unescaped) break
                unescaped = next
            }
            return unescaped
        }
        // Unescape AGAIN after base64 decode (v0.7.8): a
        // subscription body that is base64 OF an HTML-escaped
        // link list decoded to &amp; separators the first pass
        // never saw (the blob itself has no &), so every
        // query param after the first was lost.
        val decoded = unescapeAll(
            maybeBase64Decode(unescapeAll(text)),
        )
        // Result cap: a 3 MB body of tiny links parsed
        // to ~100k config objects before any sample
        // cap ran. Real bundles parse <10k; 20k keeps
        // tier sampling honest and bounds the rest.
        return linkRegex.findAll(decoded)
            .mapNotNull { parse(it.value.trim().trimEnd(',', ';'), source) }
            .take(MAX_PARSED_PER_SOURCE)
            .toList()
    }

    /** Subscription bodies are often one base64 blob of links. */
    fun maybeBase64Decode(text: String): String {
        val trimmed = text.trim()
        if (trimmed.contains("://")) return text
        val compact = trimmed.replace(Regex("""\s"""), "")
        if (compact.length < 40) return text
        for (flags in listOf(
            Base64.DEFAULT or Base64.NO_WRAP,
            Base64.URL_SAFE or Base64.NO_WRAP,
        )) {
            try {
                val padded = compact +
                    "=".repeat((4 - compact.length % 4) % 4)
                val decoded = String(
                    Base64.decode(padded, flags), Charsets.UTF_8,
                )
                if (decoded.contains("://")) return decoded
            } catch (_: Throwable) {
            }
        }
        return text
    }

    fun parse(link: String, source: String): V2RayConfig? = try {
        if (link.length > MAX_LINK_CHARS) {
            null
        } else when {
            link.startsWith("vless://", true) ->
                parseVlessLike(link, source, "vless")
            link.startsWith("trojan://", true) ->
                parseVlessLike(link, source, "trojan")
            link.startsWith("vmess://", true) -> parseVmess(link, source)
            link.startsWith("ss://", true) -> parseSs(link, source)
            link.startsWith("hysteria2://", true) ||
                link.startsWith("hy2://", true) ->
                parseHysteria2(link, source)
            link.startsWith("tuic://", true) ->
                parseUnsupportedScheme(link, source, "tuic")
            link.startsWith("shadowtls://", true) ->
                parseUnsupportedScheme(link, source, "shadowtls")
            link.startsWith("anytls://", true) ->
                parseUnsupportedScheme(link, source, "anytls")
            link.startsWith("ssconf://", true) ->
                parseUnsupportedScheme(link, source, "ssconf")
            else -> null
        }
    } catch (_: Throwable) {
        null
    }

    /**
     * Percent-decode ONLY (%XX as UTF-8 bytes). URLDecoder also turns
     * '+' into space, corrupting passwords/paths/names that carry a
     * literal '+', and decoding an already-decoded URI component a
     * second time corrupts %25 sequences — so callers always pass
     * the RAW component and decode exactly once here.
     */
    fun percentDecode(raw: String): String {
        if (!raw.contains('%')) return raw
        val out = ByteArrayOutputStream(raw.length)
        var i = 0
        while (i < raw.length) {
            val c = raw[i]
            if (c == '%' && i + 2 < raw.length) {
                val hi = Character.digit(raw[i + 1], 16)
                val lo = Character.digit(raw[i + 2], 16)
                val hex = if (hi >= 0 && lo >= 0) {
                    hi * 16 + lo
                } else {
                    null
                }
                if (hex != null) {
                    out.write(hex)
                    i += 3
                    continue
                }
            }
            // Whole code point (v0.7.5): encoding each
            // UTF-16 surrogate separately turned a
            // non-BMP char (emoji in a config name)
            // into replacement chars whenever a %
            // appeared anywhere in the string.
            val codePoint = Character.codePointAt(raw, i)
            out.write(
                String(Character.toChars(codePoint))
                    .toByteArray(Charsets.UTF_8),
            )
            i += Character.charCount(codePoint)
        }
        return String(out.toByteArray(), Charsets.UTF_8)
    }

    private fun queryParams(rawQuery: String?): Map<String, String> {
        if (rawQuery.isNullOrEmpty()) return emptyMap()
        // Pair/value caps: a junk query with 10k pairs
        // built a 10k-entry map per link. Real links
        // carry <20 params; values <4 KB (mlkem/fm).
        return rawQuery.split("&").take(64).mapNotNull { pair ->
            val idx = pair.indexOf('=')
            if (idx <= 0 || idx > 64) {
                null
            } else {
                percentDecode(pair.substring(0, idx)).lowercase() to
                    percentDecode(
                        pair.substring(idx + 1).take(4_096),
                    )
            }
        }.toMap()
    }

    /** Split link into raw authority / raw query / raw fragment. */
    private data class RawLink(
        val authority: String,
        val query: String?,
        val fragment: String?,
    )

    private fun splitLink(link: String): RawLink {
        val rest = link.substringAfter("://")
        val hashIdx = rest.indexOf('#')
        val fragment = if (hashIdx >= 0) rest.substring(hashIdx + 1) else null
        val beforeFragment =
            if (hashIdx >= 0) rest.substring(0, hashIdx) else rest
        val queryIdx = beforeFragment.indexOf('?')
        val query =
            if (queryIdx >= 0) beforeFragment.substring(queryIdx + 1) else null
        val beforeQuery =
            if (queryIdx >= 0) beforeFragment.substring(0, queryIdx)
            else beforeFragment
        // Authority ends at the first '/' (path is not used in links).
        val authority = beforeQuery.substringBefore('/')
        return RawLink(authority, query, fragment)
    }

    private data class Authority(
        val userInfo: String?,
        val host: String,
        val port: Int?,
    )

    /**
     * Manual authority parse: java.net.URI returns host=null for
     * underscore hostnames (common in public configs) and keeps IPv6
     * brackets; both are handled here. UserInfo is returned RAW.
     */
    private fun parseAuthority(authority: String): Authority? {
        val atIdx = authority.lastIndexOf('@')
        val userInfo =
            if (atIdx >= 0) authority.substring(0, atIdx) else null
        val hostPort =
            if (atIdx >= 0) authority.substring(atIdx + 1) else authority
        if (hostPort.isEmpty()) return null
        if (hostPort.startsWith("[")) {
            val close = hostPort.indexOf(']')
            if (close <= 1) return null
            val host = hostPort.substring(1, close)
            val rest = hostPort.substring(close + 1)
            val port = when {
                rest.isEmpty() -> null
                rest.startsWith(":") -> rest.substring(1).toIntOrNull()
                    ?: return null
                else -> return null
            }
            if (!V2RayConfig.isValidServerHost(
                    percentDecode(host).trim(),
                )
            ) {
                return null
            }
            return Authority(userInfo, host, port)
        }
        val colonIdx = hostPort.lastIndexOf(':')
        val authority = if (colonIdx > 0) {
            val portText = hostPort.substring(colonIdx + 1)
            val port = portText.toIntOrNull() ?: return null
            Authority(userInfo, hostPort.substring(0, colonIdx), port)
        } else {
            Authority(userInfo, hostPort, null)
        }
        // Unbracketed colon host (v0.7.3): "a:b:443" split
        // at the last colon left "a:b" as the host, and
        // ":443" became a host with the default port.
        // Only a real IPv6 literal may carry colons, and
        // that must arrive bracketed (branch above).
        if (authority.host.contains(":") ||
            !V2RayConfig.isValidServerHost(
                percentDecode(authority.host).trim(),
            )
        ) {
            return null
        }
        return authority
    }

    private fun fragmentName(raw: RawLink, fallback: String): String {
        val fragment = raw.fragment ?: return fallback
        return percentDecode(fragment).trim()
            .take(MAX_NAME_CHARS).ifEmpty { fallback }
    }

    private fun normalizeNetwork(network: String): String =
        // type=tcp%23<name> (v0.7.8): the fragment marker
        // was percent-encoded into the value, so the link
        // has no real fragment and the transport arrived
        // as "tcp#<name>" — unknown transport, dropped.
        // The transport is the part before '#'.
        when (network.substringBefore('#').trim().lowercase()) {
            "websocket" -> "ws"
            "splithttp" -> "xhttp"
            "raw" -> "tcp"
            "" -> "tcp"
            else -> network.substringBefore('#').trim().lowercase()
        }

    private fun normalizeSecurity(security: String, fallback: String): String =
        when (security.trim().lowercase()) {
            // Legacy XTLS removed in v26; the same server speaks TLS
            // (vision flow, if any, is kept separately).
            "xtls" -> "tls"
            "" -> fallback
            else -> security.trim().lowercase()
        }

    private fun truthy(value: String?): Boolean =
        value == "1" || value.equals("true", true)

    /** Strip a trailing :port from an SNI (v0.7.7):
     *  sni=world.yahoo.com:443 is a live spelling; the
     *  port is not part of the serverName. */
    private fun cleanSni(raw: String): String {
        val sni = raw.trim()
        val colon = sni.lastIndexOf(':')
        return if (colon > 0 &&
            sni.substring(colon + 1).let {
                it.isNotEmpty() && it.all { c -> c.isDigit() }
            }
        ) {
            sni.substring(0, colon)
        } else {
            sni
        }
    }

    /** Host-field normalization (PART B): public lists
     *  spell host=a.com,b.com (pick one) and
     *  host=a.com:443; both became a bogus Host header
     *  and SNI fallback verbatim. */
    private fun cleanHost(raw: String): String =
        cleanSni(raw.substringBefore(',').trim())

    /**
     * Implied xhttp (v0.7.7): mode=packet-up|stream-up|
     * stream-one is xhttp-only vocabulary; with a path
     * and no type= the transport is xhttp, not tcp.
     * mode=auto is generic and never implies it.
     */
    private fun impliedXhttp(mode: String?, path: String?): Boolean =
        (mode ?: "").lowercase() in
            setOf("packet-up", "stream-up", "stream-one") &&
            !path.isNullOrBlank()

    /** cs= cipherSuites: colon/comma suite names only. */
    private fun cleanCipherSuites(raw: String): String =
        raw.trim().take(512).takeIf {
            it.isNotEmpty() &&
                it.matches(Regex("[A-Za-z0-9_:\\-,. ]+"))
        } ?: ""

    /** ech= base64 list or name+udp/https query form. */
    private fun cleanEch(raw: String): String =
        raw.trim().take(2048).takeIf {
            it.isNotEmpty() &&
                it.none { c -> c.isWhitespace() || c.isISOControl() } &&
                (it.contains("://") ||
                    it.matches(Regex("[A-Za-z0-9+/=_-]+")))
        } ?: ""

    /**
     * fm= finalmask (v1.0.7): accept ONLY tcp fragment masks
     * with bounded ranges, re-emit canonical JSON. Anything
     * else (sudoku/custom/noise/udp on a TCP link) is an
     * unsupportedHint — silently dropping a mask dials a
     * server that never answers, emitting it verbatim lets
     * a public link choose arbitrary core behaviour.
     */
    private fun parseFinalMaskTcp(
        raw: String,
    ): Pair<String, String> {
        if (raw.isBlank()) return "" to ""
        return try {
            val json = JSONObject(raw)
            val keys = json.keys().asSequence().toList()
            if (keys.any { it != "tcp" }) {
                return "" to "finalmask unsupported"
            }
            val tcp = json.optJSONArray("tcp")
                ?: return "" to "finalmask unsupported"
            if (tcp.length() == 0 || tcp.length() > 4) {
                return "" to "finalmask unsupported"
            }
            fun rangeOk(v: String, max: Int): Boolean {
                val parts = v.trim().split("-")
                if (parts.size !in 1..2) return false
                val nums = parts.map { it.toIntOrNull() ?: return false }
                return nums.all { it in 0..max } &&
                    (nums.size == 1 || nums[0] <= nums[1])
            }
            fun ranges(
                arr: org.json.JSONArray?,
                max: Int,
            ): org.json.JSONArray? {
                if (arr == null) return null
                if (arr.length() == 0 || arr.length() > 8) return null
                val out = org.json.JSONArray()
                for (i in 0 until arr.length()) {
                    val v = when (val o = arr.opt(i)) {
                        is Number -> o.toInt().toString()
                        is String -> o.trim()
                        else -> return null
                    }
                    if (!rangeOk(v, max)) return null
                    out.put(v)
                }
                return out
            }
            val masks = org.json.JSONArray()
            for (i in 0 until tcp.length()) {
                val mask = tcp.optJSONObject(i)
                    ?: return "" to "finalmask unsupported"
                if (!mask.optStringOrEmpty("type")
                        .equals("fragment", true)
                ) {
                    return "" to "finalmask unsupported: " +
                        mask.optStringOrEmpty("type")
                }
                val st = mask.optJSONObject("settings") ?: mask
                val packets = st.optStringOrEmpty("packets")
                    .trim().lowercase()
                if (packets.isNotEmpty() &&
                    packets != "tlshello" &&
                    !rangeOk(packets, 64)
                ) {
                    return "" to "finalmask packets unsupported"
                }
                val lengths = ranges(
                    st.optJSONArray("lengths"), 65535,
                ) ?: st.optStringOrEmpty("length")
                    .takeIf { it.isNotEmpty() && rangeOk(it, 65535) }
                    ?.let { org.json.JSONArray().put(it) }
                    ?: return "" to "finalmask lengths unsupported"
                // Core rejects a zero last length.
                val last = lengths.optString(lengths.length() - 1)
                if (last.substringBefore("-").toIntOrNull() == 0) {
                    return "" to "finalmask lengths unsupported"
                }
                val delays = ranges(
                    st.optJSONArray("delays"), 5000,
                ) ?: st.optStringOrEmpty("delay")
                    .takeIf { it.isNotEmpty() && rangeOk(it, 5000) }
                    ?.let { org.json.JSONArray().put(it) }
                    ?: org.json.JSONArray().put("0")
                val settings = JSONObject()
                    .put("lengths", lengths)
                    .put("delays", delays)
                if (packets.isNotEmpty()) {
                    settings.put("packets", packets)
                }
                val maxSplit = st.optStringOrEmpty("maxSplit")
                if (maxSplit.isNotEmpty()) {
                    if (!rangeOk(maxSplit, 1024)) {
                        return "" to "finalmask maxSplit unsupported"
                    }
                    settings.put("maxSplit", maxSplit)
                }
                masks.put(
                    JSONObject()
                        .put("type", "fragment")
                        .put("settings", settings),
                )
            }
            masks.toString() to ""
        } catch (_: Throwable) {
            "" to "finalmask malformed"
        }
    }

    /**
     * Recognized scheme the bundled core cannot run:
     * keep host/port/name for counting, store NO
     * credential, and let unsupportedHint say why.
     * ssconf dynamic keys would fetch an operator URL at
     * connect time; never fetched here.
     */
    private fun parseUnsupportedScheme(
        link: String,
        source: String,
        protocol: String,
    ): V2RayConfig {
        val raw = splitLink(link)
        val authority = parseAuthority(raw.authority)
        val server = authority?.host
            ?.let { percentDecode(it).trim() }
            ?.takeIf { it.isNotEmpty() } ?: "unsupported.invalid"
        val port = authority?.port?.takeIf { it in 1..65535 } ?: 443
        return V2RayConfig(
            link = link,
            protocol = protocol,
            name = fragmentName(raw, "$protocol $server"),
            server = server,
            port = port,
            source = source,
            unsupportedHint = if (protocol == "ssconf") {
                "ssconf dynamic key unsupported"
            } else {
                "protocol unsupported by bundled Xray: $protocol"
            },
        )
    }

    /**
     * pqv= normalization: standard base64 -> base64url,
     * padding stripped (the only form the core reads).
     * A malformed value is kept (bounded) so validation
     * rejects it explicitly instead of dropping the
     * author's post-quantum check silently.
     */
    private fun cleanPqv(raw: String): String =
        raw.trim().take(4096)
            .replace('+', '-').replace('/', '_')
            .trimEnd('=')

    /**
     * xhttp extra= (JSON): whitelist scalar fields with
     * bounded shapes, re-emit canonical JSON. Anything
     * else — downloadSettings above all, a second
     * endpoint that would bypass country/RU-CN/IP
     * handling — is an unsupportedHint, never dropped
     * (dropping it dials a different shape than the
     * author published) and never emitted verbatim
     * (a public link must not choose arbitrary core
     * behaviour). Shapes load-tested on v26.11.9.
     */
    private fun parseXhttpExtra(
        raw: String,
    ): Pair<String, String> {
        if (raw.isBlank()) return "" to ""
        return try {
            val json = JSONObject(raw)
            val keys = json.keys().asSequence().toList()
            if ("downloadSettings" in keys) {
                return "" to "xhttp downloadSettings unsupported"
            }
            val unknown = keys.firstOrNull {
                it !in V2RayConfig.XHTTP_EXTRA_KEYS
            }
            if (unknown != null) {
                return "" to "xhttp extra unsupported: $unknown"
            }
            fun rangeValue(v: Any?, max: Int): String? {
                val text = when (v) {
                    is Number -> v.toLong().toString()
                    is String -> v.trim()
                    else -> return null
                }
                val parts = text.split("-")
                if (parts.size !in 1..2) return null
                val nums = parts.map {
                    it.toLongOrNull() ?: return null
                }
                if (nums.any { it !in 0..max } ||
                    (nums.size == 2 && nums[0] > nums[1])
                ) {
                    return null
                }
                return text
            }
            val out = JSONObject()
            val rangeKeys = mapOf(
                "xPaddingBytes" to 1_000_000,
                "uplinkChunkSize" to 10_000_000,
                "scMaxEachPostBytes" to 100_000_000,
                "scMinPostsIntervalMs" to 60_000,
                "scStreamUpServerSecs" to 3_600,
            )
            for ((key, max) in rangeKeys) {
                if (json.has(key) && !json.isNull(key)) {
                    val v = rangeValue(json.opt(key), max)
                        ?: return "" to "xhttp extra malformed: $key"
                    out.put(key, v)
                }
            }
            for (key in listOf(
                "xPaddingObfsMode", "noGRPCHeader", "noSSEHeader",
            )) {
                if (json.has(key) && !json.isNull(key)) {
                    val v = json.opt(key)
                    if (v !is Boolean) {
                        return "" to "xhttp extra malformed: $key"
                    }
                    out.put(key, v)
                }
            }
            val tokenKeys = mapOf(
                "xPaddingKey" to null, "xPaddingHeader" to null,
                "sessionKey" to null, "seqKey" to null,
                "uplinkDataKey" to null,
                "xPaddingPlacement" to setOf(
                    "cookie", "header", "query", "queryInHeader",
                ),
                "xPaddingMethod" to setOf("repeat-x", "tokenish"),
                "uplinkHTTPMethod" to setOf(
                    "GET", "POST", "PUT", "PATCH",
                ),
                "sessionPlacement" to setOf(
                    "cookie", "header", "query", "queryInHeader",
                    "path",
                ),
                "seqPlacement" to setOf(
                    "cookie", "header", "query", "queryInHeader",
                    "path",
                ),
                "uplinkDataPlacement" to setOf(
                    "cookie", "header", "query", "queryInHeader",
                    "body", "auto",
                ),
            )
            for ((key, allowed) in tokenKeys) {
                if (json.has(key) && !json.isNull(key)) {
                    val v = json.optStringOrEmpty(key).trim()
                    if (v.isEmpty() || v.length > 128 ||
                        !v.matches(Regex("[A-Za-z0-9._~/-]+")) ||
                        (allowed != null && v !in allowed)
                    ) {
                        return "" to "xhttp extra malformed: $key"
                    }
                    out.put(key, v)
                }
            }
            if (json.has("scMaxBufferedPosts") &&
                !json.isNull("scMaxBufferedPosts")
            ) {
                val v = json.optInt("scMaxBufferedPosts", -1)
                if (v !in 0..10_000) {
                    return "" to
                        "xhttp extra malformed: scMaxBufferedPosts"
                }
                out.put("scMaxBufferedPosts", v)
            }
            if (json.has("xmux") && !json.isNull("xmux")) {
                val xmux = json.optJSONObject("xmux")
                    ?: return "" to "xhttp extra malformed: xmux"
                val xmuxRange = mapOf(
                    "maxConcurrency" to 10_000,
                    "maxConnections" to 10_000,
                    "cMaxReuseTimes" to 1_000_000,
                    "hMaxRequestTimes" to 1_000_000,
                    "hMaxReusableSecs" to 86_400,
                )
                val xmuxKeys = xmux.keys().asSequence().toList()
                val xmuxUnknown = xmuxKeys.firstOrNull {
                    it !in xmuxRange && it != "hKeepAlivePeriod"
                }
                if (xmuxUnknown != null) {
                    return "" to
                        "xhttp extra unsupported: xmux.$xmuxUnknown"
                }
                val xmuxOut = JSONObject()
                for ((key, max) in xmuxRange) {
                    if (xmux.has(key) && !xmux.isNull(key)) {
                        val v = rangeValue(xmux.opt(key), max)
                            ?: return "" to
                                "xhttp extra malformed: xmux.$key"
                        xmuxOut.put(key, v)
                    }
                }
                if (xmux.has("hKeepAlivePeriod") &&
                    !xmux.isNull("hKeepAlivePeriod")
                ) {
                    val v = xmux.optInt("hKeepAlivePeriod", -1)
                    if (v !in 0..3_600) {
                        return "" to "xhttp extra malformed: " +
                            "xmux.hKeepAlivePeriod"
                    }
                    xmuxOut.put("hKeepAlivePeriod", v)
                }
                out.put("xmux", xmuxOut)
            }
            if (out.length() == 0) "" to "" else out.toString() to ""
        } catch (_: Throwable) {
            "" to "xhttp extra malformed"
        }
    }

    private fun parseVlessLike(
        link: String,
        source: String,
        protocol: String,
    ): V2RayConfig? {
        val raw = splitLink(link)
        val authority = parseAuthority(raw.authority) ?: return null
        val server = percentDecode(authority.host).trim()
        if (server.isEmpty()) return null
        val port = authority.port ?: 443
        if (port !in 1..65535) return null
        val credential = authority.userInfo
            ?.let { percentDecode(it) }
            ?.takeIf { it.isNotEmpty() } ?: return null
        val q = queryParams(raw.query)
        val network = if (q["type"].isNullOrBlank() &&
            (impliedXhttp(q["mode"], q["path"]) ||
                // extra= is xhttp-only vocabulary; with a
                // security shape present the transport is
                // xhttp, not tcp.
                (!q["extra"].isNullOrBlank() &&
                    !q["security"].isNullOrBlank()))
        ) {
            "xhttp"
        } else {
            normalizeNetwork(q["type"] ?: "tcp")
        }
        val security = normalizeSecurity(
            q["security"] ?: "",
            if (protocol == "trojan") "tls" else "none",
        )
        val (fmTcp, fmHint) = parseFinalMaskTcp(q["fm"] ?: "")
        val (xExtra, xExtraHint) = parseXhttpExtra(q["extra"] ?: "")
        return V2RayConfig(
            link = link,
            protocol = protocol,
            name = fragmentName(raw, "$protocol $server"),
            server = server,
            port = port,
            source = source,
            uuid = if (protocol == "vless") credential else "",
            password = if (protocol == "trojan") credential else "",
            network = network,
            security = security,
            sni = cleanSni(q["sni"] ?: q["peer"] ?: ""),
            host = cleanHost(q["host"] ?: ""),
            path = q["path"] ?: "",
            serviceName = q["servicename"] ?: q["service_name"] ?: "",
            flow = q["flow"] ?: "",
            fingerprint = V2RayConfig.sanitizeFingerprint(q["fp"] ?: ""),
            publicKey = q["pbk"] ?: "",
            shortId = q["sid"] ?: "",
            spiderX = q["spx"] ?: "",
            headerType = q["headertype"] ?: "",
            alpn = q["alpn"] ?: "",
            // Underscore spelling too (v0.7.2): query keys
            // are only lowercased, so allow_insecure=1
            // never matched allowinsecure before.
            allowInsecure = truthy(q["allowinsecure"]) ||
                truthy(q["allow_insecure"]) ||
                truthy(q["insecure"]) ||
                // Clash-style spelling (v0.7.3), hyphen /
                // underscore / camelCase query keys.
                truthy(q["skip-cert-verify"]) ||
                truthy(q["skip_cert_verify"]) ||
                truthy(q["skipcertverify"]),
            encryption = q["encryption"] ?: "",
            pinnedPeerCertSha256 = q["pcs"] ?: "",
            verifyPeerCertByName = q["vcn"] ?: "",
            xhttpMode = if (network == "xhttp") {
                (q["mode"] ?: "").lowercase().takeIf {
                    it in setOf("auto", "packet-up", "stream-up", "stream-one")
                } ?: ""
            } else {
                ""
            },
            grpcAuthority = if (network == "grpc") {
                q["authority"] ?: ""
            } else {
                ""
            },
            grpcMultiMode = network == "grpc" &&
                ((q["mode"] ?: "").equals("multi", true) ||
                    truthy(q["multimode"])),
            packetEncoding = (q["packetencoding"] ?: "").lowercase()
                .takeIf { it in setOf("none", "xudp", "packet") } ?: "",
            seed = q["seed"] ?: "",
            mldsa65Verify = cleanPqv(
                q["pqv"] ?: q["mldsa65verify"] ?: "",
            ),
            xhttpExtra = xExtra,
            unsupportedHint = fmHint.ifEmpty { xExtraHint },
            cipherSuites = cleanCipherSuites(
                q["cs"] ?: q["ciphersuites"] ?: "",
            ),
            echConfigList = cleanEch(q["ech"] ?: ""),
            finalMaskTcp = fmTcp,
        )
    }

    private fun parseVmess(link: String, source: String): V2RayConfig? {
        val body = link.substringAfter("://").substringBefore("#")
        val jsonText = decodeBase64Text(body) ?: return null
        val json = JSONObject(jsonText)
        val server = json.optStringOrEmpty("add").trim().trim('[', ']')
        val port = json.optStringOrEmpty("port").toIntOrNull()
            ?: json.optInt("port", 0)
        val uuid = json.optStringOrEmpty("id").trim()
        if (server.isEmpty() || port !in 1..65535 || uuid.isEmpty() ||
            !V2RayConfig.isValidServerHost(server)
        ) {
            return null
        }
        val network = if (json.optStringOrEmpty("net").isBlank() &&
            (impliedXhttp(
                json.optStringOrEmpty("mode"),
                json.optStringOrEmpty("path"),
            ) || (json.optStringOrEmpty("extra").isNotBlank() &&
                json.optStringOrEmpty("tls").isNotBlank()))
        ) {
            "xhttp"
        } else {
            normalizeNetwork(
                json.optStringOrEmpty("net").ifEmpty { "tcp" },
            )
        }
        val security = normalizeSecurity(json.optStringOrEmpty("tls"), "none")
        val allowInsecure = json.optBoolean("allowInsecure", false) ||
            truthy(json.optStringOrEmpty("allowInsecure")) ||
            // Underscore spelling (v0.7.2), bool or string.
            json.optBoolean("allow_insecure", false) ||
            truthy(json.optStringOrEmpty("allow_insecure")) ||
            truthy(json.optStringOrEmpty("insecure")) ||
            json.optBoolean("insecure", false) ||
            // Clash-style spelling (v0.7.3), bool or
            // string, hyphen / underscore / camelCase.
            json.optBoolean("skip-cert-verify", false) ||
            truthy(json.optStringOrEmpty("skip-cert-verify")) ||
            json.optBoolean("skip_cert_verify", false) ||
            truthy(json.optStringOrEmpty("skip_cert_verify")) ||
            json.optBoolean("skipCertVerify", false) ||
            truthy(json.optStringOrEmpty("skipCertVerify"))
        return V2RayConfig(
            link = link,
            protocol = "vmess",
            name = json.optStringOrEmpty("ps").trim()
                .take(MAX_NAME_CHARS)
                .ifEmpty { "vmess $server" },
            server = server,
            port = port,
            source = source,
            uuid = uuid,
            method = json.optStringOrEmpty("scy").ifEmpty { "auto" },
            alterId = (json.optStringOrEmpty("aid").toIntOrNull()
                ?: json.optInt("aid", 0)).coerceAtLeast(0),
            network = network,
            security = security,
            sni = cleanSni(json.optStringOrEmpty("sni")),
            host = cleanHost(json.optStringOrEmpty("host")),
            path = json.optStringOrEmpty("path"),
            serviceName = json.optStringOrEmpty("serviceName").ifEmpty {
                if (network == "grpc") json.optStringOrEmpty("path") else ""
            },
            fingerprint = V2RayConfig.sanitizeFingerprint(
                json.optStringOrEmpty("fp"),
            ),
            publicKey = json.optStringOrEmpty("pbk"),
            shortId = json.optStringOrEmpty("sid"),
            spiderX = json.optStringOrEmpty("spx"),
            headerType = json.optStringOrEmpty("type"),
            alpn = json.optStringOrEmpty("alpn"),
            allowInsecure = allowInsecure,
            pinnedPeerCertSha256 = json.optStringOrEmpty("pcs"),
            verifyPeerCertByName = json.optStringOrEmpty("vcn"),
            xhttpMode = if (network == "xhttp") {
                json.optStringOrEmpty("mode").lowercase().takeIf {
                    it in setOf("auto", "packet-up", "stream-up", "stream-one")
                } ?: ""
            } else {
                ""
            },
            grpcAuthority = if (network == "grpc") {
                json.optStringOrEmpty("authority")
            } else {
                ""
            },
            grpcMultiMode = network == "grpc" &&
                json.optStringOrEmpty("mode").equals("multi", true),
            packetEncoding = json.optStringOrEmpty("packetEncoding").lowercase()
                .takeIf { it in setOf("none", "xudp", "packet") } ?: "",
            seed = json.optStringOrEmpty("seed"),
            cipherSuites = cleanCipherSuites(
                json.optStringOrEmpty("cs"),
            ),
            echConfigList = cleanEch(
                json.optStringOrEmpty("ech"),
            ),
            finalMaskTcp = parseFinalMaskTcp(
                json.optStringOrEmpty("fm"),
            ).first,
            mldsa65Verify = cleanPqv(
                json.optStringOrEmpty("pqv")
                    .ifEmpty { json.optStringOrEmpty("mldsa65Verify") },
            ),
            xhttpExtra = parseXhttpExtra(
                json.optStringOrEmpty("extra"),
            ).first,
            unsupportedHint = parseFinalMaskTcp(
                json.optStringOrEmpty("fm"),
            ).second.ifEmpty {
                parseXhttpExtra(
                    json.optStringOrEmpty("extra"),
                ).second
            },
        )
    }

    private fun decodeBase64Text(body: String): String? {
        val compact = body.trim()
        for (flags in listOf(
            Base64.DEFAULT or Base64.NO_WRAP,
            Base64.URL_SAFE or Base64.NO_WRAP,
        )) {
            try {
                val padded = compact +
                    "=".repeat((4 - compact.length % 4) % 4)
                return String(Base64.decode(padded, flags), Charsets.UTF_8)
            } catch (_: Throwable) {
            }
        }
        return null
    }

    private fun parseSs(link: String, source: String): V2RayConfig? {
        // ss://base64(method:password)@host:port#name  (SIP002)
        // ss://method:password@host:port#name          (SIP002 plain)
        // ss://base64(method:password@host:port)#name  (legacy)
        val raw = splitLink(link)
        // Mislabeled VLESS (v0.7.7, morpheus 143/145): an
        // ss:// link whose userinfo is a bare UUID and
        // whose query carries VLESS vocabulary
        // (security=/pbk=/flow=) is a VLESS link with the
        // wrong scheme — base64-decoding the UUID gave a
        // garbage ss cipher and the config was dropped.
        // Widened (v0.7.8): the id need not be a UUID —
        // any userinfo WITHOUT a ':' plus VLESS vocab is
        // a mislabeled VLESS id (non-UUID ids were still
        // dropped as garbage ciphers). A real ss userinfo
        // is method:password (colon, plain or percent-
        // encoded) or base64 of it; the base64 form is
        // protected by decoding it and checking for a
        // known ss cipher before the colon, so a real ss
        // link is never rerouted even if its query
        // coincidentally carries VLESS words.
        val rawUserInfo = raw.authority.substringBeforeLast('@', "")
        val decodedUserInfo = percentDecode(rawUserInfo).trim()
        val ssQuery = queryParams(raw.query)
        val base64SsCipher = if (decodedUserInfo.contains(":")) {
            null
        } else {
            decodeBase64Text(decodedUserInfo)
                ?.substringBefore(':', "")
                ?.trim()?.lowercase()
                ?.takeIf { it in V2RayConfig.KNOWN_SS_CIPHERS }
        }
        if (raw.authority.contains('@') &&
            decodedUserInfo.isNotEmpty() &&
            !decodedUserInfo.contains(":") &&
            base64SsCipher == null &&
            listOf("security", "pbk", "flow").any {
                !ssQuery[it].isNullOrBlank()
            }
        ) {
            return parseVlessLike(
                "vless://" + link.substringAfter("://"),
                source, "vless",
            )
        }
        val name = fragmentName(raw, "ss")
        val authority = parseAuthority(raw.authority)
        if (authority != null && authority.userInfo != null &&
            authority.host.isNotEmpty()
        ) {
            val userInfo = percentDecode(authority.userInfo)
            val decoded = if (userInfo.contains(":")) {
                userInfo
            } else {
                decodeBase64Text(userInfo) ?: return null
            }
            val idx = decoded.indexOf(':')
            if (idx <= 0) return null
            // SIP002 default port when omitted.
            val port = authority.port ?: 8388
            if (port !in 1..65535) return null
            val q = queryParams(raw.query)
            return ssWithTransport(V2RayConfig(
                link = link,
                protocol = "ss",
                name = name,
                server = percentDecode(authority.host).trim(),
                port = port,
                source = source,
                method = decoded.substring(0, idx).trim().lowercase(),
                password = decoded.substring(idx + 1),
                // plugin= obfs/v2ray-plugin: plain ss outbound cannot
                // run it; kept so unsupportedReason can mark it.
                plugin = q["plugin"] ?: "",
            ), q)
        }
        val body = link.substringAfter("://").substringBefore("#")
            .substringBefore("?")
        val decoded = decodeBase64Text(percentDecode(body)) ?: return null
        // method:password@host:port (host may be [IPv6])
        val at = decoded.lastIndexOf('@')
        if (at <= 0) return null
        val cred = decoded.substring(0, at)
        val hostPort = decoded.substring(at + 1)
        val colon = cred.indexOf(':')
        if (colon <= 0) return null
        val host: String
        val port: Int
        if (hostPort.startsWith("[")) {
            val close = hostPort.indexOf(']')
            if (close <= 1) return null
            host = hostPort.substring(1, close)
            val rest = hostPort.substring(close + 1)
            port = if (rest.startsWith(":")) {
                rest.substring(1).toIntOrNull() ?: return null
            } else {
                8388
            }
        } else {
            val portColon = hostPort.lastIndexOf(':')
            if (portColon <= 0) {
                host = hostPort
                port = 8388
            } else {
                host = hostPort.substring(0, portColon)
                port = hostPort.substring(portColon + 1).toIntOrNull()
                    ?: return null
            }
        }
        if (host.isEmpty() || port !in 1..65535 ||
            !V2RayConfig.isValidServerHost(host.trim())
        ) {
            return null
        }
        val q = queryParams(raw.query)
        return ssWithTransport(V2RayConfig(
            link = link,
            protocol = "ss",
            name = name,
            // Stored trimmed (v0.7.4): validation
            // trimmed but the stored host kept the
            // decoded body's padding spaces.
            server = host.trim(),
            port = port,
            source = source,
            method = cred.substring(0, colon).trim().lowercase(),
            password = cred.substring(colon + 1),
            plugin = q["plugin"] ?: "",
        ), q)
    }

    /**
     * SS transport fields (PART B): ss links carrying
     * type=/security=/host=/path= (SS-over-ws/TLS without
     * a plugin, which Xray loads fine — host run -test)
     * were silently downgraded to tcp/none and dialed
     * plain at a ws endpoint, marking working configs
     * dead. Parse the same vocabulary as vless-like;
     * absent params keep the tcp/none defaults.
     *
     * SIP003 plugins that ARE a native Xray transport are
     * mapped, not rejected: v2ray-plugin websocket(+tls)
     * is the ws transport, simple-obfs http is the tcp
     * http header (the same mapping v2rayN exports).
     * Everything else (obfs=tls mimicry, shadow-tls,
     * kcptun, quic/hysteria2 plugin modes, cert/header
     * opts) keeps plugin= set, so unsupportedReason
     * names it instead of dialing plain ss at a plugin
     * endpoint. Outline prefix= and uot= have no Xray
     * field at all (wrong-type JSON loads = ignored),
     * so they are recorded and rejected explicitly.
     */
    private fun ssWithTransport(
        base: V2RayConfig,
        q: Map<String, String>,
    ): V2RayConfig {
        val withFlags = base.copy(
            ssPrefix = (q["prefix"] ?: "").take(64),
            ssUot = listOf("uot", "udp-over-tcp", "udp_over_tcp")
                .any { key ->
                    val v = q[key]?.trim()?.lowercase()
                    !v.isNullOrEmpty() &&
                        v !in setOf("0", "false", "no", "off")
                },
        )
        if (withFlags.plugin.isNotBlank()) {
            if (!q["type"].isNullOrBlank() ||
                !q["security"].isNullOrBlank()
            ) {
                return withFlags.copy(
                    unsupportedHint =
                        "ss plugin+transport conflict",
                )
            }
            return mapSsPlugin(withFlags)
        }
        if (q["type"].isNullOrBlank() &&
            q["security"].isNullOrBlank()
        ) {
            // pqv/extra without a transport shape still
            // record, so validation rejects them explicitly
            // instead of the params vanishing.
            val (xExtra, xExtraHint) =
                parseXhttpExtra(q["extra"] ?: "")
            return withFlags.copy(
                mldsa65Verify = cleanPqv(
                    q["pqv"] ?: q["mldsa65verify"] ?: "",
                ),
                xhttpExtra = xExtra,
                unsupportedHint = xExtraHint,
            )
        }
        val network = normalizeNetwork(q["type"] ?: "tcp")
        val (fmTcp, fmHint) = parseFinalMaskTcp(q["fm"] ?: "")
        val (xExtra, xExtraHint) = parseXhttpExtra(q["extra"] ?: "")
        return withFlags.copy(
            network = network,
            security = normalizeSecurity(q["security"] ?: "", "none"),
            sni = cleanSni(q["sni"] ?: q["peer"] ?: ""),
            host = cleanHost(q["host"] ?: ""),
            path = q["path"] ?: "",
            serviceName = q["servicename"] ?: q["service_name"] ?: "",
            fingerprint = V2RayConfig.sanitizeFingerprint(
                q["fp"] ?: "",
            ),
            publicKey = q["pbk"] ?: "",
            shortId = q["sid"] ?: "",
            spiderX = q["spx"] ?: "",
            headerType = q["headertype"] ?: "",
            alpn = q["alpn"] ?: "",
            allowInsecure = truthy(q["allowinsecure"]) ||
                truthy(q["allow_insecure"]) ||
                truthy(q["insecure"]),
            pinnedPeerCertSha256 = q["pcs"] ?: "",
            verifyPeerCertByName = q["vcn"] ?: "",
            xhttpMode = if (network == "xhttp") {
                (q["mode"] ?: "").lowercase().takeIf {
                    it in setOf(
                        "auto", "packet-up", "stream-up",
                        "stream-one",
                    )
                } ?: ""
            } else {
                ""
            },
            grpcAuthority = if (network == "grpc") {
                q["authority"] ?: ""
            } else {
                ""
            },
            grpcMultiMode = network == "grpc" &&
                ((q["mode"] ?: "").equals("multi", true) ||
                    truthy(q["multimode"])),
            packetEncoding = (q["packetencoding"] ?: "")
                .lowercase()
                .takeIf { it in setOf("none", "xudp", "packet") }
                ?: "",
            seed = q["seed"] ?: "",
            mldsa65Verify = cleanPqv(
                q["pqv"] ?: q["mldsa65verify"] ?: "",
            ),
            xhttpExtra = xExtra,
            cipherSuites = cleanCipherSuites(
                q["cs"] ?: q["ciphersuites"] ?: "",
            ),
            echConfigList = cleanEch(q["ech"] ?: ""),
            finalMaskTcp = fmTcp,
            unsupportedHint = fmHint.ifEmpty { xExtraHint },
        )
    }

    /** SIP003 plugin opts: name;key=value;flag, with
     *  backslash escapes for ; = \ , inside values. */
    private fun splitPluginOpts(
        plugin: String,
    ): Pair<String, Map<String, String>> {
        val tokens = mutableListOf<String>()
        val current = StringBuilder()
        var i = 0
        while (i < plugin.length) {
            val c = plugin[i]
            if (c == '\\' && i + 1 < plugin.length &&
                plugin[i + 1] in ";=\\,"
            ) {
                current.append(plugin[i + 1])
                i += 2
            } else if (c == ';') {
                tokens += current.toString()
                current.clear()
                i++
            } else {
                current.append(c)
                i++
            }
        }
        tokens += current.toString()
        val name = tokens.firstOrNull()?.trim()?.lowercase() ?: ""
        val opts = mutableMapOf<String, String>()
        for (token in tokens.drop(1)) {
            val t = token.trim()
            if (t.isEmpty()) continue
            val eq = t.indexOf('=')
            if (eq > 0) {
                opts[t.substring(0, eq).trim().lowercase()] =
                    t.substring(eq + 1)
            } else {
                opts[t.lowercase()] = "1"
            }
        }
        return name to opts
    }

    private fun mapSsPlugin(base: V2RayConfig): V2RayConfig {
        val (name, opts) = splitPluginOpts(base.plugin)
        fun flag(key: String): Boolean {
            val v = opts[key]?.trim()?.lowercase() ?: return false
            return v !in setOf("0", "false", "no", "off", "")
        }
        return when (name) {
            "v2ray-plugin" -> {
                val mode = (opts["mode"] ?: "websocket")
                    .trim().lowercase()
                val known = setOf(
                    "mode", "tls", "host", "path", "mux",
                    "skip-cert-verify",
                )
                if (mode != "websocket" ||
                    opts.keys.any { it !in known }
                ) {
                    base
                } else {
                    val host = cleanHost(opts["host"] ?: "")
                    val tls = flag("tls")
                    val muxRaw = opts["mux"]?.trim()?.lowercase()
                    val mux = when {
                        muxRaw.isNullOrEmpty() ||
                            muxRaw in setOf("0", "false", "no", "off") ->
                            0
                        muxRaw in setOf("1", "true", "yes", "on") -> 8
                        else -> muxRaw.toIntOrNull()
                            ?.takeIf { it in 2..1024 } ?: -1
                    }
                    if (mux < 0) {
                        base
                    } else {
                        base.copy(
                            plugin = "",
                            network = "ws",
                            security = if (tls) "tls" else "none",
                            host = host,
                            sni = if (tls) host else "",
                            path = opts["path"] ?: "/",
                            allowInsecure =
                                flag("skip-cert-verify"),
                            muxConcurrency = mux,
                        )
                    }
                }
            }
            "obfs-local", "simple-obfs", "obfs" -> {
                val known = setOf("obfs", "obfs-host", "obfs-uri")
                if ((opts["obfs"] ?: "").trim().lowercase() != "http" ||
                    opts.keys.any { it !in known }
                ) {
                    base
                } else {
                    base.copy(
                        plugin = "",
                        network = "tcp",
                        security = "none",
                        headerType = "http",
                        host = cleanHost(opts["obfs-host"] ?: ""),
                        path = opts["obfs-uri"] ?: "/",
                    )
                }
            }
            else -> base
        }
    }

    /**
     * hysteria2://auth@host:port/?sni=&insecure=&obfs=salamander
     * &obfs-password=&pinSHA256=&alpn=h3#name (hy2:// alias).
     * Auth is ONE string (user:pass stays whole, percent-decoded
     * once). The authority port may itself be a hopping spec
     * (host:20000-30000, host:443,8443); mport=/ports= carries
     * the same spec as a query param. fm= is Xray's finalmask
     * JSON share param — only the udp salamander/udphop shapes
     * the builder can emit are accepted; anything else is kept
     * as an unsupportedHint instead of being silently dropped
     * (a dropped mask would dial a server that never answers)
     * or emitted verbatim (attacker-chosen masks).
     * Recognized-but-unusable shapes return a config whose
     * unsupportedReason explains them, never a load-poisoning
     * outbound; only an unparseable host returns null, like
     * the other parsers.
     */
    private fun parseHysteria2(
        link: String,
        source: String,
    ): V2RayConfig? {
        val raw = splitLink(link)
        val atIdx = raw.authority.lastIndexOf('@')
        val userInfo = if (atIdx >= 0) {
            raw.authority.substring(0, atIdx)
        } else {
            null
        }
        val hostPort = if (atIdx >= 0) {
            raw.authority.substring(atIdx + 1)
        } else {
            raw.authority
        }
        if (hostPort.isEmpty()) return null
        val host: String
        var portSpec: String? = null
        if (hostPort.startsWith("[")) {
            val close = hostPort.indexOf(']')
            if (close <= 1) return null
            host = hostPort.substring(1, close)
            val rest = hostPort.substring(close + 1)
            when {
                rest.isEmpty() -> Unit
                rest.startsWith(":") -> portSpec = rest.substring(1)
                else -> return null
            }
        } else {
            val colonIdx = hostPort.lastIndexOf(':')
            if (colonIdx > 0) {
                host = hostPort.substring(0, colonIdx)
                portSpec = hostPort.substring(colonIdx + 1)
            } else {
                host = hostPort
            }
        }
        val server = percentDecode(host).trim()
        if (server.isEmpty() ||
            !V2RayConfig.isValidServerHost(server)
        ) {
            return null
        }
        val q = queryParams(raw.query)
        var hint = ""
        // Port: single, hopping spec in the authority, or
        // mport=/ports=; default 443 (hy2 URI spec).
        var port = 443
        var portHopping = ""
        val hoppingParam = q["mport"] ?: q["ports"]
            ?: q["port-hopping"] ?: ""
        when {
            portSpec.isNullOrEmpty() -> Unit
            portSpec.toIntOrNull() != null ->
                port = portSpec.toInt()
            else -> {
                portHopping = portSpec
                port = V2RayConfig.portHoppingFirstPort(portSpec)
                    ?: 443
                if (!V2RayConfig.isValidPortHopping(portSpec)) {
                    hint = "hysteria2 port spec malformed"
                }
            }
        }
        if (hoppingParam.isNotEmpty()) {
            if (portHopping.isEmpty()) {
                portHopping = hoppingParam
                // Dial port = first hopping port when the
                // authority carried no explicit single port.
                if (portSpec.isNullOrEmpty()) {
                    port = V2RayConfig
                        .portHoppingFirstPort(hoppingParam) ?: port
                }
            } else if (portHopping != hoppingParam &&
                hint.isEmpty()
            ) {
                hint = "hysteria2 conflicting port hopping"
            }
        }
        var obfsType = (q["obfs"] ?: "").trim().lowercase()
        var obfsPassword = q["obfs-password"]
            ?: q["obfs_password"] ?: ""
        // Gecko packet sizes: minPacketSize/maxPacketSize
        // (3x-ui/v2rayN spelling) or obfs-min/max-packet-size
        // (sing-box spelling). A present-but-junk size is
        // kept as -1 so validation rejects it explicitly
        // instead of silently using defaults.
        fun packetSize(vararg keys: String): Int {
            val raw = keys.firstNotNullOfOrNull { q[it] }
                ?: return 0
            return raw.trim().toIntOrNull() ?: -1
        }
        var obfsMin = packetSize(
            "minpacketsize", "obfs-min-packet-size",
            "obfs_min_packet_size",
        )
        var obfsMax = packetSize(
            "maxpacketsize", "obfs-max-packet-size",
            "obfs_max_packet_size",
        )
        // hop-interval: seconds or lo-hi range, optional
        // trailing "s" (sing-box duration spelling).
        var hopInterval = (q["hop-interval"]
            ?: q["hop_interval"] ?: q["hopinterval"] ?: "")
            .trim().lowercase().removeSuffix("s").trim()
        // upmbps/downmbps brutal bandwidth (v2rayN spelling);
        // junk kept as -1 for explicit rejection.
        fun mbps(key: String): Int {
            val raw = q[key] ?: return 0
            return raw.trim().toIntOrNull() ?: -1
        }
        var brutalUp = mbps("upmbps")
        var brutalDown = mbps("downmbps")
        var congestion = (q["congestion"] ?: "")
            .trim().lowercase()
        // fm= finalmask JSON (Xray share links): extract only
        // udp salamander (password + gecko packetSize) /
        // udphop (remotePorts + interval) and quicParams
        // congestion/brutal shapes the builder can emit.
        val fm = q["fm"] ?: ""
        if (fm.isNotEmpty()) {
            try {
                val fmJson = JSONObject(fm)
                val keys = fmJson.keys().asSequence().toList()
                if (keys.any { it !in setOf("udp", "quicParams") } &&
                    hint.isEmpty()
                ) {
                    hint = "hysteria2 finalmask unsupported"
                }
                val qp = fmJson.optJSONObject("quicParams")
                if (qp != null) {
                    val qpKeys = qp.keys().asSequence().toList()
                    val qpUnknown = qpKeys.firstOrNull {
                        it !in setOf(
                            "congestion", "brutalUp", "brutalDown",
                        )
                    }
                    if (qpUnknown != null && hint.isEmpty()) {
                        hint = "hysteria2 quicParams unsupported: " +
                            qpUnknown
                    }
                    val fmCongestion = qp
                        .optStringOrEmpty("congestion")
                        .trim().lowercase()
                    if (fmCongestion.isNotEmpty()) {
                        if (congestion.isEmpty()) {
                            congestion = fmCongestion
                        } else if (congestion != fmCongestion &&
                            hint.isEmpty()
                        ) {
                            hint = "hysteria2 conflicting congestion"
                        }
                    }
                    fun fmMbps(key: String): Int {
                        val raw = qp.optStringOrEmpty(key)
                            .trim().lowercase()
                            .removeSuffix("mbps").trim()
                        if (raw.isEmpty()) return 0
                        return raw.toIntOrNull() ?: -1
                    }
                    val fmUp = fmMbps("brutalUp")
                    val fmDown = fmMbps("brutalDown")
                    if (fmUp != 0) {
                        if (brutalUp == 0) {
                            brutalUp = fmUp
                        } else if (brutalUp != fmUp &&
                            hint.isEmpty()
                        ) {
                            hint = "hysteria2 conflicting brutal"
                        }
                    }
                    if (fmDown != 0) {
                        if (brutalDown == 0) {
                            brutalDown = fmDown
                        } else if (brutalDown != fmDown &&
                            hint.isEmpty()
                        ) {
                            hint = "hysteria2 conflicting brutal"
                        }
                    }
                }
                val udp = fmJson.optJSONArray("udp")
                if (udp == null) {
                    if (qp == null && hint.isEmpty()) {
                        hint = "hysteria2 finalmask unsupported"
                    }
                } else {
                    for (i in 0 until udp.length()) {
                        val mask = udp.optJSONObject(i)
                        val type = mask?.optStringOrEmpty("type")
                            ?.lowercase() ?: ""
                        val settings =
                            mask?.optJSONObject("settings")
                        when (type) {
                            "salamander" -> {
                                // packetSize present = Gecko
                                // mode in Xray finalmask;
                                // dropping it silently
                                // downgraded gecko servers
                                // to salamander (never
                                // answers).
                                val packetSize = settings
                                    ?.optStringOrEmpty(
                                        "packetSize",
                                    )?.trim() ?: ""
                                if (packetSize.isNotEmpty()) {
                                    val bounds = packetSize
                                        .split("-")
                                    val lo = bounds.getOrNull(0)
                                        ?.trim()?.toIntOrNull()
                                    val hi = bounds.getOrNull(1)
                                        ?.trim()?.toIntOrNull()
                                        ?: lo
                                    if (bounds.size !in 1..2 ||
                                        lo == null || hi == null
                                    ) {
                                        if (hint.isEmpty()) {
                                            hint = "hysteria2 " +
                                                "gecko packet size " +
                                                "malformed"
                                        }
                                    } else {
                                        if (obfsType.isEmpty()) {
                                            obfsType = "gecko"
                                        } else if (
                                            obfsType != "gecko" &&
                                            hint.isEmpty()
                                        ) {
                                            hint = "hysteria2 " +
                                                "conflicting obfs"
                                        }
                                        if (obfsMin == 0) {
                                            obfsMin = lo
                                        }
                                        if (obfsMax == 0) {
                                            obfsMax = hi
                                        }
                                    }
                                } else if (obfsType.isEmpty()) {
                                    obfsType = "salamander"
                                }
                                if (obfsPassword.isEmpty()) {
                                    obfsPassword = settings
                                        ?.optStringOrEmpty(
                                            "password",
                                        ) ?: ""
                                }
                            }
                            "udphop" -> {
                                val remotePorts = settings
                                    ?.optStringOrEmpty(
                                        "remotePorts",
                                    ) ?: ""
                                if (portHopping.isEmpty() &&
                                    remotePorts.isNotEmpty()
                                ) {
                                    portHopping = remotePorts
                                } else if (remotePorts.isNotEmpty() &&
                                    remotePorts != portHopping &&
                                    hint.isEmpty()
                                ) {
                                    hint = "hysteria2 conflicting " +
                                        "port hopping"
                                }
                                val fmInterval = settings
                                    ?.optStringOrEmpty("interval")
                                    ?.trim() ?: ""
                                if (fmInterval.isNotEmpty()) {
                                    if (hopInterval.isEmpty()) {
                                        hopInterval = fmInterval
                                    } else if (
                                        hopInterval != fmInterval &&
                                        hint.isEmpty()
                                    ) {
                                        hint = "hysteria2 " +
                                            "conflicting hop interval"
                                    }
                                }
                            }
                            else -> if (hint.isEmpty()) {
                                hint = "hysteria2 finalmask " +
                                    "unsupported: $type"
                            }
                        }
                    }
                }
            } catch (_: Throwable) {
                if (hint.isEmpty()) {
                    hint = "hysteria2 finalmask malformed"
                }
            }
        }
        return V2RayConfig(
            link = link,
            protocol = "hysteria2",
            name = fragmentName(raw, "hysteria2 $server"),
            server = server,
            port = port,
            source = source,
            // Auth is the whole userinfo, decoded once;
            // missing auth stays "" -> unsupportedReason.
            password = userInfo?.let { percentDecode(it) } ?: "",
            network = "hysteria",
            // QUIC TLS is inherent; an explicit non-tls
            // security= is stored so unsupportedReason
            // rejects it instead of silently upgrading.
            security = normalizeSecurity(q["security"] ?: "", "tls"),
            sni = cleanSni(q["sni"] ?: q["peer"] ?: ""),
            fingerprint = V2RayConfig.sanitizeFingerprint(
                q["fp"] ?: "",
            ),
            alpn = q["alpn"] ?: "",
            allowInsecure = truthy(q["insecure"]) ||
                truthy(q["allowinsecure"]) ||
                truthy(q["allow_insecure"]) ||
                truthy(q["skip-cert-verify"]) ||
                truthy(q["skip_cert_verify"]) ||
                truthy(q["skipcertverify"]),
            // pinSHA256= is the hy2 spelling of pcs=; with it,
            // an insecure=1 link becomes loadable (the pin
            // replaces allowInsecure, removed in Xray v26).
            pinnedPeerCertSha256 = q["pinsha256"] ?: q["pcs"] ?: "",
            verifyPeerCertByName = q["vcn"] ?: "",
            obfsType = obfsType,
            obfsPassword = obfsPassword,
            portHopping = portHopping,
            obfsMinPacketSize = obfsMin,
            obfsMaxPacketSize = obfsMax,
            hopInterval = hopInterval,
            brutalUpMbps = brutalUp,
            brutalDownMbps = brutalDown,
            hy2Congestion = congestion,
            cipherSuites = cleanCipherSuites(
                q["cs"] ?: q["ciphersuites"] ?: "",
            ),
            echConfigList = cleanEch(q["ech"] ?: ""),
            unsupportedHint = hint,
        )
    }
}
