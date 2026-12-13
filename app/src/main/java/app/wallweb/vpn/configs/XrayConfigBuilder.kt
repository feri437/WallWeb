package app.wallweb.vpn.configs

import org.json.JSONArray
import org.json.JSONObject

/**
 * Builds an Xray-core JSON config: SOCKS5 inbound on localhost (our
 * Tun2Socks feeds it, same pattern as Aether/Tor) + one proxy outbound
 * from the public config link + freedom direct for completeness.
 */
object XrayConfigBuilder {

    /**
     * [serverIpOverride]: pre-resolved server IP (via DoH racer).
     * Xray otherwise resolves the hostname with the system resolver,
     * which Iran filters — the v0.5.0 config connect/ping failure.
     * SNI/Host stay the original names. [chainSocksPort]: proxy-chain
     * — the config outbound dials through a local SOCKS5 (Aether
     * MASQUE first hop), so exit = config's location (Farham order).
     */
    fun build(
        config: V2RayConfig,
        socksPort: Int,
        serverIpOverride: String? = null,
        chainSocksPort: Int? = null,
        // Chosen DNS service (v0.7.13): was hardcoded
        // Cloudflare regardless of the user's pick.
        dnsDohUrl: String? = "https://1.1.1.1/dns-query",
        dnsPrimary: String = "1.1.1.1",
    ): String {
        // Assert the override (v0.7.13): a hostname server
        // with no override must be a deliberate chain-mode
        // choice (resolved via first hop), never silent
        // system-resolver fallback in direct mode. Callers
        // enforce; here we only accept IP literals.
        require(
            serverIpOverride == null ||
                app.wallweb.vpn.dns.ResolverRacer
                    .isPublicIpv4(serverIpOverride) ||
                app.wallweb.vpn.dns.ResolverRacer
                    .isPublicIpv6(serverIpOverride),
        ) { "serverIpOverride must be a public IP literal" }
        val root = JSONObject()
        root.put(
            "log",
            JSONObject().put("loglevel", "warning"),
        )
        root.put(
            "inbounds",
            JSONArray().put(
                JSONObject()
                    .put("tag", "socks-in")
                    .put("listen", "127.0.0.1")
                    .put("port", socksPort)
                    .put("protocol", "socks")
                    .put(
                        "settings",
                        JSONObject()
                            .put("auth", "noauth")
                            .put("udp", true),
                    ),
            ),
        )
        root.put(
            "policy",
            JSONObject().put(
                "levels",
                JSONObject().put(
                    "0",
                    JSONObject()
                        .put("bufferSize", 512)
                        .put("connIdle", 300),
                ),
            ),
        )
        root.put(
            "dns",
            JSONObject()
                .put(
                    "servers",
                    JSONArray().apply {
                        // DoH-only when DoH exists (v0.7.26):
                        // plain fallback sent queries in clear
                        // through the config operator.
                        if (dnsDohUrl != null) {
                            put(dnsDohUrl)
                        } else {
                            put(dnsPrimary)
                        }
                    },
                )
                .put("queryStrategy", "UseIPv4")
                // DNS through a tunnel outbound, never
                // direct: the dns tag routes resolver
                // traffic via "proxy" below, or via
                // "chain" in chain mode (see routing).
                .put("tag", "dns-out"),
        )
        val outbounds = JSONArray()
            .put(proxyOutbound(config, serverIpOverride, chainSocksPort, "proxy"))
        if (chainSocksPort != null) {
            outbounds.put(
                JSONObject()
                    .put("tag", "chain")
                    .put("protocol", "socks")
                    .put(
                        "settings",
                        JSONObject().put(
                            "servers",
                            JSONArray().put(
                                JSONObject()
                                    .put("address", "127.0.0.1")
                                    .put("port", chainSocksPort),
                            ),
                        ),
                    ),
            )
        }
        root.put(
            "outbounds",
            outbounds
                .put(
                    JSONObject()
                        .put("tag", "direct")
                        .put("protocol", "freedom"),
                )
                .put(
                    JSONObject()
                        .put("tag", "block")
                        .put("protocol", "blackhole"),
                ),
        )
        root.put(
            "routing",
            JSONObject()
                .put("domainStrategy", "AsIs")
                .put(
                    "rules",
                    JSONArray()
                        .put(
                            JSONObject()
                                .put("type", "field")
                                .put(
                                    "inboundTag",
                                    JSONArray().put("socks-in"),
                                )
                                .put("outboundTag", "proxy"),
                        )
                        .put(
                            JSONObject()
                                .put("type", "field")
                                .put(
                                    "inboundTag",
                                    JSONArray().put("dns-out"),
                                )
                                // Chain mode: DNS (DoH)
                                // exits via the first hop,
                                // not via "proxy". Routing
                                // it through the config
                                // outbound is circular —
                                // that outbound dials its
                                // server by hostname through
                                // the chain and needs this
                                // resolver to do it — and
                                // stalls/fails resolution
                                // behind a not-yet-proven
                                // config. DoH through the
                                // hop is still encrypted and
                                // never direct; only the
                                // DNS exit country changes
                                // (hop, not config), app
                                // traffic still exits at the
                                // config. Parity with
                                // buildBatch's dns-out rule.
                                .put(
                                    "outboundTag",
                                    if (chainSocksPort != null) {
                                        "chain"
                                    } else {
                                        "proxy"
                                    },
                                ),
                        ),
                ),
        )
        return root.toString()
    }

    fun proxyOutbound(
        config: V2RayConfig,
        serverIpOverride: String?,
        chainSocksPort: Int?,
        tag: String = "proxy",
    ): JSONObject {
        val address = serverIpOverride ?: config.server
        val outbound = JSONObject()
            .put("tag", tag)
            // Xray protocol id is "shadowsocks", not the link
            // scheme "ss" (v0.6.1: every ss config failed to load
            // with 'unknown config id: ss' — verified with the
            // host xray binary, run -test).
            .put(
                "protocol",
                when (config.protocol) {
                    "ss" -> "shadowsocks"
                    // Link scheme hysteria2, Xray id hysteria
                    // (run -test verified on v26.11.9).
                    "hysteria2" -> "hysteria"
                    else -> config.protocol
                },
            )
        // Proxy chain (v0.6.1): Xray v26 removed outbound
        // "proxySettings" (field log: core exited, chain never
        // worked); the supported form is
        // streamSettings.sockopt.dialerProxy = <outbound tag>,
        // added in streamSettings() below.
        val dialerProxyTag = if (chainSocksPort != null) "chain" else null
        when (config.protocol) {
            "vless" -> outbound.put(
                "settings",
                JSONObject().put(
                    "vnext",
                    JSONArray().put(
                        JSONObject()
                            .put("address", address)
                            .put("port", config.port)
                            .put(
                                "users",
                                JSONArray().put(
                                    JSONObject()
                                        .put("id", config.uuid)
                                        .put(
                                            "encryption",
                                            if (V2RayConfig.isValidPqEncryption(
                                                    config.encryption,
                                                )
                                            ) {
                                                config.encryption
                                            } else {
                                                "none"
                                            },
                                        )
                                        .apply {
                                            // Vision flow: tcp/xhttp +
                                            // tls/reality (xhttp verified
                                            // loadable on v26.11.9).
                                            // Dropped on ws/grpc/etc.
                                            // and for unknown flows,
                                            // which fail config load.
                                            if (config.flow in V2RayConfig.KNOWN_FLOWS &&
                                                config.network in listOf(
                                                    "tcp", "raw", "xhttp",
                                                    "splithttp", "",
                                                ) &&
                                                config.security in listOf("tls", "reality", "xtls")
                                            ) {
                                                put("flow", config.flow)
                                            }
                                        },
                                ),
                            ),
                    ),
                ),
            )
            "vmess" -> outbound.put(
                "settings",
                JSONObject().put(
                    "vnext",
                    JSONArray().put(
                        JSONObject()
                            .put("address", address)
                            .put("port", config.port)
                            .put(
                                "users",
                                JSONArray().put(
                                    JSONObject()
                                        .put("id", config.uuid)
                                        .put("alterId", config.alterId)
                                        .put(
                                            "security",
                                            config.method.lowercase().takeIf {
                                                it in listOf(
                                                    "auto", "aes-128-gcm",
                                                    "chacha20-poly1305",
                                                    "none", "zero",
                                                )
                                            } ?: "auto",
                                        ),
                                ),
                            ),
                    ),
                ),
            )
            // Trojan flow is parsed/stored but NOT emitted: Xray
            // v26 removed it ("The feature Flow for Trojan has been
            // removed", run -test verified) — emitting it would
            // make every trojan+flow config fail to load.
            "trojan" -> outbound.put(
                "settings",
                JSONObject().put(
                    "servers",
                    JSONArray().put(
                        JSONObject()
                            .put("address", address)
                            .put("port", config.port)
                            .put("password", config.password),
                    ),
                ),
            )
            "ss" -> outbound.put(
                "settings",
                JSONObject().put(
                    "servers",
                    JSONArray().put(
                        JSONObject()
                            .put("address", address)
                            .put("port", config.port)
                            .put("method", config.method.lowercase())
                            .put("password", config.password),
                    ),
                ),
            )
            // Hysteria2 client settings are flat (no servers
            // array): {version:2, address, port}; the auth
            // lives in streamSettings.hysteriaSettings.
            "hysteria2" -> outbound.put(
                "settings",
                JSONObject()
                    .put("version", 2)
                    .put("address", address)
                    .put("port", config.port),
            )
        }
        outbound.put("streamSettings", streamSettings(config, dialerProxyTag))
        // v2ray-plugin mux=N: mux.cool multiplexing inside
        // the ws transport (load-tested on v26.11.9).
        if (config.muxConcurrency in 1..1024) {
            outbound.put(
                "mux",
                JSONObject()
                    .put("enabled", true)
                    .put("concurrency", config.muxConcurrency),
            )
        }
        return outbound
    }

    /** Share links spell path=ws (no slash) often
     *  enough; emitted verbatim the HTTP upgrade line
     *  is malformed and the proof fails deterministically.
     *  Query (?ed= early data) is preserved. */
    private fun normalizedPath(path: String): String {
        val p = path.trim()
        return when {
            p.isEmpty() -> "/"
            p.startsWith("/") -> p
            else -> "/$p"
        }
    }

    private fun streamSettings(config: V2RayConfig, dialerProxyTag: String? = null): JSONObject {
        if (config.protocol == "hysteria2") {
            return hysteriaStreamSettings(config, dialerProxyTag)
        }
        // Removed transports (quic/http/h2) and unknown networks are
        // marked unsupported upstream and never reach the builder;
        // tcp here is only a load-safe fallback. xtls -> tls (legacy
        // XTLS removed in v26, parser already normalizes).
        val network = when (config.network) {
            "ws", "websocket" -> "ws"
            "grpc" -> "grpc"
            "httpupgrade" -> "httpupgrade"
            "xhttp", "splithttp" -> "xhttp"
            "kcp" -> "kcp"
            else -> "tcp"
        }
        val security = when (config.security) {
            "tls", "reality" -> config.security
            "xtls" -> "tls"
            else -> "none"
        }
        val stream = JSONObject()
            .put("network", network)
            .put("security", security)
        when (network) {
            "ws" -> stream.put(
                "wsSettings",
                JSONObject()
                    .put("path", normalizedPath(config.path))
                    .apply {
                        // Independent host field (PART B):
                        // headers.Host is deprecated in
                        // v26.11.9 ("will be removed soon",
                        // run -test warning on every ws
                        // config) and would break the whole
                        // ws transport on the next core bump.
                        if (config.host.isNotEmpty()) {
                            put("host", config.host)
                        }
                    },
            )
            "grpc" -> stream.put(
                "grpcSettings",
                JSONObject()
                    .put(
                        "serviceName",
                        config.serviceName.ifEmpty { config.path.trim('/') },
                    )
                    .put("multiMode", config.grpcMultiMode)
                    .put("idle_timeout", 60)
                    .put("health_check_timeout", 20)
                    .put("permit_without_stream", false)
                    .apply {
                        if (config.grpcAuthority.isNotEmpty()) {
                            put("authority", config.grpcAuthority)
                        }
                    },
            )
            "httpupgrade" -> stream.put(
                "httpupgradeSettings",
                JSONObject()
                    .put("path", normalizedPath(config.path))
                    .apply {
                        if (config.host.isNotEmpty()) put("host", config.host)
                    },
            )
            "xhttp" -> stream.put(
                "xhttpSettings",
                JSONObject()
                    .put("path", normalizedPath(config.path))
                    .apply {
                        if (config.host.isNotEmpty()) put("host", config.host)
                        // Unknown modes fail config load (verified);
                        // parser already whitelists, re-check here.
                        if (config.xhttpMode in setOf(
                                "auto", "packet-up", "stream-up",
                                "stream-one",
                            )
                        ) {
                            put("mode", config.xhttpMode)
                        }
                        // extra= whitelisted canonical JSON
                        // from the parser (downloadSettings
                        // and unknown keys never reach here:
                        // unsupported upstream). An author
                        // xmux inside extra wins over ours.
                        var authorXmux = false
                        if (config.xhttpExtra.isNotEmpty()) {
                            try {
                                val extra =
                                    JSONObject(config.xhttpExtra)
                                authorXmux = extra.has("xmux")
                                put("extra", extra)
                            } catch (_: Throwable) {
                            }
                        }
                        if (!authorXmux) {
                            put(
                                "xmux",
                                JSONObject()
                                    .put("maxConcurrency", "16-32")
                                    .put("maxConnections", 0)
                                    .put("cMaxReuseTimes", 0)
                                    .put("hMaxRequestTimes", "600-900")
                                    .put("hMaxReusableSecs", "1800-3000")
                                    .put("hKeepAlivePeriod", 0),
                            )
                        }
                    },
            )
            "kcp" -> stream.put(
                "kcpSettings",
                JSONObject()
                    .put(
                        "header",
                        JSONObject().put(
                            "type",
                            config.headerType.lowercase().takeIf {
                                it in setOf(
                                    "none", "srtp", "utp",
                                    "wechat-video", "dtls", "wireguard",
                                )
                            } ?: "none",
                        ),
                    )
                    .put("mtu", 1350)
                    .put("tti", 20)
                    .put("uplinkCapacity", 12)
                    .put("downlinkCapacity", 100)
                    .put("congestion", true)
                    .put("readBufferSize", 2)
                    .put("writeBufferSize", 2)
                    .apply {
                        if (config.seed.isNotEmpty()) {
                            put("seed", config.seed)
                        }
                    },
            )
            "tcp" -> {
                if (config.headerType.equals("http", true)) {
                    stream.put(
                        "tcpSettings",
                        JSONObject().put(
                            "header",
                            JSONObject()
                                .put("type", "http")
                                .put(
                                    "request",
                                    JSONObject()
                                        .put("path", JSONArray().put(normalizedPath(config.path)))
                                        .put(
                                            "headers",
                                            JSONObject().put(
                                                "Host",
                                                JSONArray().put(
                                                    config.host.ifEmpty { config.server },
                                                ),
                                            ),
                                        ),
                                ),
                        ),
                    )
                }
            }
        }
        when (security) {
            "tls" -> stream.put(
                "tlsSettings",
                JSONObject()
                    .put(
                        "serverName",
                        config.sni.ifEmpty { config.host }
                            .ifEmpty { config.server },
                    )
                    // NEVER emit allowInsecure: removed in Xray v26
                    // (load error, verified). TLS allowInsecure links
                    // without a pcs pin are marked unsupported
                    // upstream; with a pin, pcs/vcn below replace it.
                    // (REALITY allowInsecure is ignored upstream —
                    // realitySettings never carried the field.)
                    .apply {
                        // fp=chrome convention: empty fingerprint
                        // on TLS links gets chrome (Farham's
                        // standing rule, ACTIONABLE rank 1:
                        // Reality/Vision + XHTTP/WS-TLS all carry
                        // a chrome uTLS shape by default; this
                        // branch is TCP-family only — hysteria
                        // has its own builder). Unknown
                        // fingerprints fail load — sanitize.
                        val fp = V2RayConfig.sanitizeFingerprint(
                            config.fingerprint,
                        ).ifEmpty { "chrome" }
                        if (fp.isNotEmpty()) put("fingerprint", fp)
                        if (config.pinnedPeerCertSha256.isNotBlank()) {
                            put(
                                "pinnedPeerCertSha256",
                                config.pinnedPeerCertSha256,
                            )
                        }
                        if (config.verifyPeerCertByName.isNotBlank()) {
                            put(
                                "verifyPeerCertByName",
                                config.verifyPeerCertByName,
                            )
                        }
                        // cs=/ech= (v1.0.7, Narcic lesson):
                        // the link author's anti-DPI TLS
                        // shape, sanitized at parse time.
                        if (config.cipherSuites.isNotEmpty()) {
                            put("cipherSuites", config.cipherSuites)
                        }
                        if (config.echConfigList.isNotEmpty()) {
                            put("echConfigList", config.echConfigList)
                        }
                        // h3 ALPN on a non-QUIC transport (ws/tcp/
                        // grpc/httpupgrade/kcp) breaks the TLS
                        // handshake / config load; only xhttp can
                        // legitimately negotiate h3 (audit).
                        // +-prefixed tokens (v0.7.8): live
                        // links spell alpn=+h2,+http/1.1 (the
                        // '+' is a list marker from Clash-style
                        // exporters); emitted verbatim, Xray
                        // offered a bogus "+h2" ALPN. Strip the
                        // prefix and whitelist sane tokens
                        // (letters/digits plus . / _ -), so a
                        // garbage token cannot reach the core.
                        val alpn = config.alpn.split(",").take(8)
                            .map { it.trim().removePrefix("+").trim() }
                            .filter {
                                it.matches(
                                    Regex(
                                        "[A-Za-z0-9][A-Za-z0-9./_-]{0,31}",
                                    ),
                                )
                            }
                            .filter {
                                network == "xhttp" ||
                                    !it.equals("h3", ignoreCase = true)
                            }
                        // ALPN must match the transport's
                        // HTTP version, not just avoid h3:
                        // WS/httpupgrade upgrade over
                        // HTTP/1.1 — offering h2 (links
                        // commonly spell alpn=h2,http/1.1)
                        // lets a CDN edge negotiate h2 and
                        // the upgrade then fails inside an
                        // otherwise-valid TLS session;
                        // gRPC is h2-only symmetrically.
                        // XHTTP/TCP keep the link's list.
                        val transportAlpn = when (network) {
                            "ws", "httpupgrade" ->
                                if (alpn.isEmpty()) {
                                    alpn
                                } else {
                                    listOf("http/1.1")
                                }
                            "grpc" ->
                                if (alpn.isEmpty()) {
                                    alpn
                                } else {
                                    listOf("h2")
                                }
                            else -> alpn
                        }
                        if (transportAlpn.isNotEmpty()) {
                            put("alpn", JSONArray(transportAlpn))
                        }
                    },
            )
            "reality" -> stream.put(
                "realitySettings",
                JSONObject()
                    .put(
                        "serverName",
                        config.sni.ifEmpty { config.host }
                            .ifEmpty { config.server },
                    )
                    .put(
                        "fingerprint",
                        V2RayConfig.sanitizeFingerprint(config.fingerprint)
                            .ifEmpty { "chrome" },
                    )
                    .put("publicKey", config.publicKey)
                    .put("shortId", config.shortId)
                    .apply {
                        if (config.spiderX.isNotEmpty()) {
                            put("spiderX", config.spiderX)
                        }
                        // pqv= ML-DSA-65 verify key; parser
                        // normalized + validation checked
                        // 1952-byte base64url (core refuses
                        // any other form at load).
                        if (V2RayConfig.isValidPqv(
                                config.mldsa65Verify,
                            )
                        ) {
                            put(
                                "mldsa65Verify",
                                config.mldsa65Verify,
                            )
                        }
                    },
            )
        }
        // packetEncoding is a share-link parameter with no
        // Xray v26.11.9 JSON field (ignored wherever placed,
        // verified). NOT emitted (PART B): the parsed field
        // stays on the config for dedupe/round-trip, but a
        // dead field in the core config only misleads the
        // next audit into thinking UDP packet encoding is
        // actually negotiated.
        // sockopt (v0.7.13 speed): tcpNoDelay +
        // keepAlive on TCP-family transports; kcp is UDP
        // (no tcpNoDelay) but keepAlive still applies.
        val sockopt = JSONObject()
            .put("tcpKeepAliveInterval", 30)
            .put("tcpKeepAliveIdle", 60)
        if (network != "kcp") {
            sockopt.put("tcpNoDelay", true)
        }
        if (dialerProxyTag != null) {
            sockopt.put("dialerProxy", dialerProxyTag)
        }
        stream.put("sockopt", sockopt)
        // fm= TCP fragment finalmask (v1.0.7): canonical
        // validated JSON from the parser; TCP-family only
        // (kcp is UDP, a tcp mask there is meaningless).
        if (network != "kcp" &&
            config.finalMaskTcp.isNotEmpty()
        ) {
            try {
                stream.put(
                    "finalmask",
                    JSONObject().put(
                        "tcp",
                        org.json.JSONArray(config.finalMaskTcp),
                    ),
                )
            } catch (_: Throwable) {
            }
        }
        return stream
    }

    /**
     * Hysteria2 stream settings (every shape run -test
     * verified against host Xray v26.11.9, the bundled core):
     * network hysteria + security tls, hysteriaSettings
     * {version:2, auth}, salamander obfs and port hopping as
     * finalmask udp masks (udphop interval defaults to 30 s
     * in the core). ALPN defaults to h3 (QUIC); a link alpn
     * list is kept only when it contains h3 (unsupportedReason
     * rejects h3-less lists upstream). NEVER allowInsecure
     * (removed in v26, load error): insecure links reach here
     * only with a pinSHA256 pin, emitted as
     * pinnedPeerCertSha256. Chain mode adds
     * sockopt.dialerProxy like every other protocol — the
     * first hop's SOCKS must carry UDP (SOCKS5 UDP ASSOCIATE)
     * or the proof fails and the next candidate is tried.
     * No tcp sockopt fields: this transport is UDP.
     */
    private fun hysteriaStreamSettings(
        config: V2RayConfig,
        dialerProxyTag: String?,
    ): JSONObject {
        val alpn = config.alpn.split(",").take(8)
            .map { it.trim().removePrefix("+").trim() }
            .filter {
                it.matches(
                    Regex("[A-Za-z0-9][A-Za-z0-9./_-]{0,31}"),
                )
            }
            .takeIf { tokens ->
                tokens.any { it.equals("h3", ignoreCase = true) }
            } ?: listOf("h3")
        val stream = JSONObject()
            .put("network", "hysteria")
            .put("security", "tls")
            .put(
                "tlsSettings",
                JSONObject()
                    .put(
                        "serverName",
                        config.sni.ifEmpty { config.server },
                    )
                    .put("alpn", JSONArray(alpn))
                    .apply {
                        val fp = V2RayConfig.sanitizeFingerprint(
                            config.fingerprint,
                        )
                        if (fp.isNotEmpty()) put("fingerprint", fp)
                        if (config.pinnedPeerCertSha256.isNotBlank()) {
                            put(
                                "pinnedPeerCertSha256",
                                config.pinnedPeerCertSha256,
                            )
                        }
                        if (config.verifyPeerCertByName.isNotBlank()) {
                            put(
                                "verifyPeerCertByName",
                                config.verifyPeerCertByName,
                            )
                        }
                        if (config.cipherSuites.isNotEmpty()) {
                            put("cipherSuites", config.cipherSuites)
                        }
                        if (config.echConfigList.isNotEmpty()) {
                            put("echConfigList", config.echConfigList)
                        }
                    },
            )
            .put(
                "hysteriaSettings",
                JSONObject()
                    .put("version", 2)
                    .put("auth", config.password),
            )
        val masks = JSONArray()
        if (config.obfsType in setOf("salamander", "gecko") &&
            config.obfsPassword.isNotEmpty()
        ) {
            // Gecko = salamander mask + packetSize (the
            // only form the core reads; type "gecko" is an
            // unknown config id, run -test verified).
            val settings = JSONObject()
                .put("password", config.obfsPassword)
            if (config.obfsType == "gecko") {
                val lo = if (config.obfsMinPacketSize == 0) {
                    512
                } else {
                    config.obfsMinPacketSize
                }
                val hi = if (config.obfsMaxPacketSize == 0) {
                    1200
                } else {
                    config.obfsMaxPacketSize
                }
                settings.put("packetSize", "$lo-$hi")
            }
            masks.put(
                JSONObject()
                    .put("type", "salamander")
                    .put("settings", settings),
            )
        }
        if (config.portHopping.isNotEmpty() &&
            V2RayConfig.isValidPortHopping(config.portHopping)
        ) {
            val settings = JSONObject()
                .put("mode", "intervalRemote")
                .put("remotePorts", config.portHopping)
            if (V2RayConfig.isValidHopInterval(
                    config.hopInterval,
                )
            ) {
                settings.put("interval", config.hopInterval)
            }
            masks.put(
                JSONObject()
                    .put("type", "udphop")
                    .put("settings", settings),
            )
        }
        // Brutal bandwidth / congestion live in
        // finalmask.quicParams, NOT hysteriaSettings
        // (there they are silently ignored — wrong-type
        // probe loads clean; in quicParams junk fails).
        val quicParams = JSONObject()
        val congestion = config.hy2Congestion.ifEmpty {
            if (config.brutalUpMbps > 0 ||
                config.brutalDownMbps > 0
            ) {
                "brutal"
            } else {
                ""
            }
        }
        if (congestion.isNotEmpty()) {
            quicParams.put("congestion", congestion)
        }
        if (config.brutalUpMbps in 1..10000) {
            quicParams.put(
                "brutalUp", "${config.brutalUpMbps}mbps",
            )
        }
        if (config.brutalDownMbps in 1..10000) {
            quicParams.put(
                "brutalDown", "${config.brutalDownMbps}mbps",
            )
        }
        if (masks.length() > 0 || quicParams.length() > 0) {
            val finalmask = JSONObject()
            if (masks.length() > 0) finalmask.put("udp", masks)
            if (quicParams.length() > 0) {
                finalmask.put("quicParams", quicParams)
            }
            stream.put("finalmask", finalmask)
        }
        if (dialerProxyTag != null) {
            stream.put(
                "sockopt",
                JSONObject().put("dialerProxy", dialerProxyTag),
            )
        }
        return stream
    }

    /**
     * Batch real-delay config (v2rayNG-style): one Xray instance,
     * one SOCKS inbound per config on [basePort]+index, routing
     * each inbound to its own outbound. No TUN / VPN permission
     * needed for the ping test. Caller MUST pre-filter unsupported
     * configs (ConfigChecker.realDelayBatch does): one load-invalid
     * outbound fails the whole instance, not just its own probe.
     */
    fun buildBatch(
        configs: List<V2RayConfig>,
        serverIps: List<String?>,
        basePort: Int,
        dnsDohUrl: String? = "https://1.1.1.1/dns-query",
        dnsPrimary: String = "1.1.1.1",
        // Chain proof race (v1.0.4): every batch outbound
        // dials through the live first hop, same dialerProxy
        // form as build(). Without this the chain method had
        // NO parallel race and proved 10 configs one by one
        // at 8 s each (1.0.3 CA log: ~90 s, all failed).
        chainSocksPort: Int? = null,
    ): String {
        val root = JSONObject()
        root.put("log", JSONObject().put("loglevel", "warning"))
        root.put(
            "dns",
            JSONObject()
                .put(
                    "servers",
                    JSONArray().apply {
                        // DoH-only when DoH exists (PART B,
                        // parity with build()): batch DNS
                        // routes direct, so the plain
                        // fallback leaked queries in clear
                        // to the local network whenever DoH
                        // hiccuped during a real-ping batch.
                        if (dnsDohUrl != null) {
                            put(dnsDohUrl)
                        } else {
                            put(dnsPrimary)
                        }
                    },
                )
                .put("queryStrategy", "UseIPv4")
                // Explicit tag (v0.7.13): batch DNS must
                // not fall through the first outbound.
                .put("tag", "dns-out"),
        )
        val inbounds = JSONArray()
        val outbounds = JSONArray()
        val rules = JSONArray()
        configs.forEachIndexed { index, config ->
            inbounds.put(
                JSONObject()
                    .put("tag", "socks-in-$index")
                    .put("listen", "127.0.0.1")
                    .put("port", basePort + index)
                    .put("protocol", "socks")
                    .put(
                        "settings",
                        JSONObject().put("auth", "noauth").put("udp", false),
                    ),
            )
            outbounds.put(
                proxyOutbound(
                    config,
                    // Chain dials by hostname through the
                    // hop (parity with build()).
                    if (chainSocksPort != null) {
                        null
                    } else {
                        serverIps.getOrNull(index)
                    },
                    chainSocksPort, "proxy-$index",
                ),
            )
            rules.put(
                JSONObject()
                    .put("type", "field")
                    .put("inboundTag", JSONArray().put("socks-in-$index"))
                    .put("outboundTag", "proxy-$index"),
            )
        }
        rules.put(
            JSONObject()
                .put("type", "field")
                .put("inboundTag", JSONArray().put("dns-out"))
                // Chain: DNS (DoH) through the hop, never
                // direct beside a live tunnel.
                .put(
                    "outboundTag",
                    if (chainSocksPort != null) "chain" else "direct",
                ),
        )
        if (chainSocksPort != null) {
            outbounds.put(
                JSONObject()
                    .put("tag", "chain")
                    .put("protocol", "socks")
                    .put(
                        "settings",
                        JSONObject().put(
                            "servers",
                            JSONArray().put(
                                JSONObject()
                                    .put("address", "127.0.0.1")
                                    .put("port", chainSocksPort),
                            ),
                        ),
                    ),
            )
        }
        outbounds
            .put(JSONObject().put("tag", "direct").put("protocol", "freedom"))
            .put(JSONObject().put("tag", "block").put("protocol", "blackhole"))
        root.put("inbounds", inbounds)
        root.put("outbounds", outbounds)
        root.put(
            "routing",
            JSONObject().put("domainStrategy", "AsIs").put("rules", rules),
        )
        return root.toString()
    }
}
