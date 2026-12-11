package app.wallweb.vpn.configs

import org.json.JSONArray
import org.json.JSONObject

/**
 * Builds an Xray-core JSON config: SOCKS5 inbound on localhost (our
 * Tun2Socks feeds it, same pattern as Aether/Tor) + one proxy outbound
 * from the public config link + freedom direct for completeness.
 */
object XrayConfigBuilder {

    fun build(config: V2RayConfig, socksPort: Int): String {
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
            "outbounds",
            JSONArray()
                .put(proxyOutbound(config))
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
                    JSONArray().put(
                        JSONObject()
                            .put("type", "field")
                            .put("inboundTag", JSONArray().put("socks-in"))
                            .put("outboundTag", "proxy"),
                    ),
                ),
        )
        return root.toString()
    }

    private fun proxyOutbound(config: V2RayConfig): JSONObject {
        val outbound = JSONObject()
            .put("tag", "proxy")
            .put("protocol", config.protocol)
        when (config.protocol) {
            "vless" -> outbound.put(
                "settings",
                JSONObject().put(
                    "vnext",
                    JSONArray().put(
                        JSONObject()
                            .put("address", config.server)
                            .put("port", config.port)
                            .put(
                                "users",
                                JSONArray().put(
                                    JSONObject()
                                        .put("id", config.uuid)
                                        .put("encryption", "none")
                                        .apply {
                                            if (config.flow.isNotEmpty()) {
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
                            .put("address", config.server)
                            .put("port", config.port)
                            .put(
                                "users",
                                JSONArray().put(
                                    JSONObject()
                                        .put("id", config.uuid)
                                        .put("alterId", config.alterId)
                                        .put(
                                            "security",
                                            config.method.ifEmpty { "auto" },
                                        ),
                                ),
                            ),
                    ),
                ),
            )
            "trojan" -> outbound.put(
                "settings",
                JSONObject().put(
                    "servers",
                    JSONArray().put(
                        JSONObject()
                            .put("address", config.server)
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
                            .put("address", config.server)
                            .put("port", config.port)
                            .put("method", config.method)
                            .put("password", config.password),
                    ),
                ),
            )
        }
        outbound.put("streamSettings", streamSettings(config))
        return outbound
    }

    private fun streamSettings(config: V2RayConfig): JSONObject {
        val network = when (config.network) {
            "ws", "websocket" -> "ws"
            "grpc" -> "grpc"
            "httpupgrade" -> "httpupgrade"
            "xhttp", "splithttp" -> "xhttp"
            "kcp" -> "kcp"
            "quic" -> "quic"
            "http", "h2" -> "http"
            else -> "tcp"
        }
        val stream = JSONObject()
            .put("network", network)
            .put("security", config.security)
        when (network) {
            "ws" -> stream.put(
                "wsSettings",
                JSONObject()
                    .put("path", config.path.ifEmpty { "/" })
                    .apply {
                        if (config.host.isNotEmpty()) {
                            put(
                                "headers",
                                JSONObject().put("Host", config.host),
                            )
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
                    .put("multiMode", false),
            )
            "httpupgrade" -> stream.put(
                "httpupgradeSettings",
                JSONObject()
                    .put("path", config.path.ifEmpty { "/" })
                    .apply {
                        if (config.host.isNotEmpty()) put("host", config.host)
                    },
            )
            "xhttp" -> stream.put(
                "xhttpSettings",
                JSONObject()
                    .put("path", config.path.ifEmpty { "/" })
                    .apply {
                        if (config.host.isNotEmpty()) put("host", config.host)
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
                                        .put("path", JSONArray().put(config.path.ifEmpty { "/" }))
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
        when (config.security) {
            "tls" -> stream.put(
                "tlsSettings",
                JSONObject()
                    .put(
                        "serverName",
                        config.sni.ifEmpty { config.host }
                            .ifEmpty { config.server },
                    )
                    .put("allowInsecure", config.allowInsecure)
                    .apply {
                        // fp=chrome convention: empty fingerprint on WS
                        // links gets chrome (Farham's standing rule).
                        val fp = config.fingerprint.ifEmpty {
                            if (network == "ws") "chrome" else ""
                        }
                        if (fp.isNotEmpty()) put("fingerprint", fp)
                        if (config.alpn.isNotEmpty()) {
                            put(
                                "alpn",
                                JSONArray(
                                    config.alpn.split(",").map { it.trim() },
                                ),
                            )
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
                    .put("fingerprint", config.fingerprint.ifEmpty { "chrome" })
                    .put("publicKey", config.publicKey)
                    .put("shortId", config.shortId)
                    .apply {
                        if (config.spiderX.isNotEmpty()) {
                            put("spiderX", config.spiderX)
                        }
                    },
            )
        }
        return stream
    }
}
