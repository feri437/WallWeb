package app.wallweb.vpn.configs

import android.util.Base64
import org.json.JSONObject
import java.net.URI
import java.net.URLDecoder

/**
 * One public V2Ray config link (Farham's explicit order 2026-12-12:
 * «یه بخش اضافه کن واسه کانفیگ v2ray که از سایت‌های مختلف بگیره»).
 * This section is the ONE exception to the free-methods-only rule;
 * configs are fetched live from public sources, never bundled.
 */
data class V2RayConfig(
    val link: String,
    val protocol: String, // vless | vmess | trojan | ss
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
    val network: String = "tcp", // tcp|ws|grpc|httpupgrade|xhttp|kcp|quic
    val security: String = "none", // none|tls|reality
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
) {
    /** Dedupe key: same server+credential+transport = same config. */
    val dedupeKey: String
        get() = listOf(
            protocol, server.lowercase(), port, uuid, password,
            network, security, sni, path, serviceName,
        ).joinToString("|")

    val isIpServer: Boolean
        get() = server.matches(Regex("""\d{1,3}(\.\d{1,3}){3}""")) ||
            server.contains(":")
}

object V2RayConfigParser {

    private val linkRegex = Regex(
        """(vless|vmess|trojan|ss)://[^\s"'<>]+""",
        RegexOption.IGNORE_CASE,
    )

    /** Extract + parse every config link in a text blob (sub body). */
    fun parseAll(text: String, source: String): List<V2RayConfig> {
        val decoded = maybeBase64Decode(text)
        return linkRegex.findAll(decoded)
            .mapNotNull { parse(it.value.trim().trimEnd(',', ';'), source) }
            .toList()
    }

    /** Subscription bodies are often one base64 blob of links. */
    fun maybeBase64Decode(text: String): String {
        val trimmed = text.trim()
        if (trimmed.contains("://")) return text
        val compact = trimmed.replace(Regex("\\s"), "")
        if (compact.length < 40) return text
        return try {
            val bytes = Base64.decode(
                compact,
                Base64.DEFAULT or Base64.NO_WRAP,
            )
            val decoded = String(bytes, Charsets.UTF_8)
            if (decoded.contains("://")) decoded else text
        } catch (_: Throwable) {
            try {
                val padded = compact + "=".repeat((4 - compact.length % 4) % 4)
                val bytes = Base64.decode(padded, Base64.URL_SAFE or Base64.NO_WRAP)
                val decoded = String(bytes, Charsets.UTF_8)
                if (decoded.contains("://")) decoded else text
            } catch (_: Throwable) {
                text
            }
        }
    }

    fun parse(link: String, source: String): V2RayConfig? = try {
        when {
            link.startsWith("vless://", true) -> parseVlessLike(link, source, "vless")
            link.startsWith("trojan://", true) -> parseVlessLike(link, source, "trojan")
            link.startsWith("vmess://", true) -> parseVmess(link, source)
            link.startsWith("ss://", true) -> parseSs(link, source)
            else -> null
        }
    } catch (_: Throwable) {
        null
    }

    private fun queryParams(query: String?): Map<String, String> {
        if (query.isNullOrEmpty()) return emptyMap()
        return query.split("&").mapNotNull { pair ->
            val idx = pair.indexOf('=')
            if (idx <= 0) null else {
                val key = URLDecoder.decode(pair.substring(0, idx), "UTF-8")
                val value = URLDecoder.decode(pair.substring(idx + 1), "UTF-8")
                key.lowercase() to value
            }
        }.toMap()
    }

    private fun fragmentName(uri: URI, fallback: String): String {
        val raw = uri.rawFragment ?: return fallback
        val decoded = try {
            URLDecoder.decode(raw, "UTF-8")
        } catch (_: Throwable) {
            raw
        }
        return decoded.trim().ifEmpty { fallback }
    }

    private fun parseVlessLike(link: String, source: String, protocol: String): V2RayConfig? {
        val uri = URI(link)
        val server = uri.host ?: return null
        val port = if (uri.port > 0) uri.port else 443
        val credential = uri.userInfo?.let {
            try { URLDecoder.decode(it, "UTF-8") } catch (_: Throwable) { it }
        } ?: return null
        if (credential.isEmpty()) return null
        val q = queryParams(uri.rawQuery)
        val security = (q["security"] ?: if (protocol == "trojan") "tls" else "none")
            .lowercase()
        return V2RayConfig(
            link = link,
            protocol = protocol,
            name = fragmentName(uri, "$protocol $server"),
            server = server,
            port = port,
            source = source,
            uuid = if (protocol == "vless") credential else "",
            password = if (protocol == "trojan") credential else "",
            network = (q["type"] ?: "tcp").lowercase(),
            security = security,
            sni = q["sni"] ?: q["peer"] ?: "",
            host = q["host"] ?: "",
            path = q["path"] ?: "",
            serviceName = q["servicename"] ?: q["service_name"] ?: "",
            flow = q["flow"] ?: "",
            fingerprint = q["fp"] ?: "",
            publicKey = q["pbk"] ?: "",
            shortId = q["sid"] ?: "",
            spiderX = q["spx"] ?: "",
            headerType = q["headertype"] ?: "",
            alpn = q["alpn"] ?: "",
            allowInsecure = q["allowinsecure"] == "1" ||
                q["allowinsecure"].equals("true", true),
        )
    }

    private fun parseVmess(link: String, source: String): V2RayConfig? {
        val body = link.substringAfter("://").substringBefore("#")
        val jsonText = try {
            val padded = body + "=".repeat((4 - body.length % 4) % 4)
            String(
                Base64.decode(padded, Base64.DEFAULT or Base64.NO_WRAP),
                Charsets.UTF_8,
            )
        } catch (_: Throwable) {
            try {
                val padded = body + "=".repeat((4 - body.length % 4) % 4)
                String(
                    Base64.decode(padded, Base64.URL_SAFE or Base64.NO_WRAP),
                    Charsets.UTF_8,
                )
            } catch (_: Throwable) {
                return null
            }
        }
        val json = JSONObject(jsonText)
        val server = json.optString("add").trim()
        val port = json.optString("port").toIntOrNull()
            ?: json.optInt("port", 0)
        val uuid = json.optString("id").trim()
        if (server.isEmpty() || port <= 0 || uuid.isEmpty()) return null
        val tls = json.optString("tls").lowercase()
        return V2RayConfig(
            link = link,
            protocol = "vmess",
            name = json.optString("ps").trim().ifEmpty { "vmess $server" },
            server = server,
            port = port,
            source = source,
            uuid = uuid,
            method = json.optString("scy", "auto").ifEmpty { "auto" },
            alterId = json.optString("aid").toIntOrNull() ?: json.optInt("aid", 0),
            network = json.optString("net", "tcp").lowercase().ifEmpty { "tcp" },
            security = if (tls == "tls" || tls == "reality") tls else "none",
            sni = json.optString("sni"),
            host = json.optString("host"),
            path = json.optString("path"),
            serviceName = json.optString("path").takeIf {
                json.optString("net") == "grpc"
            } ?: "",
            fingerprint = json.optString("fp"),
            headerType = json.optString("type"),
            alpn = json.optString("alpn"),
        )
    }

    private fun parseSs(link: String, source: String): V2RayConfig? {
        // ss://base64(method:password)@host:port#name  (SIP002)
        // ss://base64(method:password@host:port)#name  (legacy)
        val uri = URI(link)
        val name = fragmentName(uri, "ss")
        val host = uri.host
        if (host != null && uri.port > 0 && uri.userInfo != null) {
            val userInfo = try {
                URLDecoder.decode(uri.userInfo, "UTF-8")
            } catch (_: Throwable) {
                uri.userInfo
            }
            val decoded = if (userInfo.contains(":")) {
                userInfo
            } else {
                val padded = userInfo + "=".repeat((4 - userInfo.length % 4) % 4)
                try {
                    String(
                        Base64.decode(padded, Base64.URL_SAFE or Base64.NO_WRAP),
                        Charsets.UTF_8,
                    )
                } catch (_: Throwable) {
                    String(
                        Base64.decode(padded, Base64.DEFAULT or Base64.NO_WRAP),
                        Charsets.UTF_8,
                    )
                }
            }
            val idx = decoded.indexOf(':')
            if (idx <= 0) return null
            val q = queryParams(uri.rawQuery)
            return V2RayConfig(
                link = link,
                protocol = "ss",
                name = name,
                server = host,
                port = uri.port,
                source = source,
                method = decoded.substring(0, idx),
                password = decoded.substring(idx + 1),
                network = "tcp",
                security = "none",
                // plugin= obfs/v2ray-plugin not supported by plain ss outbound
                headerType = q["plugin"] ?: "",
            )
        }
        val body = link.substringAfter("://").substringBefore("#")
            .substringBefore("?")
        val padded = body + "=".repeat((4 - body.length % 4) % 4)
        val decoded = try {
            String(
                Base64.decode(padded, Base64.DEFAULT or Base64.NO_WRAP),
                Charsets.UTF_8,
            )
        } catch (_: Throwable) {
            String(
                Base64.decode(padded, Base64.URL_SAFE or Base64.NO_WRAP),
                Charsets.UTF_8,
            )
        }
        // method:password@host:port
        val at = decoded.lastIndexOf('@')
        if (at <= 0) return null
        val cred = decoded.substring(0, at)
        val hostPort = decoded.substring(at + 1)
        val colon = cred.indexOf(':')
        val portColon = hostPort.lastIndexOf(':')
        if (colon <= 0 || portColon <= 0) return null
        val port = hostPort.substring(portColon + 1).toIntOrNull() ?: return null
        return V2RayConfig(
            link = link,
            protocol = "ss",
            name = name,
            server = hostPort.substring(0, portColon).trim('[', ']'),
            port = port,
            source = source,
            method = cred.substring(0, colon),
            password = cred.substring(colon + 1),
        )
    }
}
