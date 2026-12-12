package app.wallweb.vpn.amneziawg

import android.util.Base64
import app.wallweb.vpn.DiagLog
import app.wallweb.vpn.HttpBody
import app.wallweb.vpn.dns.ResolverRacer
import org.json.JSONObject
import java.net.URL
import java.time.Instant
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLParameters
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

/**
 * One persisted WARP device identity for the AmneziaWG
 * method. The private key is generated on-device and never
 * sent anywhere; only its public half is registered.
 */
data class WarpDevice(
    val id: String,
    val token: String,
    val privateKeyB64: String,
    val peerPublicKeyB64: String,
    val addressV4: String,
    val addressV6: String,
) {
    fun toJson(): String = JSONObject()
        .put("id", id)
        .put("token", token)
        .put("privateKey", privateKeyB64)
        .put("peerPublicKey", peerPublicKeyB64)
        .put("addressV4", addressV4)
        .put("addressV6", addressV6)
        .toString()

    companion object {
        fun fromJson(text: String): WarpDevice? = try {
            val o = JSONObject(text)
            WarpDevice(
                id = o.getString("id"),
                token = o.getString("token"),
                privateKeyB64 = o.getString("privateKey"),
                peerPublicKeyB64 = o.getString("peerPublicKey"),
                addressV4 = o.getString("addressV4"),
                addressV6 = o.optString("addressV6"),
            ).takeIf {
                it.id.isNotBlank() && it.token.isNotBlank() &&
                    it.addressV4.isNotBlank()
            }
        } catch (_: Throwable) {
            null
        }
    }
}

/**
 * Registers ONE WARP device through the same client API the
 * official WARP clients use (api.cloudflareclient.com), the
 * way wgcf / ByeByeRKN do. Why a separate device instead of
 * reusing Aether's identity files: aether.toml is the Aether
 * core's private format, its WG identity is shared with the
 * --wg candidate, and enrolling a MASQUE key replaces a
 * device's WireGuard key — coupling AmneziaWG to that file
 * risks breaking both. One extra free device per install,
 * persisted forever, never re-registered in a loop
 * (Cloudflare rate-limits registrations).
 *
 * Hosts: api.cloudflareclient.com first, then
 * zero-trust-client.cloudflareclient.com (same API; passes
 * some SNI filters that drop the first). Each host is tried
 * by name (system DNS) and then by DoH-resolved IP with SNI
 * + hostname verification, because filtered DNS is the
 * normal case on the target networks. Blocking — IO thread.
 */
object WarpRegistration {

    private const val API_VERSION = "v0i1909051800"
    private val HOSTS = listOf(
        "api.cloudflareclient.com",
        "zero-trust-client.cloudflareclient.com",
    )

    /**
     * Register a fresh device. [deadlineMs] bounds the whole
     * attempt. Returns null on failure (caller fails the
     * candidate honestly; no retry loop here).
     */
    fun register(deadlineMs: Long): WarpDevice? {
        val privateKey = X25519.generatePrivateKey()
        val publicKey = X25519.publicKey(privateKey)
        val privateB64 = Base64.encodeToString(privateKey, Base64.NO_WRAP)
        val publicB64 = Base64.encodeToString(publicKey, Base64.NO_WRAP)
        for (host in HOSTS) {
            if (System.currentTimeMillis() >= deadlineMs) break
            val device = registerVia(host, publicB64, privateB64, deadlineMs)
            if (device != null) {
                DiagLog.log("amneziawg warp device registered", "host=$host")
                return device
            }
        }
        DiagLog.log("amneziawg warp registration failed")
        return null
    }

    private fun registerVia(
        host: String,
        publicB64: String,
        privateB64: String,
        deadlineMs: Long,
    ): WarpDevice? {
        // POST /reg then PATCH /reg/{id} warp_enabled=true,
        // the official-client sequence. The PATCH response
        // carries the peer key + assigned addresses.
        val regBody = JSONObject()
            .put("install_id", "")
            .put("tos", Instant.now().toString())
            .put("key", publicB64)
            .put("fcm_token", "")
            .put("type", "ios")
            .put("locale", "en_US")
            .toString()
        val reg = call(host, "POST", "reg", regBody, null, deadlineMs)
            ?: return null
        val result = reg.optJSONObject("result") ?: reg
        val id = result.optString("id")
        val token = result.optString("token")
        if (id.isBlank() || token.isBlank()) return null
        val patch = call(
            host, "PATCH", "reg/$id",
            JSONObject().put("warp_enabled", true).toString(),
            token, deadlineMs,
        ) ?: return null
        val config = (patch.optJSONObject("result") ?: patch)
            .optJSONObject("config") ?: return null
        val peer = config.optJSONArray("peers")?.optJSONObject(0)
            ?: return null
        val addresses = config.optJSONObject("interface")
            ?.optJSONObject("addresses") ?: return null
        val peerKey = peer.optString("public_key")
        val v4 = addresses.optString("v4")
        if (peerKey.isBlank() || v4.isBlank()) return null
        return WarpDevice(
            id = id,
            token = token,
            privateKeyB64 = privateB64,
            peerPublicKeyB64 = peerKey,
            addressV4 = v4,
            addressV6 = addresses.optString("v6"),
        )
    }

    /**
     * One API call: by hostname first, then by DoH-resolved
     * IP (SNI + cert verified against the hostname). An HTTP
     * error answer stops the fallback — another route will
     * not change a server refusal (e.g. rate limit).
     */
    private fun call(
        host: String,
        method: String,
        path: String,
        body: String,
        token: String?,
        deadlineMs: Long,
    ): JSONObject? {
        val byName = callUrl(
            "https://$host/$API_VERSION/$path", host,
            method, body, token, deadlineMs,
        )
        if (byName != null) return byName
        if (System.currentTimeMillis() >= deadlineMs) return null
        val ips = try {
            ResolverRacer.resolveA(
                host,
                timeoutMs = minOf(
                    6_000L,
                    (deadlineMs - System.currentTimeMillis())
                        .coerceAtLeast(0),
                ),
            )
        } catch (_: Throwable) {
            emptyList()
        }
        for (ip in ips.take(2)) {
            if (System.currentTimeMillis() >= deadlineMs) break
            val byIp = callUrl(
                "https://$ip/$API_VERSION/$path", host,
                method, body, token, deadlineMs,
            )
            if (byIp != null) return byIp
        }
        return null
    }

    private fun callUrl(
        urlText: String,
        host: String,
        method: String,
        body: String,
        token: String?,
        deadlineMs: Long,
    ): JSONObject? {
        val remaining = deadlineMs - System.currentTimeMillis()
        if (remaining < 500) return null
        return try {
            val conn = URL(urlText).openConnection()
                as HttpsURLConnection
            conn.connectTimeout = minOf(6_000L, remaining).toInt()
            conn.readTimeout = minOf(8_000L, remaining).toInt()
            conn.requestMethod = method
            conn.doOutput = true
            conn.setRequestProperty("Content-Type", "application/json")
            conn.setRequestProperty("User-Agent", "CloudflareWarp/1.0")
            conn.setRequestProperty("Host", host)
            if (token != null) {
                conn.setRequestProperty("Authorization", "Bearer $token")
            }
            if (!urlText.startsWith("https://$host/")) {
                // IP URL: SNI + hostname verification against
                // the real API host (same pattern as
                // ResolverRacer.dohQuery).
                val defaultFactory = SSLSocketFactory.getDefault()
                    as SSLSocketFactory
                conn.sslSocketFactory =
                    object : SSLSocketFactory() {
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
                            ) as SSLSocket
                            socket.sslParameters =
                                SSLParameters().apply {
                                    serverNames =
                                        listOf(SNIHostName(host))
                                }
                            return socket
                        }
                        override fun createSocket(
                            h: String, port: Int,
                        ) = defaultFactory.createSocket(h, port)
                        override fun createSocket(
                            h: String, port: Int,
                            localHost: java.net.InetAddress,
                            localPort: Int,
                        ) = defaultFactory.createSocket(
                            h, port, localHost, localPort,
                        )
                        override fun createSocket(
                            address: java.net.InetAddress, port: Int,
                        ) = defaultFactory.createSocket(address, port)
                        override fun createSocket(
                            address: java.net.InetAddress, port: Int,
                            localAddress: java.net.InetAddress,
                            localPort: Int,
                        ) = defaultFactory.createSocket(
                            address, port, localAddress, localPort,
                        )
                    }
                conn.hostnameVerifier =
                    javax.net.ssl.HostnameVerifier { _, session ->
                        HttpsURLConnection
                            .getDefaultHostnameVerifier()
                            .verify(host, session)
                    }
            }
            val (code, text) = HttpBody.withDeadline(conn, deadlineMs) {
                conn.outputStream.use {
                    it.write(body.toByteArray(Charsets.UTF_8))
                }
                val code = conn.responseCode
                val stream = if (code in 200..299) {
                    conn.inputStream
                } else {
                    conn.errorStream
                }
                val text = if (stream != null) {
                    HttpBody.readText(conn, deadlineMs, 65_536, stream)
                } else {
                    null
                }
                code to text
            }
            if (code !in 200..299 || text == null) {
                DiagLog.log(
                    "amneziawg warp api http $code",
                    "host=$host method=$method",
                )
                return null
            }
            JSONObject(text)
        } catch (t: Throwable) {
            DiagLog.log(
                "amneziawg warp api call failed",
                "host=$host method=$method err=${t.javaClass.simpleName}",
            )
            null
        }
    }
}
