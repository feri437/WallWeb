package app.wallweb.vpn.amneziawg

import android.util.Base64
import app.wallweb.vpn.DiagLog
import app.wallweb.vpn.HttpBody
import app.wallweb.vpn.dns.ResolverRacer
import org.json.JSONObject
import java.io.File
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
                // Full shape check (cores audit PART A): a
                // parseable-but-truncated identity (bad key,
                // non-IP address) used to pass here and then
                // fail in the core on every start forever,
                // never re-registering.
                it.id.isNotBlank() && it.token.isNotBlank() &&
                    isKeyB64(it.privateKeyB64) &&
                    isKeyB64(it.peerPublicKeyB64) &&
                    isIpv4(it.addressV4) &&
                    (it.addressV6.isBlank() ||
                        ":" in it.addressV6)
            }
        } catch (_: Throwable) {
            null
        }

        internal fun isKeyB64(value: String): Boolean = try {
            Base64.decode(value, Base64.NO_WRAP).size == 32
        } catch (_: Throwable) {
            false
        }

        internal fun isIpv4(value: String): Boolean {
            val parts = value.split(".")
            return parts.size == 4 && parts.all {
                it.isNotEmpty() && it.all { c -> c.isDigit() } &&
                    (it.toIntOrNull() ?: -1) in 0..255
            }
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
     * Pending registration state, persisted in
     * [pendingFile] BEFORE the first POST and updated the
     * moment the POST returns an id/token (cores audit
     * PART A, idempotency residual). The old flow kept
     * everything in memory: a PATCH failure, a lost POST
     * response, a process death, or a failed device.json
     * write each made the next attempt POST /reg again
     * and mint another WARP device (up to 2 hosts x 3
     * routes = 6 devices per attempt), burning the
     * registration rate limit. Now:
     *  - the keypair is generated once and reused;
     *  - once id/token exist, retries only PATCH
     *    (warp_enabled=true is idempotent);
     *  - a POST whose outcome is ambiguous (request sent,
     *    response lost) or definitively refused (HTTP
     *    4xx/429) is never retried on another route/host
     *    in the same attempt — only pre-send failures
     *    (DNS/connect/TLS, the filtered-network case)
     *    fall through to the next route/host;
     *  - the completed device is written to the pending
     *    file too, so a failed device.json persist still
     *    promotes without any network call.
     * Honest limit: if a POST lands server-side but its
     * response is lost, no client-side state can recover
     * that device id; the next attempt reuses the same
     * keypair and may mint one extra device. That is the
     * floor without a server idempotency key.
     */
    private data class Pending(
        val privateB64: String,
        val publicB64: String,
        var id: String = "",
        var token: String = "",
    )

    private fun loadPending(file: File?): Pending? = try {
        if (file == null || !file.exists()) {
            null
        } else {
            val o = JSONObject(file.readText())
            val priv = o.optString("privateKey")
            val pub = o.optString("publicKey")
            if (WarpDevice.isKeyB64(priv) &&
                WarpDevice.isKeyB64(pub)
            ) {
                Pending(
                    priv, pub,
                    o.optString("id"), o.optString("token"),
                )
            } else {
                null
            }
        }
    } catch (_: Throwable) {
        null
    }

    private fun savePending(
        file: File?, pending: Pending, device: WarpDevice? = null,
    ) {
        if (file == null) return
        try {
            val o = JSONObject()
                .put("privateKey", pending.privateB64)
                .put("publicKey", pending.publicB64)
                .put("id", pending.id)
                .put("token", pending.token)
            if (device != null) {
                // Complete device in pending too: promotion
                // after a failed device.json write needs
                // no network (WarpDevice.fromJson shape).
                o.put("peerPublicKey", device.peerPublicKeyB64)
                    .put("addressV4", device.addressV4)
                    .put("addressV6", device.addressV6)
            }
            val tmp = File(file.parentFile, file.name + ".tmp")
            tmp.writeText(o.toString())
            if (!tmp.renameTo(file)) {
                // rename over an existing file can fail on
                // some filesystems; fall back to direct write.
                file.writeText(o.toString())
                tmp.delete()
            }
        } catch (t: Throwable) {
            DiagLog.log(
                "amneziawg pending persist failed",
                t.javaClass.simpleName,
            )
        }
    }

    /**
     * Register (or resume registering) the one device.
     * [deadlineMs] bounds the whole attempt. Returns null
     * on failure; pending state survives for the next
     * attempt. Blocking — IO thread.
     */
    fun register(deadlineMs: Long, pendingFile: File?): WarpDevice? {
        val pending = loadPending(pendingFile) ?: run {
            val privateKey = X25519.generatePrivateKey()
            val fresh = Pending(
                Base64.encodeToString(
                    privateKey, Base64.NO_WRAP,
                ),
                Base64.encodeToString(
                    X25519.publicKey(privateKey), Base64.NO_WRAP,
                ),
            )
            // Persist BEFORE any POST: process death after
            // this point resumes with the same keypair.
            savePending(pendingFile, fresh)
            fresh
        }
        // One re-register cycle is allowed when the server
        // says the pending device is gone (PATCH 401/403/
        // 404): clear id/token and POST once more.
        var reregistered = false
        while (true) {
            if (pending.id.isBlank() || pending.token.isBlank()) {
                if (!postReg(pending, pendingFile, deadlineMs)) {
                    DiagLog.log(
                        "amneziawg warp registration failed",
                    )
                    return null
                }
            }
            when (val patched = patchReg(pending, deadlineMs)) {
                is PatchResult.Done -> {
                    savePending(pendingFile, pending, patched.device)
                    DiagLog.log("amneziawg warp device registered")
                    return patched.device
                }
                PatchResult.DeviceGone -> {
                    if (reregistered) return null
                    reregistered = true
                    DiagLog.log(
                        "amneziawg pending device gone, " +
                            "re-registering once",
                    )
                    pending.id = ""
                    pending.token = ""
                    savePending(pendingFile, pending)
                }
                PatchResult.Failed -> {
                    // id/token stay persisted: the next
                    // attempt resumes at PATCH, no new device.
                    DiagLog.log(
                        "amneziawg warp enable failed, " +
                            "pending device kept",
                    )
                    return null
                }
            }
        }
    }

    /** POST /reg across hosts/routes, idempotency-aware.
     *  True when pending.id/token are set (and persisted). */
    private fun postReg(
        pending: Pending, pendingFile: File?, deadlineMs: Long,
    ): Boolean {
        val regBody = JSONObject()
            .put("install_id", "")
            .put("tos", Instant.now().toString())
            .put("key", pending.publicB64)
            .put("fcm_token", "")
            .put("type", "ios")
            .put("locale", "en_US")
            .toString()
        for (host in HOSTS) {
            if (System.currentTimeMillis() >= deadlineMs) break
            when (val r = call(
                host, "POST", "reg", regBody, null, deadlineMs,
                idempotent = false,
            )) {
                is CallResult.Ok -> {
                    val result = r.json.optJSONObject("result")
                        ?: r.json
                    val id = result.optString("id")
                    val token = result.optString("token")
                    if (id.isBlank() || token.isBlank()) {
                        // 2xx without id/token: a device may
                        // exist server-side; do not POST again
                        // this attempt.
                        DiagLog.log(
                            "amneziawg warp reg answer " +
                                "missing id/token",
                        )
                        return false
                    }
                    pending.id = id
                    pending.token = token
                    // Persist before PATCH: from here on,
                    // every retry is PATCH-only.
                    savePending(pendingFile, pending)
                    return true
                }
                CallResult.PreSendFailure -> continue
                CallResult.Ambiguous, CallResult.Refused,
                CallResult.DeviceGone -> {
                    // Sent-but-lost or refused (incl. 429):
                    // another route/host POST would mint an
                    // extra device or deepen a rate limit.
                    return false
                }
            }
        }
        return false
    }

    private sealed interface PatchResult {
        data class Done(val device: WarpDevice) : PatchResult
        data object DeviceGone : PatchResult
        data object Failed : PatchResult
    }

    /** PATCH /reg/{id} warp_enabled=true across hosts.
     *  Idempotent, so every route/host may be tried. */
    private fun patchReg(
        pending: Pending, deadlineMs: Long,
    ): PatchResult {
        var gone = false
        for (host in HOSTS) {
            if (System.currentTimeMillis() >= deadlineMs) break
            val r = call(
                host, "PATCH", "reg/${pending.id}",
                JSONObject().put("warp_enabled", true).toString(),
                pending.token, deadlineMs, idempotent = true,
            )
            when (r) {
                is CallResult.Ok -> {
                    val config = (r.json.optJSONObject("result")
                        ?: r.json).optJSONObject("config")
                    val peer = config?.optJSONArray("peers")
                        ?.optJSONObject(0)
                    val addresses = config
                        ?.optJSONObject("interface")
                        ?.optJSONObject("addresses")
                    val peerKey = peer?.optString("public_key")
                        .orEmpty()
                    val v4 = addresses?.optString("v4").orEmpty()
                    if (WarpDevice.isKeyB64(peerKey) &&
                        WarpDevice.isIpv4(v4)
                    ) {
                        return PatchResult.Done(
                            WarpDevice(
                                id = pending.id,
                                token = pending.token,
                                privateKeyB64 = pending.privateB64,
                                peerPublicKeyB64 = peerKey,
                                addressV4 = v4,
                                addressV6 = addresses
                                    ?.optString("v6").orEmpty(),
                            ),
                        )
                    }
                    // Malformed config: try the other host,
                    // device itself is not lost.
                }
                CallResult.DeviceGone -> gone = true
                else -> Unit
            }
        }
        return if (gone) PatchResult.DeviceGone
        else PatchResult.Failed
    }

    private sealed interface CallResult {
        data class Ok(val json: JSONObject) : CallResult
        /** Never reached the server (DNS/connect/TLS):
         *  safe to try another route/host even for POST. */
        data object PreSendFailure : CallResult
        /** Request sent, outcome unknown: a POST may have
         *  created a device. Never retry the POST. */
        data object Ambiguous : CallResult
        /** Definitive HTTP refusal (4xx incl. 429). */
        data object Refused : CallResult
        /** PATCH says the pending device no longer exists. */
        data object DeviceGone : CallResult
    }

    /**
     * One API call: by hostname first, then by DoH-resolved
     * IP (SNI + cert verified against the hostname).
     * Route fallback only when safe: pre-send failure, or
     * an idempotent method. (The old code fell back on
     * every failure, including HTTP refusals and lost POST
     * responses — each fallback POST minted a device.)
     */
    private fun call(
        host: String,
        method: String,
        path: String,
        body: String,
        token: String?,
        deadlineMs: Long,
        idempotent: Boolean,
    ): CallResult {
        val byName = callUrl(
            "https://$host/$API_VERSION/$path", host,
            method, body, token, deadlineMs, idempotent,
        )
        if (byName !is CallResult.PreSendFailure &&
            !(idempotent && byName !is CallResult.Ok &&
                byName !is CallResult.DeviceGone)
        ) {
            return byName
        }
        if (System.currentTimeMillis() >= deadlineMs) {
            return byName
        }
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
        var last: CallResult = byName
        for (ip in ips.take(2)) {
            if (System.currentTimeMillis() >= deadlineMs) break
            val byIp = callUrl(
                "https://$ip/$API_VERSION/$path", host,
                method, body, token, deadlineMs, idempotent,
            )
            last = byIp
            if (byIp is CallResult.Ok ||
                byIp is CallResult.DeviceGone ||
                (!idempotent &&
                    byIp !is CallResult.PreSendFailure)
            ) {
                return byIp
            }
        }
        return last
    }

    private fun callUrl(
        urlText: String,
        host: String,
        method: String,
        body: String,
        token: String?,
        deadlineMs: Long,
        idempotent: Boolean,
    ): CallResult {
        val remaining = deadlineMs - System.currentTimeMillis()
        if (remaining < 500) return CallResult.PreSendFailure
        // Phase tracking for idempotency: failures before
        // the body write starts never reached the server;
        // failures after it may have created a device.
        var sent = false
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
                // getOutputStream connects (DNS/TCP/TLS);
                // only once it returns does writing begin.
                val out = conn.outputStream
                sent = true
                out.use {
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
                return when {
                    idempotent && code in setOf(401, 403, 404) ->
                        CallResult.DeviceGone
                    code in 400..499 -> CallResult.Refused
                    // 5xx / unreadable body on a 2xx: the
                    // request was processed or may have
                    // been; a POST must not be repeated.
                    idempotent -> CallResult.PreSendFailure
                    else -> CallResult.Ambiguous
                }
            }
            CallResult.Ok(JSONObject(text))
        } catch (t: Throwable) {
            DiagLog.log(
                "amneziawg warp api call failed",
                "host=$host method=$method " +
                    "sent=$sent err=${t.javaClass.simpleName}",
            )
            if (sent && !idempotent) {
                CallResult.Ambiguous
            } else {
                CallResult.PreSendFailure
            }
        }
    }
}
