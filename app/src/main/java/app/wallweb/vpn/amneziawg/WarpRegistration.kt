package app.wallweb.vpn.amneziawg

import android.util.Base64
import app.wallweb.vpn.DiagLog
import app.wallweb.vpn.dns.ResolverRacer
import org.json.JSONArray
import org.json.JSONObject
import java.io.BufferedInputStream
import java.io.File
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.time.Instant
import java.util.concurrent.Callable
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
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
 * some SNI filters that drop the first).
 *
 * Route order per host (2026-12-13 field log: registration
 * died with SocketException at the 30 s cap): cached API
 * IPs first, then fresh DoH-resolved IPs (direct DNS —
 * system DNS on the target networks is filtered/hijacked
 * and its lookup is not timeout-bounded), system-DNS name
 * only when no IP route exists. Every socket is protected
 * via [socketProtector] before connect, so registration
 * never rides the TUN it is trying to replace during
 * failover. Per-attempt timeouts are short (connect
 * 3.5 s / handshake 5 s / read 6 s) and each host gets a
 * sub-deadline, so alternate endpoints actually get tried
 * inside the budget instead of the first dead route
 * eating it. Resolved IPs are cached (memory + file,
 * 7 d) next to the pending identity; the completed
 * device itself is cached forever by the caller.
 * Blocking — IO thread.
 */
object WarpRegistration {

    private const val API_VERSION = "v0i1909051800"
    private val HOSTS = listOf(
        "api.cloudflareclient.com",
        "zero-trust-client.cloudflareclient.com",
    )

    /** VpnService.protect hook, set by the service. */
    @Volatile
    var socketProtector: ((Socket) -> Boolean)? = null

    private const val CONNECT_TIMEOUT_MS = 3_500L
    private const val HANDSHAKE_TIMEOUT_MS = 5_000L
    private const val READ_TIMEOUT_MS = 6_000L
    private const val IP_CACHE_TTL_MS =
        7L * 24 * 60 * 60 * 1000

    /** host -> (ips, cachedAtMs); file-backed via
     *  [ipCacheFile] so a process death mid-registration
     *  does not re-resolve from zero. */
    private val ipCache =
        java.util.concurrent.ConcurrentHashMap<
            String, Pair<List<String>, Long>>()

    private fun ipCacheFile(pendingFile: File?): File? =
        pendingFile?.parentFile?.let {
            File(it, "warp-api-ips.json")
        }

    private fun cachedIps(
        host: String, pendingFile: File?,
    ): List<String> {
        val now = System.currentTimeMillis()
        ipCache[host]?.let { (ips, at) ->
            if (now - at in 0..IP_CACHE_TTL_MS) return ips
        }
        val file = ipCacheFile(pendingFile) ?: return emptyList()
        return try {
            if (!file.exists()) return emptyList()
            val entry = JSONObject(file.readText())
                .optJSONObject(host) ?: return emptyList()
            val at = entry.optLong("at", 0)
            if (now - at !in 0..IP_CACHE_TTL_MS) {
                return emptyList()
            }
            val array = entry.optJSONArray("ips")
                ?: return emptyList()
            val ips = (0 until array.length())
                .mapNotNull { array.optString(it) }
                .filter { WarpDevice.isIpv4(it) }
            if (ips.isNotEmpty()) ipCache[host] = ips to at
            ips
        } catch (_: Throwable) {
            emptyList()
        }
    }

    private fun rememberIps(
        host: String, ips: List<String>, pendingFile: File?,
    ) {
        val clean = ips.filter { WarpDevice.isIpv4(it) }
            .distinct().take(4)
        if (clean.isEmpty()) return
        val now = System.currentTimeMillis()
        ipCache[host] = clean to now
        val file = ipCacheFile(pendingFile) ?: return
        try {
            val root = if (file.exists()) {
                runCatching {
                    JSONObject(file.readText())
                }.getOrDefault(JSONObject())
            } else {
                JSONObject()
            }
            root.put(
                host,
                JSONObject()
                    .put("at", now)
                    .put("ips", JSONArray(clean)),
            )
            val tmp = File(file.parentFile, file.name + ".tmp")
            tmp.writeText(root.toString())
            if (!tmp.renameTo(file)) {
                file.writeText(root.toString())
                tmp.delete()
            }
        } catch (_: Throwable) {
            // Cache is an optimization; never fail
            // registration over it.
        }
    }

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
                // Reserve 2/5 of the slice for the PATCH:
                // a POST that succeeds at the deadline left
                // the enable call no time and the route
                // failed with a registered-but-unusable
                // pending device.
                val now = System.currentTimeMillis()
                val postDeadline = now +
                    (deadlineMs - now).coerceAtLeast(0) * 3 / 5
                if (!postReg(pending, pendingFile, postDeadline)) {
                    DiagLog.log(
                        "amneziawg warp registration failed",
                    )
                    return null
                }
            }
            when (val patched = patchReg(
                pending, pendingFile, deadlineMs,
            )) {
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

    /** Sub-deadline for one host: every host but the last
     *  gets at most 3/5 of what remains, so a dead first
     *  host cannot starve the alternate endpoint (the old
     *  flow handed host 1 the whole budget and host 2 was
     *  never reached inside the cap). */
    private fun hostDeadline(
        deadlineMs: Long, lastHost: Boolean,
    ): Long {
        if (lastHost) return deadlineMs
        val now = System.currentTimeMillis()
        val remaining = deadlineMs - now
        return if (remaining <= 0) deadlineMs
        else now + remaining * 3 / 5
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
        for ((hostIndex, host) in HOSTS.withIndex()) {
            if (System.currentTimeMillis() >= deadlineMs) break
            when (val r = call(
                host, "POST", "reg", regBody, null,
                hostDeadline(
                    deadlineMs, hostIndex == HOSTS.lastIndex,
                ),
                idempotent = false, pendingFile = pendingFile,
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
        pending: Pending, pendingFile: File?,
        deadlineMs: Long,
    ): PatchResult {
        var gone = false
        for ((hostIndex, host) in HOSTS.withIndex()) {
            if (System.currentTimeMillis() >= deadlineMs) break
            val r = call(
                host, "PATCH", "reg/${pending.id}",
                JSONObject().put("warp_enabled", true).toString(),
                pending.token,
                hostDeadline(
                    deadlineMs, hostIndex == HOSTS.lastIndex,
                ),
                idempotent = true, pendingFile = pendingFile,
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
     * One API call across alternate endpoints for [host]:
     * cached IPs, then fresh DoH-resolved IPs (direct DNS,
     * SNI + hostname verification against [host]), then —
     * only when no IP route exists — the hostname via
     * system DNS with a bounded lookup. Route fallback
     * only when safe: pre-send failure, or an idempotent
     * method. (The old code tried the hostname first:
     * filtered/hijacked system DNS hung or sinkholed the
     * attempt, and the DoH-IP fallback rarely got budget.)
     */
    private fun call(
        host: String,
        method: String,
        path: String,
        body: String,
        token: String?,
        deadlineMs: Long,
        idempotent: Boolean,
        pendingFile: File?,
    ): CallResult {
        fun mayFallBack(r: CallResult): Boolean =
            r is CallResult.PreSendFailure ||
                (idempotent && r !is CallResult.Ok &&
                    r !is CallResult.DeviceGone)

        var last: CallResult = CallResult.PreSendFailure
        val tried = mutableSetOf<String>()
        // Cached endpoints first: a retry after a filtered
        // first attempt must not re-resolve from zero.
        for (ip in cachedIps(host, pendingFile).take(2)) {
            if (System.currentTimeMillis() >= deadlineMs) {
                return last
            }
            tried += ip
            val r = callEndpoint(
                ip, host, method, path, body, token,
                deadlineMs, idempotent,
            )
            last = r
            if (!mayFallBack(r)) {
                if (r is CallResult.Ok) {
                    rememberIps(host, listOf(ip), pendingFile)
                }
                return r
            }
        }
        // Fresh direct-DNS resolution (DoH race, cached in
        // ResolverRacer too), bounded so the alternate
        // host still gets its sub-deadline share.
        val resolveBudget = minOf(
            5_000L,
            (deadlineMs - System.currentTimeMillis())
                .coerceAtLeast(0),
        )
        val freshIps = if (resolveBudget >= 800) {
            try {
                ResolverRacer.resolveA(
                    host, timeoutMs = resolveBudget,
                )
            } catch (_: Throwable) {
                emptyList()
            }
        } else {
            emptyList()
        }.filter { WarpDevice.isIpv4(it) }
        if (freshIps.isNotEmpty()) {
            rememberIps(host, freshIps, pendingFile)
        }
        for (ip in freshIps.take(3)) {
            if (ip in tried) continue
            if (System.currentTimeMillis() >= deadlineMs) {
                return last
            }
            tried += ip
            val r = callEndpoint(
                ip, host, method, path, body, token,
                deadlineMs, idempotent,
            )
            last = r
            if (!mayFallBack(r)) return r
        }
        if (tried.isNotEmpty()) return last
        // No IP route at all (DoH filtered too): hostname
        // via system DNS, lookup bounded on a daemon
        // thread — getByName itself has no timeout and a
        // hijacked resolver can hang it past the budget.
        if (System.currentTimeMillis() >= deadlineMs) {
            return last
        }
        return callEndpoint(
            null, host, method, path, body, token,
            deadlineMs, idempotent,
        )
    }

    private val dnsExecutor = Executors.newCachedThreadPool(
        java.util.concurrent.ThreadFactory { runnable ->
            Thread(runnable, "warp-reg-dns").apply {
                isDaemon = true
            }
        },
    )

    private fun resolveBounded(
        host: String, timeoutMs: Long,
    ): InetAddress? = try {
        dnsExecutor.submit(
            Callable { InetAddress.getByName(host) },
        ).get(timeoutMs, TimeUnit.MILLISECONDS)
    } catch (_: Throwable) {
        null
    }

    /**
     * One HTTPS request over a raw protected socket:
     * connect to [ip] (or [host] via bounded system DNS),
     * TLS with SNI + HTTPS hostname verification against
     * [host], HTTP/1.1 with Connection: close. Raw socket
     * (not HttpsURLConnection) so protect() runs BEFORE
     * connect and every phase timeout is ours — the
     * connection-object API creates its socket internally,
     * unprotected and with an unbounded DNS phase.
     */
    private fun callEndpoint(
        ip: String?,
        host: String,
        method: String,
        path: String,
        body: String,
        token: String?,
        deadlineMs: Long,
        idempotent: Boolean,
    ): CallResult {
        fun remaining(): Long =
            deadlineMs - System.currentTimeMillis()
        if (remaining() < 500) return CallResult.PreSendFailure
        // Phase tracking for idempotency: failures before
        // the request write begins never reached the
        // server; failures after it may have created a
        // device.
        var sent = false
        var socket: Socket? = null
        // Hard-deadline watchdog (all-cores audit):
        // soTimeout bounds one read, so a trickling
        // response (or slow-drip handshake) overshot
        // the registration deadline by seconds per
        // phase. Closing the socket at the deadline
        // fails whichever phase is parked.
        val watchdog = Thread {
            try {
                val waitMs = deadlineMs -
                    System.currentTimeMillis()
                if (waitMs > 0) Thread.sleep(waitMs)
                runCatching { socket?.close() }
            } catch (_: InterruptedException) {
            }
        }.apply { isDaemon = true; start() }
        return try {
            val address = if (ip != null) {
                InetAddress.getByName(ip)
            } else {
                resolveBounded(
                    host, minOf(4_000L, remaining()),
                ) ?: return CallResult.PreSendFailure
            }
            val plain = Socket()
            socket = plain
            // Never ride the TUN being replaced (failover
            // probes run with the old TUN still up).
            runCatching { socketProtector?.invoke(plain) }
            plain.connect(
                InetSocketAddress(address, 443),
                minOf(CONNECT_TIMEOUT_MS, remaining())
                    .toInt().coerceAtLeast(300),
            )
            val factory = SSLSocketFactory.getDefault()
                as SSLSocketFactory
            val tls = factory.createSocket(
                plain, host, 443, true,
            ) as SSLSocket
            socket = tls
            tls.sslParameters = SSLParameters().apply {
                serverNames = listOf(SNIHostName(host))
                endpointIdentificationAlgorithm = "HTTPS"
            }
            tls.soTimeout = minOf(
                HANDSHAKE_TIMEOUT_MS, remaining(),
            ).toInt().coerceAtLeast(300)
            tls.startHandshake()
            val bodyBytes = body.toByteArray(Charsets.UTF_8)
            val request = buildString {
                append("$method /$API_VERSION/$path HTTP/1.1\r\n")
                append("Host: $host\r\n")
                append("Content-Type: application/json\r\n")
                append("User-Agent: CloudflareWarp/1.0\r\n")
                if (token != null) {
                    append("Authorization: Bearer $token\r\n")
                }
                append("Content-Length: ${bodyBytes.size}\r\n")
                append("Connection: close\r\n\r\n")
            }
            val out = tls.outputStream
            sent = true
            out.write(request.toByteArray(Charsets.UTF_8))
            out.write(bodyBytes)
            out.flush()
            tls.soTimeout = minOf(
                READ_TIMEOUT_MS, remaining(),
            ).toInt().coerceAtLeast(300)
            val (code, text) = readResponse(
                BufferedInputStream(tls.inputStream),
                deadlineMs,
            )
            if (code !in 200..299 || text == null) {
                DiagLog.log(
                    "amneziawg warp api http $code",
                    "host=$host method=$method " +
                        "via=${ip ?: "name"}",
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
                    "via=${ip ?: "name"} sent=$sent " +
                    "err=${t.javaClass.simpleName}",
            )
            if (sent && !idempotent) {
                CallResult.Ambiguous
            } else {
                CallResult.PreSendFailure
            }
        } finally {
            watchdog.interrupt()
            runCatching { socket?.close() }
        }
    }

    /** Read one HTTP/1.1 response (status, headers, body
     *  by Content-Length / chunked / close), body capped
     *  at 64 KiB, bounded by [deadlineMs]. */
    private fun readResponse(
        input: BufferedInputStream, deadlineMs: Long,
    ): Pair<Int, String?> {
        fun readLine(): String? {
            val sb = StringBuilder()
            while (System.currentTimeMillis() < deadlineMs) {
                val b = input.read()
                if (b < 0) {
                    return if (sb.isEmpty()) null
                    else sb.toString()
                }
                if (b == '\n'.code) {
                    return sb.toString().trimEnd('\r')
                }
                sb.append(b.toChar())
                if (sb.length > 8_192) return sb.toString()
            }
            return null
        }
        val statusLine = readLine() ?: return -1 to null
        val code = statusLine.split(" ")
            .getOrNull(1)?.toIntOrNull() ?: return -1 to null
        var contentLength = -1L
        var chunked = false
        while (true) {
            val line = readLine() ?: break
            if (line.isEmpty()) break
            val colon = line.indexOf(':')
            if (colon <= 0) continue
            val name = line.substring(0, colon).trim()
                .lowercase()
            val value = line.substring(colon + 1).trim()
            when (name) {
                "content-length" ->
                    contentLength =
                        value.toLongOrNull() ?: -1L
                "transfer-encoding" ->
                    chunked = value.lowercase()
                        .contains("chunked")
            }
        }
        val body = java.io.ByteArrayOutputStream()
        val buffer = ByteArray(8_192)
        fun pump(maxBytes: Long): Boolean {
            var left = maxBytes
            while (left > 0 &&
                System.currentTimeMillis() < deadlineMs
            ) {
                val n = input.read(
                    buffer, 0,
                    minOf(buffer.size.toLong(), left).toInt(),
                )
                if (n < 0) return false
                body.write(buffer, 0, n)
                if (body.size() > 65_536) return false
                left -= n
            }
            return left == 0L
        }
        val complete = when {
            chunked -> {
                var ok = true
                while (ok) {
                    val sizeLine = readLine()
                    val size = sizeLine
                        ?.substringBefore(';')?.trim()
                        ?.toLongOrNull(16)
                    if (size == null) {
                        ok = false
                        break
                    }
                    if (size == 0L) {
                        // Trailer headers to blank line.
                        while (true) {
                            val trailer = readLine()
                            if (trailer.isNullOrEmpty()) break
                        }
                        break
                    }
                    ok = pump(size)
                    if (ok) readLine() // chunk CRLF
                }
                ok
            }
            contentLength >= 0 -> pump(contentLength)
            else -> {
                // Connection: close body.
                var n: Int
                var ok = true
                while (System.currentTimeMillis() <
                    deadlineMs
                ) {
                    n = input.read(buffer)
                    if (n < 0) break
                    body.write(buffer, 0, n)
                    if (body.size() > 65_536) {
                        ok = false
                        break
                    }
                }
                ok
            }
        }
        if (!complete && body.size() == 0) return code to null
        return code to body.toString(Charsets.UTF_8.name())
    }
}
