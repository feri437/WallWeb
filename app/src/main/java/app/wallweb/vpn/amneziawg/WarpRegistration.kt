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
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference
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
 * Route order (2026-12-13 v0.7.58 field log: POST died
 * with SocketTimeout 5 s x4 sequentially, then warp_scan
 * repeated the whole sequence): endpoints are no longer
 * tried one-by-one per host. Each API call races TLS
 * connection establishment (connect + handshake only,
 * nothing sent) across interleaved host/IP candidates —
 * proven endpoint first, then cached IPs, then fresh
 * direct-DNS IPs (A + AAAA, both hosts resolved in
 * parallel), then the system-DNS names — staggered
 * 450 ms apart with short caps (connect 2.5 s /
 * handshake 3 s / read 6 s). Only the race winner ever
 * sends the request, so racing cannot mint duplicate
 * devices on the non-idempotent POST. A winner is
 * remembered (memory + IP-cache file, winner first) and
 * reused by the PATCH and later attempts; endpoints that
 * fail pre-send are deprioritized for 5 min instead of
 * leading every retry. Failures carry a cooldown so the
 * caller can suppress duplicate registration attempts
 * (amneziawg -> warp_scan -> warp_in_warp) instead of
 * re-burning the same timeouts per candidate. Every
 * socket is protected via [socketProtector] before
 * connect, so registration never rides the TUN it is
 * trying to replace during failover. Resolved IPs are
 * cached (memory + file, 7 d) next to the pending
 * identity; the completed device itself is cached
 * forever by the caller. Blocking — IO thread.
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

    // Short caps (v0.7.58 log: 5 s handshake timeouts x4
    // in series): a filtered ClientHello never answers,
    // while a working Iran->Cloudflare handshake is well
    // under 1 s even on mobile data. Racing (below) means
    // these caps bound the whole wave, not each endpoint.
    private const val CONNECT_TIMEOUT_MS = 2_500L
    private const val HANDSHAKE_TIMEOUT_MS = 3_000L
    private const val READ_TIMEOUT_MS = 6_000L
    private const val IP_CACHE_TTL_MS =
        7L * 24 * 60 * 60 * 1000

    /** Stagger between race starts (Happy-Eyeballs style):
     *  the first candidate usually wins alone; alternates
     *  only open sockets when it is slow/dead. A proven
     *  endpoint gets a longer head start. */
    private const val RACE_STAGGER_MS = 450L
    private const val RACE_STAGGER_PROVEN_MS = 900L

    /** One connect wave never runs longer than this,
     *  whatever the call deadline: last candidate starts
     *  at ~1.8 s and its handshake cap ends by ~4.8 s. */
    private const val RACE_WAVE_CAP_MS = 5_500L

    /** Fresh-DNS budget per call (both hosts, A+AAAA, in
     *  parallel — the old flow resolved per host in series
     *  at up to 5 s each and could leave no time to use
     *  the answer). */
    private const val RESOLVE_BUDGET_MS = 3_000L

    /** Pre-send-dead endpoints sink to the back of the
     *  candidate order for this long (never excluded:
     *  after a network change they may be the only route,
     *  and the race bounds the cost of re-trying them). */
    private const val DEAD_ENDPOINT_MS = 5L * 60_000

    // Failure cooldowns handed to the caller, which
    // suppresses duplicate registration across candidates
    // (warp_scan repeating amneziawg's timeouts was the
    // v0.7.58 log's second half).
    private const val COOLDOWN_PRESEND_MS = 45_000L
    private const val COOLDOWN_AMBIGUOUS_MS = 90_000L
    private const val COOLDOWN_REFUSED_MS = 120_000L
    private const val COOLDOWN_RATE_LIMITED_MS = 300_000L

    /** One API endpoint: [host] is the SNI/Host/cert name,
     *  [ip] the literal to connect to (null = system DNS
     *  name route, last resort). */
    private data class Endpoint(
        val host: String, val ip: String?,
    ) {
        val key: String get() = "$host|${ip ?: "name"}"
    }

    /** Last endpoint that answered an HTTP response:
     *  tried first by every later call, so the PATCH
     *  reuses the POST's proven route instead of
     *  re-burning the dead cached IPs that preceded it. */
    @Volatile
    private var lastGoodEndpoint: Endpoint? = null

    /** endpoint key -> deprioritized-until ms. */
    private val deadUntil = ConcurrentHashMap<String, Long>()

    @Volatile
    private var lastNetworkKey: String? = null

    /**
     * Network changed: dead-endpoint marks from the old
     * network must not sink routes on the new one (same
     * rule as ResolverRacer.noteNetworkKey). The proven
     * endpoint is anycast and stays first.
     */
    fun noteNetworkKey(key: String) {
        if (key.isEmpty() || key == "none") return
        val previous = lastNetworkKey
        if (previous != null && previous != key) {
            deadUntil.clear()
        }
        lastNetworkKey = key
    }

    private fun isDead(endpoint: Endpoint): Boolean =
        (deadUntil[endpoint.key] ?: 0L) >
            System.currentTimeMillis()

    private fun markDead(endpoint: Endpoint, durationMs: Long) {
        deadUntil[endpoint.key] =
            System.currentTimeMillis() + durationMs
        if (lastGoodEndpoint?.key == endpoint.key) {
            lastGoodEndpoint = null
        }
    }

    private fun isIpLiteral(value: String): Boolean =
        WarpDevice.isIpv4(value) ||
            (value.contains(':') && value.all {
                it.isDigit() || it in 'a'..'f' ||
                    it in 'A'..'F' || it == ':' || it == '.'
            })

    /** host -> (ips, cachedAtMs); file-backed via
     *  [ipCacheFile] so a process death mid-registration
     *  does not re-resolve from zero. Winner-first order:
     *  a successful endpoint is moved to the front. */
    private val ipCache =
        ConcurrentHashMap<String, Pair<List<String>, Long>>()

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
                .filter { isIpLiteral(it) }
            if (ips.isNotEmpty()) ipCache[host] = ips to at
            ips
        } catch (_: Throwable) {
            emptyList()
        }
    }

    private fun rememberIps(
        host: String, ips: List<String>, pendingFile: File?,
    ) {
        val clean = ips.filter { isIpLiteral(it) }
            .distinct().take(6)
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

    /** Endpoint answered HTTP: remember it as proven
     *  (memory) and move its IP to the front of the
     *  persisted cache, keeping alternates behind it.
     *  The old flow only did this for cached-IP wins; a
     *  fresh-IP win was forgotten and the dead cached IP
     *  led every later attempt for the cache's 7 d TTL. */
    private fun markProven(
        endpoint: Endpoint, pendingFile: File?,
    ) {
        lastGoodEndpoint = endpoint
        deadUntil.remove(endpoint.key)
        val ip = endpoint.ip ?: return
        rememberIps(
            endpoint.host,
            listOf(ip) + cachedIps(endpoint.host, pendingFile),
            pendingFile,
        )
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

    /** Registration outcome: the device, or a cooldown
     *  the caller must honor before trying again (so
     *  warp_scan / warp_in_warp / diagnostics do not
     *  immediately repeat a just-failed registration). */
    data class RegisterResult(
        val device: WarpDevice?,
        val cooldownMs: Long = 0L,
    )

    /**
     * Register (or resume registering) the one device.
     * [deadlineMs] bounds the whole attempt. Pending state
     * survives failure for the next attempt.
     * Blocking — IO thread.
     */
    fun register(
        deadlineMs: Long, pendingFile: File?,
    ): RegisterResult {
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
                val post = postReg(
                    pending, pendingFile, postDeadline,
                )
                if (!post.ok) {
                    DiagLog.log(
                        "amneziawg warp registration failed",
                        "cooldownMs=${post.cooldownMs}",
                    )
                    return RegisterResult(null, post.cooldownMs)
                }
            }
            when (val patched = patchReg(
                pending, pendingFile, deadlineMs,
            )) {
                is PatchResult.Done -> {
                    savePending(pendingFile, pending, patched.device)
                    DiagLog.log("amneziawg warp device registered")
                    return RegisterResult(patched.device)
                }
                PatchResult.DeviceGone -> {
                    if (reregistered) {
                        return RegisterResult(
                            null, COOLDOWN_PRESEND_MS,
                        )
                    }
                    reregistered = true
                    DiagLog.log(
                        "amneziawg pending device gone, " +
                            "re-registering once",
                    )
                    pending.id = ""
                    pending.token = ""
                    savePending(pendingFile, pending)
                }
                is PatchResult.Failed -> {
                    // id/token stay persisted: the next
                    // attempt resumes at PATCH, no new device.
                    DiagLog.log(
                        "amneziawg warp enable failed, " +
                            "pending device kept",
                        "cooldownMs=${patched.cooldownMs}",
                    )
                    return RegisterResult(
                        null, patched.cooldownMs,
                    )
                }
            }
        }
    }

    private class PostOutcome(
        val ok: Boolean, val cooldownMs: Long = 0L,
    )

    /** POST /reg once, on the race winner only
     *  (idempotency-aware: [call] falls through to other
     *  endpoints only on pre-send failure). */
    private fun postReg(
        pending: Pending, pendingFile: File?, deadlineMs: Long,
    ): PostOutcome {
        val regBody = JSONObject()
            .put("install_id", "")
            .put("tos", Instant.now().toString())
            .put("key", pending.publicB64)
            .put("fcm_token", "")
            .put("type", "ios")
            .put("locale", "en_US")
            .toString()
        return when (val r = call(
            "POST", "reg", regBody, null, deadlineMs,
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
                    // until the ambiguous cooldown passes.
                    DiagLog.log(
                        "amneziawg warp reg answer " +
                            "missing id/token",
                    )
                    PostOutcome(false, COOLDOWN_AMBIGUOUS_MS)
                } else {
                    pending.id = id
                    pending.token = token
                    // Persist before PATCH: from here on,
                    // every retry is PATCH-only.
                    savePending(pendingFile, pending)
                    PostOutcome(true)
                }
            }
            CallResult.PreSendFailure ->
                PostOutcome(false, COOLDOWN_PRESEND_MS)
            CallResult.Ambiguous ->
                PostOutcome(false, COOLDOWN_AMBIGUOUS_MS)
            CallResult.Refused ->
                PostOutcome(false, COOLDOWN_REFUSED_MS)
            CallResult.RateLimited ->
                PostOutcome(false, COOLDOWN_RATE_LIMITED_MS)
            CallResult.DeviceGone ->
                PostOutcome(false, COOLDOWN_PRESEND_MS)
        }
    }

    private sealed interface PatchResult {
        data class Done(val device: WarpDevice) : PatchResult
        data object DeviceGone : PatchResult
        data class Failed(val cooldownMs: Long) : PatchResult
    }

    /** PATCH /reg/{id} warp_enabled=true. Idempotent, so
     *  [call] may fall through endpoints after a sent
     *  failure; the proven POST endpoint leads. */
    private fun patchReg(
        pending: Pending, pendingFile: File?,
        deadlineMs: Long,
    ): PatchResult {
        val r = call(
            "PATCH", "reg/${pending.id}",
            JSONObject().put("warp_enabled", true).toString(),
            pending.token, deadlineMs,
            idempotent = true, pendingFile = pendingFile,
        )
        return when (r) {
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
                    PatchResult.Done(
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
                } else {
                    // Malformed config: device is not lost,
                    // pending id/token resume at PATCH after
                    // the cooldown.
                    DiagLog.log(
                        "amneziawg warp enable answer " +
                            "missing config",
                    )
                    PatchResult.Failed(COOLDOWN_PRESEND_MS)
                }
            }
            CallResult.DeviceGone -> PatchResult.DeviceGone
            CallResult.PreSendFailure ->
                PatchResult.Failed(COOLDOWN_PRESEND_MS)
            CallResult.Ambiguous ->
                PatchResult.Failed(COOLDOWN_PRESEND_MS)
            CallResult.Refused ->
                PatchResult.Failed(COOLDOWN_REFUSED_MS)
            CallResult.RateLimited ->
                PatchResult.Failed(COOLDOWN_RATE_LIMITED_MS)
        }
    }

    private sealed interface CallResult {
        data class Ok(val json: JSONObject) : CallResult

        /** Never reached the server (DNS/connect/TLS):
         *  safe to try another route/host even for POST. */
        data object PreSendFailure : CallResult

        /** Request sent, outcome unknown: a POST may have
         *  created a device. Never retry the POST. */
        data object Ambiguous : CallResult

        /** Definitive HTTP refusal (4xx except 429). */
        data object Refused : CallResult

        /** HTTP 429: back off longest, do not deepen it. */
        data object RateLimited : CallResult

        /** PATCH says the pending device no longer exists. */
        data object DeviceGone : CallResult
    }

    /**
     * One API call across alternate endpoints, in waves:
     * proven/cached IPs, then fresh direct-DNS IPs (A +
     * AAAA, both hosts in parallel), then system-DNS
     * names (only if no IP route existed). Each wave
     * races connection establishment
     * across its interleaved candidates (both SNIs early:
     * trying 4 IPs under one filtered SNI in series was
     * the v0.7.58 timeout chain) and sends the request
     * only on the winner. Wave fallback only when safe:
     * pre-send failure, or an idempotent method.
     */
    private fun call(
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
        for (wave in 0..2) {
            val remaining =
                deadlineMs - System.currentTimeMillis()
            if (remaining < 1_200) break
            val candidates = when (wave) {
                0 -> cachedCandidates(pendingFile)
                1 -> freshCandidates(
                    pendingFile, deadlineMs, tried,
                )
                // System-DNS names only when no IP route
                // existed at all: after IP waves proved
                // the SNI/path dead, a name lookup (same
                // SNI, likely same anycast IPs) would just
                // re-burn a wave of timeouts.
                else -> if (tried.isEmpty()) {
                    orderCandidates(
                        HOSTS.map { Endpoint(it, null) },
                        cap = HOSTS.size,
                    )
                } else {
                    emptyList()
                }
            }
            if (candidates.isEmpty()) continue
            tried += candidates.map { it.key }
            // Reserve part of the remaining budget for the
            // request/response on the winner; cap the wave
            // itself so a dead wave fails in seconds.
            val reserve = minOf(2_500L, remaining / 3)
            val connectDeadline = minOf(
                deadlineMs - reserve,
                System.currentTimeMillis() + RACE_WAVE_CAP_MS,
            )
            val winner = raceConnect(
                candidates, connectDeadline, method,
            )
            if (winner == null) {
                last = CallResult.PreSendFailure
                DiagLog.log(
                    "amneziawg warp api wave failed",
                    "method=$method wave=$wave " +
                        "candidates=${candidates.size}",
                )
                continue
            }
            val result = sendRequest(
                winner, method, path, body, token,
                deadlineMs, idempotent, pendingFile,
            )
            last = result
            if (!mayFallBack(result)) return result
            // Idempotent sent-failure: next wave excludes
            // every endpoint already tried, winner included.
        }
        return last
    }

    /** Proven endpoint first, then alive candidates in
     *  their interleaved order, then dead-marked ones
     *  (oldest mark first). Stable sort keeps the
     *  host/IP interleave inside each group. */
    private fun orderCandidates(
        candidates: List<Endpoint>, cap: Int,
    ): List<Endpoint> {
        val provenKey = lastGoodEndpoint?.key
        return candidates.distinctBy { it.key }
            .sortedWith(
                compareBy<Endpoint>(
                    {
                        when {
                            it.key == provenKey -> 0
                            isDead(it) -> 2
                            else -> 1
                        }
                    },
                    { deadUntil[it.key] ?: 0L },
                ),
            )
            .take(cap)
    }

    /** Round-robin merge: host1#1, host2#1, host1#2, ...
     *  so the alternate SNI is tried second, not after
     *  every IP of the first host. */
    private fun interleave(
        perHost: List<List<Endpoint>>,
    ): List<Endpoint> {
        val out = mutableListOf<Endpoint>()
        val max = perHost.maxOfOrNull { it.size } ?: 0
        for (i in 0 until max) {
            for (list in perHost) {
                list.getOrNull(i)?.let { out += it }
            }
        }
        return out
    }

    /** Wave 0: proven + cached IPs, no DNS at all — the
     *  common retry path costs zero resolution. */
    private fun cachedCandidates(
        pendingFile: File?,
    ): List<Endpoint> {
        val perHost = HOSTS.map { host ->
            cachedIps(host, pendingFile).take(3)
                .map { Endpoint(host, it) }
        }
        val all = mutableListOf<Endpoint>()
        lastGoodEndpoint?.let { all += it }
        all += interleave(perHost)
        return orderCandidates(all, cap = 5)
    }

    /**
     * Wave 1: fresh direct-DNS resolution. Both hosts and
     * A + AAAA resolve in parallel under one budget that
     * reserves time to actually use the answer (the old
     * per-host serial resolve could eat the host slice
     * and leave the fresh IP untried). IPv6 candidates
     * ride the same race: on v4-filtered networks they
     * are a genuinely different route, and a broken-v6
     * attempt fails inside the parallel wave, not in
     * series. ResolverRacer caches answers (positive
     * 10 min / negative 60 s), so repeat waves are cheap.
     */
    private fun freshCandidates(
        pendingFile: File?,
        deadlineMs: Long,
        exclude: Set<String>,
    ): List<Endpoint> {
        val remaining =
            deadlineMs - System.currentTimeMillis()
        val budget = minOf(
            RESOLVE_BUDGET_MS, remaining - 4_000L,
        )
        if (budget < 800) return emptyList()
        val resolveEnd =
            System.currentTimeMillis() + budget
        val aFutures = HOSTS.map { host ->
            dnsExecutor.submit(Callable {
                runCatching {
                    ResolverRacer.resolveA(
                        host, timeoutMs = budget,
                    )
                }.getOrDefault(emptyList())
            })
        }
        val aaaaFutures = HOSTS.map { host ->
            dnsExecutor.submit(Callable {
                runCatching {
                    ResolverRacer.resolveAAAA(
                        host, timeoutMs = budget,
                    )
                }.getOrDefault(emptyList())
            })
        }
        fun await(
            future: java.util.concurrent.Future<List<String>>,
        ): List<String> {
            // Futures run in parallel and are awaited in
            // sequence: one that finished while an earlier
            // await blocked must not be discarded just
            // because the shared deadline has passed.
            if (future.isDone) {
                return runCatching { future.get() }
                    .getOrDefault(emptyList())
            }
            val waitMs =
                resolveEnd - System.currentTimeMillis()
            if (waitMs <= 0) {
                future.cancel(true)
                return emptyList()
            }
            return try {
                future.get(waitMs, TimeUnit.MILLISECONDS)
            } catch (_: Throwable) {
                future.cancel(true)
                emptyList()
            }
        }
        val perHost = HOSTS.mapIndexed { index, host ->
            val v4 = await(aFutures[index])
                .filter { WarpDevice.isIpv4(it) }
            val v6 = await(aaaaFutures[index])
                .filter { isIpLiteral(it) && ':' in it }
            if (v4.isNotEmpty() || v6.isNotEmpty()) {
                // Merge, never overwrite: alternates from
                // the cache survive behind the fresh answer.
                rememberIps(
                    host,
                    v4 + v6 + cachedIps(host, pendingFile),
                    pendingFile,
                )
            }
            // Interleave families per host too: v4#1,
            // v6#1, v4#2, v6#2.
            val mixed = mutableListOf<Endpoint>()
            val max = maxOf(v4.size, v6.size)
            for (i in 0 until max) {
                v4.getOrNull(i)?.let {
                    mixed += Endpoint(host, it)
                }
                v6.getOrNull(i)?.let {
                    mixed += Endpoint(host, it)
                }
            }
            mixed
        }
        return orderCandidates(
            interleave(perHost)
                .filter { it.key !in exclude },
            cap = 6,
        )
    }

    private val dnsExecutor = Executors.newCachedThreadPool(
        java.util.concurrent.ThreadFactory { runnable ->
            Thread(runnable, "warp-reg-dns").apply {
                isDaemon = true
            }
        },
    )

    private val connectExecutor =
        Executors.newCachedThreadPool(
            java.util.concurrent.ThreadFactory { runnable ->
                Thread(runnable, "warp-reg-race").apply {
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

    /** One race attempt's shared state. Cancellation
     *  closes whichever socket exists; a loser that
     *  finishes its handshake after the winner is chosen
     *  closes itself via the cancelled check after
     *  publishing [establishedRef] (atomic publish +
     *  check pairs with cancel's set + read, so no
     *  established socket can leak unread). */
    private class AttemptState(val endpoint: Endpoint) {
        val cancelled = AtomicBoolean(false)
        val socketRef = AtomicReference<Socket?>(null)
        val establishedRef = AtomicReference<SSLSocket?>(null)

        fun cancel() {
            cancelled.set(true)
            runCatching { socketRef.get()?.close() }
            runCatching { establishedRef.get()?.close() }
        }
    }

    private class Established(
        val endpoint: Endpoint, val tls: SSLSocket,
    )

    private class RaceBox(
        val state: AttemptState?, val tls: SSLSocket?,
    )

    /**
     * Race TLS establishment across [candidates],
     * staggered; first completed handshake wins and the
     * losers are closed before anything is sent — this
     * is what makes racing safe for the non-idempotent
     * POST (exactly one request is ever written, on the
     * winner, by [sendRequest]). Genuine pre-send
     * failures log once and dead-mark the endpoint;
     * cancelled losers do neither (they may be fine,
     * just slower). Null when every candidate failed or
     * the wave deadline passed.
     */
    private fun raceConnect(
        candidates: List<Endpoint>,
        deadlineMs: Long,
        method: String,
    ): Established? {
        if (candidates.isEmpty()) return null
        val queue = LinkedBlockingQueue<RaceBox>()
        val attempts = mutableListOf<AttemptState>()
        val staggerMs = if (
            candidates.first().key == lastGoodEndpoint?.key
        ) {
            RACE_STAGGER_PROVEN_MS
        } else {
            RACE_STAGGER_MS
        }
        var nextIndex = 0
        var failures = 0
        var nextStartAt = System.currentTimeMillis()
        while (true) {
            val now = System.currentTimeMillis()
            if (now >= deadlineMs) break
            if (nextIndex < candidates.size &&
                now >= nextStartAt
            ) {
                val state = AttemptState(candidates[nextIndex])
                attempts += state
                nextIndex++
                nextStartAt = now + staggerMs
                connectExecutor.execute {
                    val startedAt = System.currentTimeMillis()
                    try {
                        val tls = connectEndpoint(
                            state, deadlineMs,
                        )
                        state.establishedRef.set(tls)
                        if (state.cancelled.get()) {
                            runCatching { tls.close() }
                            queue.put(RaceBox(null, null))
                        } else {
                            queue.put(RaceBox(state, tls))
                        }
                    } catch (t: Throwable) {
                        if (!state.cancelled.get()) {
                            DiagLog.log(
                                "amneziawg warp api " +
                                    "connect failed",
                                "host=${state.endpoint.host} " +
                                    "method=$method " +
                                    "via=${state.endpoint.ip ?: "name"} " +
                                    "err=${t.javaClass.simpleName} " +
                                    "elapsedMs=" +
                                    "${System.currentTimeMillis() - startedAt}",
                            )
                            markDead(
                                state.endpoint,
                                DEAD_ENDPOINT_MS,
                            )
                        }
                        queue.put(RaceBox(null, null))
                    }
                }
                continue
            }
            if (failures >= candidates.size) break
            val waitMs = minOf(
                if (nextIndex < candidates.size) {
                    nextStartAt - now
                } else {
                    Long.MAX_VALUE
                },
                deadlineMs - now,
            ).coerceAtLeast(1L)
            val box = try {
                queue.poll(waitMs, TimeUnit.MILLISECONDS)
            } catch (_: InterruptedException) {
                Thread.currentThread().interrupt()
                break
            } ?: continue
            val winnerState = box.state
            val winnerTls = box.tls
            if (winnerState != null && winnerTls != null) {
                attempts.forEach {
                    if (it !== winnerState) it.cancel()
                }
                return Established(
                    winnerState.endpoint, winnerTls,
                )
            }
            failures++
            // Nothing in flight: start the next candidate
            // now instead of waiting out the stagger.
            if (failures >= nextIndex) {
                nextStartAt = System.currentTimeMillis()
            }
        }
        attempts.forEach { it.cancel() }
        return null
    }

    /**
     * Connect + TLS handshake to one endpoint: raw
     * protected socket (protect() before connect, every
     * phase timeout ours), SNI + HTTPS hostname
     * verification against the endpoint host. Sends
     * nothing. Throws on any pre-send failure.
     */
    private fun connectEndpoint(
        state: AttemptState, deadlineMs: Long,
    ): SSLSocket {
        val endpoint = state.endpoint
        fun remaining(): Long =
            deadlineMs - System.currentTimeMillis()
        if (remaining() < 300) {
            throw java.net.SocketTimeoutException(
                "race deadline",
            )
        }
        val address = if (endpoint.ip != null) {
            InetAddress.getByName(endpoint.ip)
        } else {
            resolveBounded(
                endpoint.host, minOf(3_000L, remaining()),
            ) ?: throw java.net.UnknownHostException(
                endpoint.host,
            )
        }
        val plain = Socket()
        state.socketRef.set(plain)
        if (state.cancelled.get()) {
            runCatching { plain.close() }
            throw InterruptedException("race loser")
        }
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
            plain, endpoint.host, 443, true,
        ) as SSLSocket
        state.socketRef.set(tls)
        if (state.cancelled.get()) {
            runCatching { tls.close() }
            throw InterruptedException("race loser")
        }
        tls.sslParameters = SSLParameters().apply {
            serverNames = listOf(SNIHostName(endpoint.host))
            endpointIdentificationAlgorithm = "HTTPS"
        }
        tls.soTimeout = minOf(
            HANDSHAKE_TIMEOUT_MS, remaining(),
        ).toInt().coerceAtLeast(300)
        tls.startHandshake()
        return tls
    }

    /**
     * Send the one request on the race winner and read
     * the response. Phase tracking for idempotency:
     * failures after the write begins may have created a
     * device (Ambiguous for POST); an HTTP response of
     * any status proves the endpoint and remembers it.
     */
    private fun sendRequest(
        winner: Established,
        method: String,
        path: String,
        body: String,
        token: String?,
        deadlineMs: Long,
        idempotent: Boolean,
        pendingFile: File?,
    ): CallResult {
        val endpoint = winner.endpoint
        val tls = winner.tls
        var sent = false
        var answered = false
        // Hard-deadline watchdog: soTimeout bounds one
        // read, so a trickling response could overshoot
        // the registration deadline; closing the socket
        // at the deadline fails whichever phase is parked.
        val watchdog = Thread {
            try {
                val waitMs = deadlineMs -
                    System.currentTimeMillis()
                if (waitMs > 0) Thread.sleep(waitMs)
                runCatching { tls.close() }
            } catch (_: InterruptedException) {
            }
        }.apply { isDaemon = true; start() }
        return try {
            val bodyBytes = body.toByteArray(Charsets.UTF_8)
            val request = buildString {
                append("$method /$API_VERSION/$path HTTP/1.1\r\n")
                append("Host: ${endpoint.host}\r\n")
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
                READ_TIMEOUT_MS,
                deadlineMs - System.currentTimeMillis(),
            ).toInt().coerceAtLeast(300)
            val (code, text) = readResponse(
                BufferedInputStream(tls.inputStream),
                deadlineMs,
            )
            if (code > 0) {
                answered = true
                markProven(endpoint, pendingFile)
            }
            if (code !in 200..299 || text == null) {
                DiagLog.log(
                    "amneziawg warp api http $code",
                    "host=${endpoint.host} method=$method " +
                        "via=${endpoint.ip ?: "name"}",
                )
                if (code <= 0) {
                    // Sent but no answer: deprioritize the
                    // endpoint for the next attempt.
                    markDead(endpoint, COOLDOWN_AMBIGUOUS_MS)
                }
                return when {
                    idempotent && code in setOf(401, 403, 404) ->
                        CallResult.DeviceGone
                    code == 429 -> CallResult.RateLimited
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
                "host=${endpoint.host} method=$method " +
                    "via=${endpoint.ip ?: "name"} sent=$sent " +
                    "err=${t.javaClass.simpleName}",
            )
            if (sent && !answered) {
                markDead(endpoint, COOLDOWN_AMBIGUOUS_MS)
            }
            if (sent && !idempotent) {
                CallResult.Ambiguous
            } else {
                CallResult.PreSendFailure
            }
        } finally {
            watchdog.interrupt()
            runCatching { tls.close() }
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
