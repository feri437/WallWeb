package app.wallweb.vpn.tor

import IPtProxy.IPtProxy
import android.content.Context
import android.util.Log
import app.wallweb.vpn.DiagLog
import app.wallweb.vpn.HttpBody
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.net.Authenticator
import java.net.HttpURLConnection
import java.net.InetSocketAddress
import java.net.PasswordAuthentication
import java.net.Proxy
import java.net.URL

/** Bridges for one transport, fetched from Moat (never hardcoded). */
data class BridgeOption(
    /** IPtProxy transport name, or [DIRECT] for no-bridge Tor. */
    val transport: String,
    val lines: List<String>,
    /** "bridgedb" (fresh), "builtin" (public set), or "direct". */
    val source: String,
) {
    companion object {
        const val DIRECT = "direct"
    }
}

/**
 * Fetches Tor bridges in-app from Moat / rdsys circumvention settings —
 * the Orbot AutoConf design. No bridge lines are bundled in the app and
 * none are entered by the user; fetched lines are cached in private
 * storage (never logged) and refreshed when stale or after failures.
 *
 * The fetch itself goes over domain fronting because
 * bridges.torproject.org is blocked in censored regions: meek_lite
 * (Tor Project tunnel) first, DNSTT (Guardian Project tunnel) second,
 * direct HTTPS last. The fronting configs below are the same bootstrap
 * values Tor Browser/Orbot ship; they are not bridges. If Tor rotates
 * them, the fetch breaks until an app update — cached bridges keep
 * existing installs working meanwhile.
 *
 * Primary API: POST circumvention/settings {"country":"ir",...}
 * (no captcha). Fallbacks: circumvention/defaults, circumvention/builtin.
 */
object MoatFetcher {

    private const val TAG = "MoatFetcher"
    private const val CACHE_FILE = "tor_bridges.json"
    private const val CACHE_MAX_AGE_MS = 7L * 24 * 60 * 60 * 1000

    /** Local preference when the server order is generic. */
    // ACTIONABLE rank 4 order: WebTunnel (HTTPS-shaped,
    // hardest to fingerprint) -> fresh obfs4 -> Snowflake
    // (UDP/WebRTC, calm networks only, capped share in
    // TorEngine) -> meek_lite (domain-fronted, slow) ->
    // dnstt (DNS tunnel, emergency). Field logs 2026-12-11
    // had webtunnel stalling at 50-73% while obfs4 finished;
    // stall-abort in TorEngine bounds a dead WebTunnel set
    // so obfs4 still gets its turn inside the budget.
    private val TRANSPORT_PREFERENCE = listOf(
        IPtProxy.Webtunnel, IPtProxy.Obfs4, IPtProxy.Snowflake,
        IPtProxy.MeekLite, IPtProxy.Dnstt,
    )

    private enum class Tunnel(
        val baseUrl: String,
        val frontingConfig: String?,
        val ptName: String?,
    ) {
        TOR_PROJECT(
            "https://bridges.torproject.org/moat/circumvention/",
            "url=https://1603026938.rsc.cdn77.org;front=www.phpmyadmin.net",
            IPtProxy.MeekLite,
        ),
        GUARDIAN_PROJECT(
            "https://tns1.bypasscensorship.org/moat/circumvention/",
            "doh=https://dns.google/dns-query;" +
                "pubkey=c07ae9dd7b86ded6121c3db173de048bfd4f41de38dd430e3dfaf83ec8f36a06;" +
                "domain=t1.bypasscensorship.org",
            IPtProxy.Dnstt,
        ),
        DIRECT(
            "https://bridges.torproject.org/moat/circumvention/",
            null,
            null,
        ),
    }

    data class CachedBridges(val options: List<BridgeOption>, val fetchedAtMs: Long) {
        val ageMs: Long get() = System.currentTimeMillis() - fetchedAtMs
        val isFresh: Boolean get() = ageMs in 0..CACHE_MAX_AGE_MS
    }

    fun cached(context: Context): CachedBridges? {
        val file = File(context.filesDir, CACHE_FILE)
        if (!file.exists()) return null
        return try {
            val root = JSONObject(file.readText())
            val options = mutableListOf<BridgeOption>()
            val array = root.optJSONArray("options") ?: JSONArray()
            for (i in 0 until array.length()) {
                val o = array.optJSONObject(i) ?: continue
                val lines = mutableListOf<String>()
                val linesArray = o.optJSONArray("lines") ?: JSONArray()
                for (j in 0 until linesArray.length()) {
                    linesArray.optString(j).takeIf { it.isNotBlank() }?.let { lines += it }
                }
                val transport = o.optString("transport")
                // Cache validation (PART C audit): only known
                // transports, bounded line count/length — a
                // corrupt/legacy cache must not feed arbitrary
                // transport names into PtController/torrc.
                val known = transport == BridgeOption.DIRECT ||
                    transport in TRANSPORT_PREFERENCE
                val bounded = lines.filter {
                    it.length < 1024 && '\n' !in it && '\r' !in it
                }.take(6)
                if (known && (bounded.isNotEmpty() ||
                        transport == BridgeOption.DIRECT)
                ) {
                    options += BridgeOption(
                        transport, bounded,
                        o.optString("source", "bridgedb"),
                    )
                }
            }
            if (options.isEmpty()) null
            // Re-order on read: a cache written under an
            // older transport preference must not keep
            // trying obfs4 before WebTunnel (rank 4).
            else CachedBridges(
                orderOptions(options),
                root.optLong("fetchedAtMs", 0),
            )
        } catch (t: Throwable) {
            Log.w(TAG, "bridge cache read failed", t)
            null
        }
    }

    fun invalidateCache(context: Context) {
        try {
            File(context.filesDir, CACHE_FILE).delete()
        } catch (_: Throwable) {
        }
    }

    private fun saveCache(context: Context, options: List<BridgeOption>) {
        try {
            val array = JSONArray()
            options.forEach { option ->
                array.put(
                    JSONObject()
                        .put("transport", option.transport)
                        .put("source", option.source)
                        .put("lines", JSONArray(option.lines))
                )
            }
            val root = JSONObject()
                .put("fetchedAtMs", System.currentTimeMillis())
                .put("options", array)
            // Atomic replace (PART C audit): crash mid-write
            // corrupted the only cached bridge set.
            val dest = File(context.filesDir, CACHE_FILE)
            val tmp = File(context.filesDir, "$CACHE_FILE.tmp")
            tmp.writeText(root.toString())
            if (!tmp.renameTo(dest)) {
                dest.writeText(root.toString())
                tmp.delete()
            }
        } catch (t: Throwable) {
            Log.w(TAG, "bridge cache write failed", t)
        }
    }

    /**
     * Fetch fresh bridge options, bounded by [budgetMs] overall.
     * Returns options ordered by local transport preference (fresh
     * bridgedb lines before builtin), or null when nothing usable came
     * back. Blocking — IO dispatcher. Never logs bridge lines.
     */
    // Fetch serialization (all-cores audit): the meek
    // Authenticator is process-global, so two concurrent
    // fetches (diagnostics + service connect) overwrote /
    // cleared each other's fronting config mid-request.
    // One fetch at a time; the deadline is computed
    // BEFORE waiting, so a queued caller never gets a
    // fresh budget beyond its own.
    private val fetchLock =
        java.util.concurrent.locks.ReentrantLock()

    fun fetch(context: Context, budgetMs: Long): List<BridgeOption>? {
        val deadline = System.currentTimeMillis() + budgetMs
        val acquired = try {
            fetchLock.tryLock(
                budgetMs.coerceAtLeast(0),
                java.util.concurrent.TimeUnit.MILLISECONDS,
            )
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
            false
        }
        if (!acquired ||
            System.currentTimeMillis() >= deadline
        ) {
            if (acquired) fetchLock.unlock()
            DiagLog.log("moat fetch skipped", "busy or out of budget")
            return null
        }
        try {
            return fetchLocked(context, deadline)
        } finally {
            fetchLock.unlock()
        }
    }

    private fun fetchLocked(
        context: Context,
        deadline: Long,
    ): List<BridgeOption>? {
        val tunnels = Tunnel.entries
        for ((index, tunnel) in tunnels.withIndex()) {
            if (System.currentTimeMillis() >= deadline) break
            // Budget slicing (v0.7.11 audit): each tunnel
            // gets its fair share of what remains, so a
            // hanging first tunnel cannot starve the rest.
            val remaining = deadline - System.currentTimeMillis()
            val tunnelDeadline = System.currentTimeMillis() +
                remaining / (tunnels.size - index)
            val options = try {
                fetchViaTunnel(context, tunnel, tunnelDeadline)
            } catch (t: Throwable) {
                DiagLog.log("moat fetch failed", "tunnel=$tunnel error=${t.javaClass.simpleName}")
                Log.w(TAG, "Moat fetch via $tunnel failed", t)
                null
            }
            if (!options.isNullOrEmpty()) {
                val ordered = orderOptions(options)
                saveCache(context, ordered)
                DiagLog.log(
                    "moat bridges fetched",
                    "tunnel=$tunnel options=${ordered.map { "${it.transport}/${it.source}x${it.lines.size}" }}",
                )
                return ordered
            }
        }
        return null
    }

    /** Merge same-transport options, dedupe lines, cap per transport. */
    private fun mergeOptions(options: List<BridgeOption>): List<BridgeOption> {
        val byTransport = linkedMapOf<String, MutableList<String>>()
        val sourceByTransport = mutableMapOf<String, String>()
        for (option in options) {
            val lines = byTransport.getOrPut(option.transport) { mutableListOf() }
            for (line in option.lines) if (line !in lines) lines += line
            // Prefer a bridgedb source label over builtin.
            if (sourceByTransport[option.transport] == null ||
                option.source != "builtin"
            ) {
                sourceByTransport[option.transport] = option.source
            }
        }
        val merged = byTransport.map { (transport, lines) ->
            BridgeOption(
                transport, lines.take(6),
                sourceByTransport[transport] ?: "bridgedb",
            )
        }.filter { it.lines.isNotEmpty() || it.transport == BridgeOption.DIRECT }
        // DIRECT never rides along with real bridges (PART C
        // audit): the no-country defaults endpoint can answer
        // empty-settings (=DIRECT) while settings(ir) gave
        // bridges; after PT failures Tor then connected
        // DIRECT, exposing Tor use to the ISP. Direct is
        // only for an explicit settings answer with no
        // bridges at all.
        return if (merged.any { it.transport != BridgeOption.DIRECT }) {
            merged.filter { it.transport != BridgeOption.DIRECT }
        } else {
            merged
        }
    }

    private fun orderOptions(options: List<BridgeOption>): List<BridgeOption> =
        options.sortedWith(
            compareBy<BridgeOption> {
                val idx = TRANSPORT_PREFERENCE.indexOf(it.transport)
                if (idx < 0) TRANSPORT_PREFERENCE.size else idx
            }.thenBy { if (it.source == "builtin") 1 else 0 }
        )

    private fun fetchViaTunnel(
        context: Context,
        tunnel: Tunnel,
        deadlineMs: Long,
    ): List<BridgeOption>? {
        var proxy: Proxy? = null
        var startedPt: String? = null
        var startedPtToken = 0L
        if (tunnel.ptName != null) {
            val (port, token) = PtController.startWithToken(
                context, tunnel.ptName,
            )
            if (port <= 0) return null
            startedPt = tunnel.ptName
            startedPtToken = token
            proxy = Proxy(Proxy.Type.SOCKS, InetSocketAddress("127.0.0.1", port))
        }
        // SOCKS-auth username carries the fronting config (Orbot design).
        // Authenticator is process-global: set only for this fetch window
        // and cleared after (nothing else in the app sets one). Concurrent
        // app requests in that window could see it — they do not use SOCKS
        // auth, so it is inert for them.
        val previousAuthenticator: Authenticator? = null
        try {
            if (tunnel.frontingConfig != null) {
                val config = tunnel.frontingConfig
                Authenticator.setDefault(object : Authenticator() {
                    override fun getPasswordAuthentication(): PasswordAuthentication =
                        PasswordAuthentication(config, "\u0000".toCharArray())
                })
            }
            // Merge every source instead of returning the first hit:
            // bridgedb settings gave only 2 lines per transport in the
            // field and both webtunnel lines stalled at bootstrap 50%.
            // Settings (ir) + defaults + builtin merged/deduped gives
            // Tor several bridges per transport to fail over between.
            val collected = mutableListOf<BridgeOption>()
            // 1) Circumvention settings for Iran (primary, no captcha).
            requestJson(
                tunnel.baseUrl + "settings", proxy,
                System.currentTimeMillis() +
                    (deadlineMs - System.currentTimeMillis()) / 2,
                body = JSONObject()
                    .put("country", "ir")
                    .put("transports", JSONArray(TRANSPORT_PREFERENCE))
                    .toString(),
            )?.let { collected += parseSettings(it) }
            // 2) Defaults (no country) — different bridge set.
            if (System.currentTimeMillis() < deadlineMs) {
                requestJson(
                    tunnel.baseUrl + "defaults", proxy,
                    System.currentTimeMillis() +
                        (deadlineMs - System.currentTimeMillis()) / 2,
                    body = JSONObject()
                        .put("transports", JSONArray(TRANSPORT_PREFERENCE))
                        .toString(),
                )?.let {
                    // Defaults (no country) must never yield
                    // DIRECT for a censored-country user.
                    collected += parseSettings(it, allowDirect = false)
                }
            }
            // 3) Builtin public set (obfs4/snowflake).
            if (System.currentTimeMillis() < deadlineMs) {
                requestJson(tunnel.baseUrl + "builtin", proxy, deadlineMs, body = null)
                    ?.let { collected += parseBuiltin(it) }
            }
            val merged = mergeOptions(collected)
            return merged.takeIf { it.isNotEmpty() }
        } finally {
            try {
                Authenticator.setDefault(previousAuthenticator)
            } catch (_: Throwable) {
            }
            // Token-checked stop (v0.7.8): never kill a
            // newer session's same-name transport.
            startedPt?.let {
                PtController.stopIfCurrent(
                    context, it, startedPtToken,
                )
            }
        }
    }

    /** POST (body != null) or GET JSON. Null on any failure. */
    private fun requestJson(
        url: String,
        proxy: Proxy?,
        deadlineMs: Long,
        body: String?,
    ): JSONObject? {
        val remaining = deadlineMs - System.currentTimeMillis()
        if (remaining < 3_000) return null
        val conn = (if (proxy != null) URL(url).openConnection(proxy)
        else URL(url).openConnection()) as HttpURLConnection
        try {
            conn.connectTimeout = minOf(12_000L, remaining).toInt()
            conn.readTimeout = minOf(20_000L, remaining).toInt()
            conn.setRequestProperty("User-Agent", "WallWeb-Android")
            conn.setRequestProperty("Accept", "application/json")
            if (body != null) {
                conn.requestMethod = "POST"
                conn.doOutput = true
                conn.setRequestProperty("Content-Type", "application/json")
            }
            // Watchdog disconnect at the deadline
            // (v0.7.6) covers the POST write, headers
            // and body; readTimeout cannot be retimed
            // after connect.
            val text = HttpBody.withDeadline(
                conn, deadlineMs,
            ) {
                if (body != null) {
                    conn.outputStream.use {
                        it.write(body.toByteArray(Charsets.UTF_8))
                    }
                }
                val code = conn.responseCode
                // Non-2xx is an error, never a settings
                // body (v0.7.8): an error JSON like
                // {"errors":[...]} or {} used to parse as
                // "empty settings" and got cached as a
                // DIRECT (no-bridge) option for 7 days.
                if (code !in 200..299) {
                    throw IllegalStateException(
                        "Moat HTTP $code",
                    )
                }
                conn.inputStream?.let {
                    HttpBody.readText(
                        conn, deadlineMs, 1024 * 1024,
                        input = it,
                    )
                }
            } ?: return null
            if (text.isBlank()) return null
            return JSONObject(text)
        } catch (t: Throwable) {
            Log.w(TAG, "Moat request failed: $url", t)
            return null
        } finally {
            try { conn.disconnect() } catch (_: Throwable) {}
        }
    }

    /**
     * Parse circumvention settings/defaults:
     * {"settings":[{"bridges":{"type":..,"source":..,"bridge_strings":[..]}}]}
     * Empty settings with no errors means "no transport needed here" —
     * represented as a DIRECT option.
     */
    private fun parseSettings(
        root: JSONObject,
        allowDirect: Boolean = true,
    ): List<BridgeOption> {
        val settings = root.optJSONArray("settings")
        if (settings == null) {
            // No settings array at all = error/empty-shape
            // response, NOT "no transport needed"
            // (v0.7.8): DIRECT is only for an explicit
            // valid settings response (below).
            return emptyList()
        }
        if (settings.length() == 0) {
            val errors = root.optJSONArray("errors")
            // Empty settings never implies direct Tor is
            // safe here (v0.7.35): refetch/fail instead.
            return if (false && allowDirect &&
                (errors == null || errors.length() == 0)
            ) {
                listOf(BridgeOption(BridgeOption.DIRECT, emptyList(), "direct"))
            } else {
                emptyList()
            }
        }
        val options = mutableListOf<BridgeOption>()
        for (i in 0 until settings.length()) {
            val bridges = settings.optJSONObject(i)?.optJSONObject("bridges") ?: continue
            val type = bridges.optString("type")
            if (type !in TRANSPORT_PREFERENCE) continue
            val lines = mutableListOf<String>()
            val strings = bridges.optJSONArray("bridge_strings") ?: JSONArray()
            for (j in 0 until strings.length()) {
                // Same bounds as cached() (all-cores
                // audit): reject over-long / CR-LF lines
                // at parse time, not only on cache read.
                strings.optString(j).trim().takeIf {
                    it.isNotEmpty() && it.length < 1024 &&
                        '\n' !in it && '\r' !in it
                }?.let { lines += it }
            }
            if (lines.isNotEmpty()) {
                options += BridgeOption(
                    type, lines.take(6),
                    bridges.optString("source", "bridgedb"),
                )
            }
        }
        return options
    }

    /** Parse builtin: {"obfs4":[...],"snowflake":[...],"meek":[...]}. */
    private fun parseBuiltin(root: JSONObject): List<BridgeOption> {
        val options = mutableListOf<BridgeOption>()
        for (transport in TRANSPORT_PREFERENCE) {
            // Builtin keys meek lines "meek"; the PT/bridge
            // name is meek_lite (rank 4: meek after
            // Snowflake, before dnstt).
            val array = root.optJSONArray(transport)
                ?: if (transport == IPtProxy.MeekLite) {
                    root.optJSONArray("meek")
                } else {
                    null
                } ?: continue
            val lines = mutableListOf<String>()
            for (i in 0 until array.length()) {
                array.optString(i).trim().takeIf {
                    it.isNotEmpty() && it.length < 1024 &&
                        '\n' !in it && '\r' !in it
                }?.let { lines += it }
            }
            if (lines.isNotEmpty()) {
                options += BridgeOption(transport, lines.take(6), "builtin")
            }
        }
        return options
    }
}
