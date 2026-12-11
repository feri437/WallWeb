package app.wallweb.vpn

import android.content.Context
import android.content.SharedPreferences
import app.wallweb.vpn.engine.AutoBestPolicy
import org.json.JSONArray
import org.json.JSONObject
import kotlin.math.exp

object Prefs {
    private lateinit var prefs: SharedPreferences

    fun init(context: Context) {
        prefs = context.getSharedPreferences("wallweb", Context.MODE_PRIVATE)
    }

    /** WARP transport mode: "auto" | "wg" (WireGuard) | "masque". */
    var warpMode: String
        get() = prefs.getString("warp_mode", "auto") ?: "auto"
        set(value) = prefs.edit().putString("warp_mode", value).apply()

    val warpModeEnum: WarpMode
        get() = when (warpMode) {
            "wg" -> WarpMode.WIREGUARD
            "masque" -> WarpMode.MASQUE
            else -> WarpMode.AUTO
        }

    var selectedLocationId: String
        get() = prefs.getString("location", "auto") ?: "auto"
        set(value) = prefs.edit().putString("location", value).apply()

    // ------------------------------------------------- connection memory
    //
    // Learning memory (v0.2.3): every successful connect is recorded with
    // method/route, location choice, ping, connect duration and the network
    // identity (SSID/carrier). Route order is learned per network + time of
    // day; recent repeated failures temporarily deprioritize a method.
    // All of it stays on-device in SharedPreferences.

    data class RememberedBest(val candidateId: String, val latencyMs: Long, val atMs: Long)

    data class ConnectionRecord(
        val networkKey: String,
        val networkLabel: String,
        val candidateId: String,
        val locationId: String,
        val pingMs: Long,
        val connectDurationMs: Long,
        val atMs: Long,
        val timeBucket: Int,
    )

    data class FailureRecord(
        val networkKey: String,
        val candidateId: String,
        val locationId: String,
        val atMs: Long,
        val timeBucket: Int,
    )

    /** A network's learned best method, for Home suggestion + Settings. */
    data class NetworkBest(
        val record: ConnectionRecord,
        val successes: Int,
        val score: Double,
    )

    fun rememberedBest(networkKey: String): RememberedBest? {
        bestForNetwork(networkKey)?.let {
            return RememberedBest(it.record.candidateId, it.record.pingMs, it.record.atMs)
        }
        // Legacy v0.2.2 single-winner entry (also the pre-SSID wifi key).
        for (key in legacyKeys(networkKey)) {
            val raw = prefs.getString("best:$key", null) ?: continue
            val parts = raw.split("|")
            if (parts.size != 3) continue
            val atMs = parts[2].toLongOrNull() ?: continue
            if (System.currentTimeMillis() - atMs > AutoBestPolicy.MEMORY_EXPIRY_MS) continue
            return RememberedBest(parts[0], parts[1].toLongOrNull() ?: Long.MAX_VALUE, atMs)
        }
        return null
    }

    fun rememberBest(networkKey: String, candidateId: String, latencyMs: Long) {
        prefs.edit()
            .putString("best:$networkKey", "$candidateId|$latencyMs|${System.currentTimeMillis()}")
            .apply()
    }

    fun recordSuccess(
        networkKey: String,
        networkLabel: String,
        candidateId: String,
        locationId: String,
        pingMs: Long,
        connectDurationMs: Long,
    ) {
        val now = System.currentTimeMillis()
        val record = ConnectionRecord(
            networkKey, networkLabel, candidateId, locationId,
            pingMs.coerceAtLeast(1), connectDurationMs.coerceAtLeast(0),
            now, NetworkIdentity.timeBucket(now),
        )
        val all = (connectionHistory() + record)
            .filter { now - it.atMs <= HISTORY_RETENTION_MS }
            .takeLast(MAX_HISTORY)
        saveHistory(all)
        rememberBest(networkKey, candidateId, pingMs)
    }

    fun recordFailure(networkKey: String, candidateId: String, locationId: String) {
        val now = System.currentTimeMillis()
        val all = (failureHistory() + FailureRecord(
            networkKey, candidateId, locationId, now, NetworkIdentity.timeBucket(now),
        )).filter { now - it.atMs <= HISTORY_RETENTION_MS }.takeLast(MAX_HISTORY)
        saveFailures(all)
    }

    /**
     * Record a probe success for learning WITHOUT changing the
     * remembered best. Field log: ask-after-test probe wins for
     * h2/wg were never recorded (only the final winner was), so the
     * learner kept ranking failing h3 first.
     */
    fun recordProbeSuccess(
        networkKey: String,
        networkLabel: String,
        candidateId: String,
        locationId: String,
        pingMs: Long,
        connectDurationMs: Long,
    ) {
        val now = System.currentTimeMillis()
        val record = ConnectionRecord(
            networkKey, networkLabel, candidateId, locationId,
            pingMs.coerceAtLeast(1), connectDurationMs.coerceAtLeast(0),
            now, NetworkIdentity.timeBucket(now),
        )
        val all = (connectionHistory() + record)
            .filter { now - it.atMs <= HISTORY_RETENTION_MS }
            .takeLast(MAX_HISTORY)
        saveHistory(all)
    }

    fun connectionHistory(): List<ConnectionRecord> {
        val raw = prefs.getString(KEY_HISTORY, null) ?: return emptyList()
        return try {
            val array = JSONArray(raw)
            (0 until array.length()).mapNotNull { i ->
                val o = array.optJSONObject(i) ?: return@mapNotNull null
                ConnectionRecord(
                    o.optString("net"), o.optString("label"), o.optString("cand"),
                    o.optString("loc"), o.optLong("ping", Long.MAX_VALUE),
                    o.optLong("dur", 0), o.optLong("at", 0), o.optInt("bucket", -1),
                ).takeIf { it.candidateId.isNotEmpty() && it.atMs > 0 }
            }
        } catch (_: Throwable) {
            emptyList()
        }
    }

    fun failureHistory(): List<FailureRecord> {
        val raw = prefs.getString(KEY_FAILURES, null) ?: return emptyList()
        return try {
            val array = JSONArray(raw)
            (0 until array.length()).mapNotNull { i ->
                val o = array.optJSONObject(i) ?: return@mapNotNull null
                FailureRecord(
                    o.optString("net"), o.optString("cand"), o.optString("loc"),
                    o.optLong("at", 0), o.optInt("bucket", -1),
                ).takeIf { it.candidateId.isNotEmpty() && it.atMs > 0 }
            }
        } catch (_: Throwable) {
            emptyList()
        }
    }

    private fun saveHistory(records: List<ConnectionRecord>) {
        val array = JSONArray()
        records.forEach { r ->
            array.put(JSONObject()
                .put("net", r.networkKey).put("label", r.networkLabel)
                .put("cand", r.candidateId).put("loc", r.locationId)
                .put("ping", r.pingMs).put("dur", r.connectDurationMs)
                .put("at", r.atMs).put("bucket", r.timeBucket))
        }
        prefs.edit().putString(KEY_HISTORY, array.toString()).commit()
    }

    private fun saveFailures(records: List<FailureRecord>) {
        val array = JSONArray()
        records.forEach { r ->
            array.put(JSONObject()
                .put("net", r.networkKey).put("cand", r.candidateId)
                .put("loc", r.locationId).put("at", r.atMs)
                .put("bucket", r.timeBucket))
        }
        prefs.edit().putString(KEY_FAILURES, array.toString()).commit()
    }

    /** Keys that should count as "this network" (SSID key + legacy wifi). */
    private fun legacyKeys(networkKey: String): List<String> =
        if (networkKey.startsWith("wifi:")) listOf(networkKey, "wifi") else listOf(networkKey)

    private fun sameNetwork(recordKey: String, networkKey: String): Boolean =
        // Case-insensitive: pre-v0.3.7 records keyed the carrier with
        // whatever casing Android reported ("cell:SAMANTEL" vs
        // "cell:SamanTel") — they are the same network.
        recordKey.equals(networkKey, ignoreCase = true) ||
            legacyKeys(networkKey).any { recordKey.equals(it, ignoreCase = true) } ||
            (networkKey == "wifi" && recordKey.startsWith("wifi:"))

    /**
     * Learned score for one method on this network; lower is better.
     * Weighted ping + connect duration (recent and same-time-of-day records
     * weigh more), minus a small reliability bonus, plus a temporary penalty
     * for recent failures. Null when the method was never tried here.
     */
    fun candidateScore(
        networkKey: String,
        candidateId: String,
        locationId: String? = null,
    ): Double? {
        val now = System.currentTimeMillis()
        val bucket = NetworkIdentity.timeBucket(now)
        // Per-location scoring (v0.3.8 audit): a Tor success under the
        // Tor location must not reorder the Foreign ladder ahead of
        // untried nested routes. Null location = any (best-for-network).
        val successes = connectionHistory().filter {
            it.candidateId == candidateId && sameNetwork(it.networkKey, networkKey) &&
                now - it.atMs <= HISTORY_RETENTION_MS &&
                (locationId == null || it.locationId == locationId)
        }
        val failures = failureHistory().filter {
            it.candidateId == candidateId && sameNetwork(it.networkKey, networkKey) &&
                now - it.atMs <= FAILURE_PENALTY_WINDOW_MS &&
                (locationId == null || it.locationId == locationId)
        }
        if (successes.isEmpty() && failures.isEmpty()) return null
        var score = if (successes.isEmpty()) {
            UNKNOWN_SCORE
        } else {
            var weightSum = 0.0
            var weighted = 0.0
            for (r in successes) {
                val ageDays = (now - r.atMs) / 86_400_000.0
                var w = exp(-ageDays / 7.0)
                if (r.timeBucket == bucket) w *= 1.8
                if (locationId != null && r.locationId == locationId) w *= 1.3
                val ping = r.pingMs.coerceIn(1, 2_000).toDouble()
                val durationPenalty = (r.connectDurationMs / 40.0).coerceAtMost(300.0)
                weighted += w * (ping + durationPenalty)
                weightSum += w
            }
            weighted / weightSum - minOf(successes.size, 10) * 5.0
        }
        // Failure memory: each recent failure pushes the method back for a
        // while; the penalty decays as failures age out of the window.
        for (f in failures) {
            val ageHours = (now - f.atMs) / 3_600_000.0
            // 450, not 900: one outage must not demote a proven h2
            // below untried h3 and burn its scan next connect.
            score += 450.0 * exp(-ageHours / 6.0)
        }
        return score
    }

    /**
     * Failures/successes for one method on this network+location in
     * the last [windowMs]. Ask-after-test uses this to skip methods
     * that keep failing here (field log 2026-12-12: full ask probe
     * ~4.5 min, h3 + OpenVPN burning ~2.5 min of it) instead of
     * re-proving the same failure every connect.
     */
    fun recentOutcomes(
        networkKey: String,
        candidateId: String,
        locationId: String,
        windowMs: Long = 24L * 60 * 60 * 1000,
    ): Pair<Int, Int> {
        val now = System.currentTimeMillis()
        val failures = failureHistory().count {
            it.candidateId == candidateId && sameNetwork(it.networkKey, networkKey) &&
                it.locationId == locationId && now - it.atMs <= windowMs
        }
        val successes = connectionHistory().count {
            it.candidateId == candidateId && sameNetwork(it.networkKey, networkKey) &&
                it.locationId == locationId && now - it.atMs <= windowMs
        }
        return failures to successes
    }

    /**
     * Order [candidateIds] for this network: learned fastest first, then
     * untried methods in their original order, then methods that keep
     * failing here. Manual mode/location filtering happens before this, so
     * the user's explicit choice is always respected.
     */
    fun rankCandidates(
        networkKey: String,
        locationId: String,
        candidateIds: List<String>,
    ): List<String> {
        val scored = candidateIds.mapIndexed { index, id ->
            Triple(id, candidateScore(networkKey, id, locationId), index)
        }
        return scored.sortedWith(
            compareBy<Triple<String, Double?, Int>> { it.second ?: UNKNOWN_SCORE }
                .thenBy { it.third }
        ).map { it.first }
    }

    /** Fastest learned method for this network (any location), or null. */
    fun bestForNetwork(networkKey: String): NetworkBest? {
        val now = System.currentTimeMillis()
        val records = connectionHistory().filter {
            sameNetwork(it.networkKey, networkKey) && now - it.atMs <= HISTORY_RETENTION_MS
        }
        if (records.isEmpty()) return null
        return records.map { it.candidateId }.distinct()
            .mapNotNull { id ->
                val score = candidateScore(networkKey, id) ?: return@mapNotNull null
                val mine = records.filter { it.candidateId == id }
                // Representative record: best recent ping for display.
                val representative = mine.minByOrNull { it.pingMs } ?: return@mapNotNull null
                NetworkBest(representative, mine.size, score)
            }
            .minByOrNull { it.score }
    }

    /** Learned best per known network, most recently used first (Settings). */
    fun bestByNetwork(): List<NetworkBest> {
        val now = System.currentTimeMillis()
        val records = connectionHistory()
            .filter { now - it.atMs <= HISTORY_RETENTION_MS }
        return records.map { it.networkKey }.distinct()
            .mapNotNull { bestForNetwork(it) }
            .sortedByDescending { it.record.atMs }
    }

    /** Most recent successful connect anywhere (Home "last used"). */
    fun lastUsed(): ConnectionRecord? = connectionHistory().maxByOrNull { it.atMs }

    // ------------------------------------------------- VPN Gate servers
    // Per-server reachability memory: volunteer servers churn and UDP
    // is often blocked from Iran, so feed ping alone misranks them.
    // Proven servers go first; recently-failed ones sink; after
    // repeated UDP failures TCP servers are preferred.

    data class VpnGateServerMemory(
        val okCount: Int, val failCount: Int, val lastOkMs: Long,
        val lastFailMs: Long, val udp: Boolean,
        /** Last AUTH_FAILED (server rejected vpn/vpn): bad host. */
        val lastAuthFailMs: Long = 0,
        /** Last unreachable/poll-timeout (v0.4.2): dead or filtered. */
        val lastDeadMs: Long = 0,
        /** Server IP at last record — dead /24 detection. */
        val ip: String = "",
    )

    fun vpnGateMemory(): Map<String, VpnGateServerMemory> = try {
        val raw = prefs.getString("vpngate_servers", null) ?: return emptyMap()
        val obj = JSONObject(raw)
        obj.keys().asSequence().associateWith { host ->
            val o = obj.optJSONObject(host) ?: JSONObject()
            VpnGateServerMemory(
                o.optInt("ok"), o.optInt("fail"),
                o.optLong("lastOk"), o.optLong("lastFail"),
                o.optBoolean("udp", true), o.optLong("lastAuthFail"),
                o.optLong("lastDead"), o.optString("ip"),
            )
        }
    } catch (_: Throwable) {
        emptyMap()
    }

    fun recordVpnGateResult(
        host: String, udp: Boolean, ok: Boolean,
        authFailed: Boolean = false, dead: Boolean = false,
        ip: String? = null,
    ) {
        try {
            val now = System.currentTimeMillis()
            val obj = JSONObject(prefs.getString("vpngate_servers", null) ?: "{}")
            val entry = obj.optJSONObject(host) ?: JSONObject()
            if (ok) {
                entry.put("ok", entry.optInt("ok") + 1).put("lastOk", now)
            } else {
                entry.put("fail", entry.optInt("fail") + 1).put("lastFail", now)
                if (authFailed) entry.put("lastAuthFail", now)
                if (dead) entry.put("lastDead", now)
            }
            entry.put("udp", udp)
            if (!ip.isNullOrBlank()) entry.put("ip", ip)
            obj.put(host, entry)
            // Cap: drop oldest-fail entries beyond 200 hosts.
            if (obj.length() > 200) {
                val hosts = obj.keys().asSequence().toList()
                    .sortedBy { obj.optJSONObject(it)?.optLong("lastFail") ?: 0 }
                hosts.take(obj.length() - 200).forEach { obj.remove(it) }
            }
            prefs.edit().putString("vpngate_servers", obj.toString()).apply()
        } catch (_: Throwable) {
        }
    }

    /** Recent UDP failures (7 d): >=2 means prefer TCP on this network. */
    fun vpnGateUdpFailures(): Int {
        val cutoff = System.currentTimeMillis() - 7L * 24 * 3600 * 1000
        return vpnGateMemory().values.count {
            it.udp && it.lastFailMs > cutoff && it.lastFailMs > it.lastOkMs
        }
    }

    // SSTP certificate pins (TOFU per VPN Gate host; volunteers use
    // self-signed certs, so first-seen fingerprint is pinned and a
    // change fails that server). Cleared with connection memory.
    fun sstpCertPin(host: String): String? = try {
        prefs.getString("sstp_cert_$host", null)
    } catch (_: Throwable) {
        null
    }

    fun pinSstpCert(host: String, fingerprint: String) {
        try {
            prefs.edit().putString("sstp_cert_$host", fingerprint).apply()
        } catch (_: Throwable) {
        }
    }

    fun clearConnectionMemory() {
        val editor = prefs.edit()
        editor.remove(KEY_HISTORY).remove(KEY_FAILURES)
            .remove("vpngate_servers").remove("dns_auto_picked")
        prefs.all.keys
            .filter { it.startsWith("best:") || it.startsWith("byedpi_best_") || it.startsWith("sstp_cert_") }
            .forEach { editor.remove(it) }
        editor.apply()
    }

    // ------------------------------------------------- smart behavior toggles

    /** Auto-switch method when quality degrades badly (default ON). */
    var smartAutoSwitch: Boolean
        get() = prefs.getBoolean("smart_auto_switch", true)
        set(value) = prefs.edit().putBoolean("smart_auto_switch", value).apply()

    /** Reconnect with the new network's fastest method on network change. */
    var smartNetworkReconnect: Boolean
        get() = prefs.getBoolean("smart_network_reconnect", true)
        set(value) = prefs.edit().putBoolean("smart_network_reconnect", value).apply()

    /**
     * Ask-after-test: probe methods, show pings, let the user pick.
     * Default OFF = auto-select fastest and connect by itself.
     */
    var askAfterTest: Boolean
        get() = prefs.getBoolean("ask_after_test", false)
        set(value) = prefs.edit().putBoolean("ask_after_test", value).apply()

    /** Lighter probing/monitoring on low battery / battery saver. */
    var batteryAware: Boolean
        get() = prefs.getBoolean("battery_aware", true)
        set(value) = prefs.edit().putBoolean("battery_aware", value).apply()

    private const val KEY_HISTORY = "conn_history_v1"
    private const val KEY_FAILURES = "conn_failures_v1"
    private const val MAX_HISTORY = 200
    private const val HISTORY_RETENTION_MS = 30L * 24 * 60 * 60 * 1000
    private const val FAILURE_PENALTY_WINDOW_MS = 24L * 60 * 60 * 1000
    // Untried methods rank ahead of known-bad ones (field log: h3 kept
    // going first at score ~4000 because untried h2/wg scored 10000).
    private const val UNKNOWN_SCORE = 600.0

    // ------------------------------------------------- DNS services

    /** Selected DNS service id, or "auto" (fastest measured). */
    var dnsServiceId: String
        get() = prefs.getString("dns_service", "auto") ?: "auto"
        set(value) = prefs.edit().putString("dns_service", value).apply()

    /** Last auto-picked (fastest measured) DNS service id. */
    var dnsAutoPickedId: String?
        get() = prefs.getString("dns_auto_picked", null)
        set(value) = prefs.edit().putString("dns_auto_picked", value).apply()

    /** Smart Iran routing: domestic traffic direct, foreign via tunnel. */
    var smartRouting: Boolean
        get() = prefs.getBoolean("smart_routing", true)
        set(value) = prefs.edit().putBoolean("smart_routing", value).apply()

    /** ByeDPI light mode enabled (opportunistic, not main route). */
    var byeDpiEnabled: Boolean
        get() = prefs.getBoolean("byedpi_enabled", false)
        set(value) = prefs.edit().putBoolean("byedpi_enabled", value).apply()

    fun byeDpiBest(networkKey: String): String? =
        prefs.getString("byedpi_best_$networkKey", null)

    fun rememberByeDpiBest(networkKey: String, strategy: String) {
        prefs.edit().putString("byedpi_best_$networkKey", strategy).apply()
    }

    /** Selected VPN Gate country (ISO code), null = best server overall. */
    var vpnGateCountry: String?
        get() = prefs.getString("vpngate_country", null)
        set(value) = prefs.edit().putString("vpngate_country", value).apply()

    /** Selected Tor exit country (ISO code), null = Auto (any exit). */
    var torExitCountry: String?
        get() = prefs.getString("tor_exit_country", null)
        set(value) = prefs.edit().putString("tor_exit_country", value).apply()

    fun forgetBest(networkKey: String) {
        prefs.edit().remove("best:$networkKey").apply()
    }
}
