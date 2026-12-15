package app.wallweb.vpn

import android.content.Context
import android.content.SharedPreferences
import app.wallweb.vpn.engine.AutoBestPolicy
import org.json.JSONArray
import org.json.JSONObject
import kotlin.math.exp

object Prefs {
    private lateinit var prefs: SharedPreferences

    // Guards history/failure/vpngate read-modify-write: probe, monitor
    // and failover threads record concurrently and lost each other's
    // records (audit). Reentrant, so nested calls are fine.
    private val memoryLock = Any()

    // Parsed-history cache keyed by the raw JSON: candidateScore is
    // called per candidate per ranking and re-parsed both JSON arrays
    // every time (audit). Invalidated by any write (raw changes).
    @Volatile private var cachedHistoryRaw: String? = null
    @Volatile private var cachedHistory: List<ConnectionRecord> = emptyList()
    @Volatile private var cachedFailuresRaw: String? = null
    @Volatile private var cachedFailures: List<FailureRecord> = emptyList()

    // Parsed-object caches for the JSON learning stores
    // (burnt/rotation already had them; config-smart,
    // proof-failed and vpngate re-parsed their whole
    // JSON on every ranking/read). All access under
    // memoryLock: writers mutate the cached object in
    // place, readers must not race that mutation, and
    // the raw/obj pair can never tear (the old
    // unsynchronized burnt/rotation cache could pair
    // one write's raw with another's object).
    @Volatile private var cachedSmartRaw: String? = null
    @Volatile private var cachedSmart: JSONObject? = null
    @Volatile private var cachedProofRaw: String? = null
    @Volatile private var cachedProof: JSONObject? = null
    @Volatile private var cachedVpnGateRaw: String? = null
    @Volatile private var cachedVpnGate:
        Map<String, VpnGateServerMemory>? = null

    private fun smartObjLocked(): JSONObject {
        val raw = prefs.getString(KEY_CONFIG_SMART, null) ?: "{}"
        val cached = cachedSmart
        if (cached != null && raw == cachedSmartRaw) return cached
        val obj = try {
            JSONObject(raw)
        } catch (_: Throwable) {
            JSONObject()
        }
        cachedSmartRaw = raw
        cachedSmart = obj
        return obj
    }

    private fun proofObjLocked(): JSONObject {
        val raw = prefs.getString(KEY_PROOF_FAILED, null) ?: "{}"
        val cached = cachedProof
        if (cached != null && raw == cachedProofRaw) return cached
        val obj = try {
            JSONObject(raw)
        } catch (_: Throwable) {
            JSONObject()
        }
        cachedProofRaw = raw
        cachedProof = obj
        return obj
    }

    private fun saveProofLocked(obj: JSONObject) {
        val raw = obj.toString()
        cachedProofRaw = raw
        cachedProof = obj
        prefs.edit().putString(KEY_PROOF_FAILED, raw).apply()
    }

    /** Cap a per-network/per-host key namespace: these
     *  keys (best:/byedpi_best_/warp_scan_best_/cert
     *  pins) accumulated one entry per network/host
     *  forever — only byedpi_stats was capped. Only
     *  runs when [newKey] is actually new, so the
     *  prefs.all copy is not paid per write. Evicts
     *  oldest by trailing |timestamp when present. */
    private fun pruneKeyNamespaceLocked(
        editor: SharedPreferences.Editor,
        prefix: String,
        newKey: String,
        maxKeys: Int,
    ) {
        if (prefs.contains(newKey)) return
        val keys = prefs.all.keys.filter {
            it.startsWith(prefix) && it != newKey
        }
        if (keys.size < maxKeys) return
        val evict = keys.sortedBy { key ->
            prefs.getString(key, null)
                ?.substringAfterLast('|', "")
                ?.toLongOrNull() ?: 0L
        }.take(keys.size - maxKeys + 1)
        evict.forEach { editor.remove(it) }
    }

    /** Wrong-typed stored value = default, never a
     *  ClassCastException out of a settings getter. */
    private fun safeBoolean(key: String, default: Boolean): Boolean =
        try {
            prefs.getBoolean(key, default)
        } catch (_: Throwable) {
            default
        }

    private fun safeString(key: String, default: String?): String? =
        try {
            prefs.getString(key, default)
        } catch (_: Throwable) {
            default
        }

    fun init(context: Context) {
        prefs = context.getSharedPreferences("wallweb", Context.MODE_PRIVATE)
        synchronized(memoryLock) {
            cachedHistoryRaw = null
            cachedFailuresRaw = null
            cachedBurntRaw = null
            cachedBurnt = null
            cachedRotationRaw = null
            cachedRotation = null
            cachedSmartRaw = null
            cachedSmart = null
            cachedProofRaw = null
            cachedProof = null
            cachedVpnGateRaw = null
            cachedVpnGate = null
        }
    }

    /** Last config radar warm (audit 125): persisted
     *  so the 16-config/10-min battery+data cap also
     *  holds across process restarts, not only while
     *  the process lives. */
    var radarLastMs: Long
        get() = try {
            prefs.getLong("radar_last_ms", 0L)
        } catch (_: Throwable) {
            0L
        }
        set(value) = prefs.edit()
            .putLong("radar_last_ms", value).apply()

    /** Last automatic entry real-delay attempt (code
     *  127): persisted, so an incomplete/mass-failure
     *  pass cannot rerun on every app entry/process.
     *  Manual refresh and the manual button bypass it. */
    var autoRealDelayLastMs: Long
        get() = try {
            prefs.getLong("auto_real_delay_last_ms", 0L)
        } catch (_: Throwable) {
            0L
        }
        set(value) = prefs.edit()
            .putLong("auto_real_delay_last_ms", value)
            .apply()

    /** Last collapsed-catalog refill (1.1): persisted
     *  so process death cannot re-force-refresh hourly
     *  bound away on every cold Configs entry. */
    var collapseRefillLastMs: Long
        get() = try {
            prefs.getLong("collapse_refill_last_ms", 0L)
        } catch (_: Throwable) {
            0L
        }
        set(value) = prefs.edit()
            .putLong("collapse_refill_last_ms", value)
            .apply()

    /** App theme: "system" | "light" | "dark" | "amoled". */
    var themeMode: String
        get() = safeString("theme_mode", "system")
            ?.takeIf { it in setOf("system", "light", "dark", "amoled") }
            ?: "system"
        set(value) = prefs.edit().putString("theme_mode", value).apply()

    /** Apply [themeMode] app-wide. Called at startup (before the
     *  first activity) and when the user changes it in Settings;
     *  uiMode is in MainActivity configChanges, which recreates
     *  so light/dark resources actually swap. */
    fun applyThemeMode() {
        androidx.appcompat.app.AppCompatDelegate.setDefaultNightMode(
            when (themeMode) {
                "light" ->
                    androidx.appcompat.app.AppCompatDelegate.MODE_NIGHT_NO
                "dark", "amoled" ->
                    androidx.appcompat.app.AppCompatDelegate.MODE_NIGHT_YES
                else ->
                    androidx.appcompat.app.AppCompatDelegate
                        .MODE_NIGHT_FOLLOW_SYSTEM
            }
        )
    }

    /** Online-count opt-out (v0.7.31, Settings toggle).
     *  Default ON per Farham's order; only an explicit
     *  Settings opt-out turns the heartbeat off. */
    fun presenceEnabled(): Boolean = try {
        prefs.getBoolean("presence_enabled", true)
    } catch (_: Throwable) {
        // Fail closed: an unreadable opt-out must never
        // read as consent to heartbeat.
        false
    }

    fun setPresenceEnabled(enabled: Boolean) {
        try {
            prefs.edit()
                .putBoolean("presence_enabled", enabled)
                .apply()
        } catch (_: Throwable) {
        }
    }

    /**
     * Anonymous presence id, ROTATED DAILY (audit):
     * SHA-256 of a random UUID minted fresh each UTC
     * day. Only the hash ever leaves the phone and
     * the server keeps it in memory for 90 s (online
     * count), so the count works exactly as before
     * within a day — but yesterday's hash cannot be
     * linked to today's, unlike the old permanent
     * per-install id, which let the host (or anyone
     * with its logs) track one install across days.
     * The legacy permanent id is deleted on first
     * use of the rotating one. At the UTC-midnight
     * rollover the old hash simply expires server-
     * side (90 s), so at most a momentary +1.
     */
    fun presenceIdHash(): String {
        // Serialized + committed: two racing first
        // heartbeats used to mint two ids (double count
        // for 90 s), and apply() could lose the id to a
        // process kill, minting a fresh one next launch.
        val today = java.time.LocalDate.now(
            java.time.ZoneOffset.UTC,
        ).toString()
        val raw = synchronized(memoryLock) {
            val storedDay = prefs.getString(
                "presence_day", null,
            )
            val storedId = prefs.getString(
                "presence_day_id", null,
            )?.takeIf { it.isNotEmpty() }
            if (storedDay == today && storedId != null) {
                storedId
            } else {
                java.util.UUID.randomUUID().toString()
                    .also { minted ->
                        prefs.edit()
                            .putString("presence_day", today)
                            .putString(
                                "presence_day_id", minted,
                            )
                            // Retire the permanent id.
                            .remove("presence_install_id")
                            .commit()
                    }
            }
        }
        val digest = java.security.MessageDigest.getInstance("SHA-256")
            .digest(raw.toByteArray(Charsets.UTF_8))
        return digest.joinToString("") { "%02x".format(it) }
    }

    /** WARP transport mode: "auto" | "wg" (WireGuard) | "masque". */
    var warpMode: String
        get() = safeString("warp_mode", "auto")
            ?.takeIf { it in setOf("auto", "wg", "masque") }
            ?: "auto"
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

    /**
     * THE selection write (v0.7.39): selectedLocationId is
     * the single source; the legacy chain flag is derived
     * here so a stale flag can never make Configs show
     * chain while Home/Protocols show Tor/WARP/etc.
     */
    fun selectLocation(id: String) {
        // Protocol and exit country are independent
        // (v1.0.3): picking a protocol keeps the picked
        // location, and picking a location never changes
        // the protocol. Connect pins the selected
        // protocol to that country.
        prefs.edit()
            .putString("location", id)
            .putBoolean("config_chain_enabled", id == "chain")
            .apply()
    }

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
        /** Median HTTPS real delay at connect; 0 = unmeasured
         *  (or a pre-real-delay record whose mixed TCP/cold
         *  number must never display or rank as ping). */
        val pingMs: Long,
        val connectDurationMs: Long,
        val atMs: Long,
        val timeBucket: Int,
        /** Exit country code at connect time; null in old records. */
        val exitCountry: String? = null,
    )

    data class FailureRecord(
        val networkKey: String,
        val candidateId: String,
        val locationId: String,
        val atMs: Long,
        val timeBucket: Int,
        /** Picked country at failure time (core audit P2:
         *  learning key includes picked country); null in
         *  old records / unpinned methods. */
        val exitCountry: String? = null,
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
            val raw = prefs.getString("best:${key.take(256)}", null) ?: continue
            val parts = raw.split("|")
            if (parts.size != 3) continue
            val atMs = parts[2].toLongOrNull() ?: continue
            if (System.currentTimeMillis() - atMs !in 0..AutoBestPolicy.MEMORY_EXPIRY_MS) continue
            // Legacy entry predates the real-delay metric:
            // its number is not comparable — unknown.
            return RememberedBest(parts[0], Long.MAX_VALUE, atMs)
        }
        return null
    }

    fun rememberBest(networkKey: String, candidateId: String, latencyMs: Long) {
        synchronized(memoryLock) {
            val key = "best:${networkKey.take(256)}"
            val editor = prefs.edit().putString(
                key,
                "${candidateId.take(256)}|$latencyMs|" +
                    System.currentTimeMillis(),
            )
            pruneKeyNamespaceLocked(editor, "best:", key, 50)
            editor.apply()
        }
    }

    fun recordSuccess(
        networkKey: String,
        networkLabel: String,
        candidateId: String,
        locationId: String,
        pingMs: Long,
        connectDurationMs: Long,
        exitCountry: String? = null,
    ) {
        synchronized(memoryLock) {
            val now = System.currentTimeMillis()
            val record = ConnectionRecord(
                networkKey, networkLabel, candidateId, locationId,
                pingMs.takeIf { it in 1..600_000 } ?: 0,
                connectDurationMs.coerceAtLeast(0),
                now, NetworkIdentity.timeBucket(now),
                exitCountry?.uppercase()?.takeIf { it.length == 2 },
            )
            val all = (connectionHistory() + record)
                .filter { now - it.atMs in 0..HISTORY_RETENTION_MS }
                .takeLast(MAX_HISTORY)
            saveHistory(all)
            if (pingMs in 1..600_000) {
                rememberBest(networkKey, candidateId, pingMs)
            }
        }
    }

    fun recordFailure(
        networkKey: String, candidateId: String, locationId: String,
        exitCountry: String? = null,
    ) {
        synchronized(memoryLock) {
            val now = System.currentTimeMillis()
            val all = (failureHistory() + FailureRecord(
                networkKey, candidateId, locationId, now,
                NetworkIdentity.timeBucket(now),
                exitCountry?.uppercase()?.takeIf { it.length == 2 },
            )).filter { now - it.atMs in 0..HISTORY_RETENTION_MS }.takeLast(MAX_HISTORY)
            saveFailures(all)
        }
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
        exitCountry: String? = null,
    ) {
        synchronized(memoryLock) {
            val now = System.currentTimeMillis()
            val record = ConnectionRecord(
                networkKey, networkLabel, candidateId, locationId,
                pingMs.takeIf { it in 1..600_000 } ?: 0,
                connectDurationMs.coerceAtLeast(0),
                now, NetworkIdentity.timeBucket(now),
                exitCountry?.uppercase()?.takeIf { it.length == 2 },
            )
            val all = (connectionHistory() + record)
                .filter { now - it.atMs in 0..HISTORY_RETENTION_MS }
                .takeLast(MAX_HISTORY)
            saveHistory(all)
        }
    }

    fun connectionHistory(): List<ConnectionRecord> = synchronized(memoryLock) {
        val raw = prefs.getString(KEY_HISTORY, null) ?: return@synchronized emptyList()
        if (raw == cachedHistoryRaw) return@synchronized cachedHistory
        val parsed = try {
            val array = JSONArray(raw)
            // Read cap = write cap: a legacy/corrupt
            // oversized array parsed (and retained)
            // whole; only the newest MAX_HISTORY count.
            val start = maxOf(0, array.length() - MAX_HISTORY)
            (start until array.length()).mapNotNull { i ->
                val o = array.optJSONObject(i) ?: return@mapNotNull null
                ConnectionRecord(
                    o.optString("net").take(256),
                    o.optString("label").take(256),
                    o.optString("cand").take(256),
                    o.optString("loc").take(256),
                    // pv<2 = mixed TCP/cold-HTTPS era: the
                    // success counts, its ping does not.
                    if (o.optInt("pv", 0) >= 2) {
                        o.optLong("ping", 0)
                            .takeIf { it in 1..600_000 } ?: 0
                    } else {
                        0
                    },
                    o.optLong("dur", 0), o.optLong("at", 0), o.optInt("bucket", -1),
                    // Backward-compatible: old records have no exit.
                    o.optString("exit").ifEmpty { null },
                ).takeIf { it.candidateId.isNotEmpty() && it.atMs > 0 }
            }
        } catch (_: Throwable) {
            emptyList()
        }
        cachedHistoryRaw = raw
        cachedHistory = parsed
        parsed
    }

    fun failureHistory(): List<FailureRecord> = synchronized(memoryLock) {
        val raw = prefs.getString(KEY_FAILURES, null) ?: return@synchronized emptyList()
        if (raw == cachedFailuresRaw) return@synchronized cachedFailures
        val parsed = try {
            val array = JSONArray(raw)
            val start = maxOf(0, array.length() - MAX_HISTORY)
            (start until array.length()).mapNotNull { i ->
                val o = array.optJSONObject(i) ?: return@mapNotNull null
                FailureRecord(
                    o.optString("net").take(256),
                    o.optString("cand").take(256),
                    o.optString("loc").take(256),
                    o.optLong("at", 0), o.optInt("bucket", -1),
                    o.optString("exit").ifEmpty { null },
                ).takeIf { it.candidateId.isNotEmpty() && it.atMs > 0 }
            }
        } catch (_: Throwable) {
            emptyList()
        }
        cachedFailuresRaw = raw
        cachedFailures = parsed
        parsed
    }

    private fun saveHistory(records: List<ConnectionRecord>) {
        val array = JSONArray()
        records.forEach { r ->
            array.put(JSONObject()
                .put("net", r.networkKey).put("label", r.networkLabel)
                .put("cand", r.candidateId).put("loc", r.locationId)
                .put("ping", r.pingMs).put("pv", 2)
                .put("dur", r.connectDurationMs)
                .put("at", r.atMs).put("bucket", r.timeBucket)
                .put("exit", r.exitCountry ?: ""))
        }
        val raw = array.toString()
        // apply(), not commit(): learning records are
        // written per probe success/failure and commit
        // fsynced the whole prefs file on the caller
        // thread each time. Losing the last record to
        // a process kill is acceptable; session state
        // (savePersistedSession) still commits.
        prefs.edit().putString(KEY_HISTORY, raw).apply()
        cachedHistoryRaw = raw
        cachedHistory = records
    }

    private fun saveFailures(records: List<FailureRecord>) {
        val array = JSONArray()
        records.forEach { r ->
            array.put(JSONObject()
                .put("net", r.networkKey).put("cand", r.candidateId)
                .put("loc", r.locationId).put("at", r.atMs)
                .put("bucket", r.timeBucket)
                .put("exit", r.exitCountry ?: ""))
        }
        val raw = array.toString()
        prefs.edit().putString(KEY_FAILURES, raw).apply()
        cachedFailuresRaw = raw
        cachedFailures = records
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
        // Picked country (core audit P2): a DE win must not
        // boost the same candidate for a JP pick. Null =
        // unpinned (any country counts).
        country: String? = null,
    ): Double? {
        val now = System.currentTimeMillis()
        val bucket = NetworkIdentity.timeBucket(now)
        // Per-location scoring (v0.3.8 audit): a Tor success under the
        // Tor location must not reorder the Foreign ladder ahead of
        // untried nested routes. Null location = any (best-for-network).
        // Age must be 0..window (v0.7.8): a future-dated
        // record (clock moved back) has negative age,
        // which passed a plain <= window check and got
        // exp(+age) > 1 weight / penalty, distorting the
        // ranking until real time caught up. Same guard
        // bestForNetwork already had.
        val successes = connectionHistory().filter {
            it.candidateId == candidateId && sameNetwork(it.networkKey, networkKey) &&
                now - it.atMs in 0..HISTORY_RETENTION_MS &&
                (locationId == null || it.locationId == locationId) &&
                (country == null || it.exitCountry == country)
        }
        val failures = failureHistory().filter {
            it.candidateId == candidateId && sameNetwork(it.networkKey, networkKey) &&
                now - it.atMs in 0..FAILURE_PENALTY_WINDOW_MS &&
                (locationId == null || it.locationId == locationId) &&
                (country == null || it.exitCountry == country)
        }
        if (successes.isEmpty() && failures.isEmpty()) return null
        var score = if (successes.isEmpty()) {
            UNKNOWN_SCORE
        } else {
            var weightSum = 0.0
            var weighted = 0.0
            for (r in successes) {
                val ageDays = ((now - r.atMs) / 86_400_000.0)
                    .coerceAtLeast(0.0)
                var w = exp(-ageDays / 7.0)
                if (r.timeBucket == bucket) w *= 1.8
                if (locationId != null && r.locationId == locationId) w *= 1.3
                val ping = if (r.pingMs in 1..600_000) {
                    r.pingMs.coerceIn(1, 2_000).toDouble()
                } else {
                    // Unmeasured: neutral, never 1 ms-best.
                    1_200.0
                }
                val durationPenalty = (r.connectDurationMs / 40.0).coerceAtMost(300.0)
                weighted += w * (ping + durationPenalty)
                weightSum += w
            }
            weighted / weightSum - minOf(successes.size, 10) * 5.0
        }
        // Failure memory: each recent failure pushes the method back for a
        // while; the penalty decays as failures age out of the window.
        for (f in failures) {
            val ageHours = ((now - f.atMs) / 3_600_000.0)
                .coerceAtLeast(0.0)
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
        country: String? = null,
    ): Pair<Int, Int> {
        val now = System.currentTimeMillis()
        val failures = failureHistory().count {
            it.candidateId == candidateId && sameNetwork(it.networkKey, networkKey) &&
                it.locationId == locationId &&
                (country == null || it.exitCountry == country) &&
                now - it.atMs in 0..windowMs
        }
        val successes = connectionHistory().count {
            it.candidateId == candidateId && sameNetwork(it.networkKey, networkKey) &&
                it.locationId == locationId &&
                (country == null || it.exitCountry == country) &&
                now - it.atMs in 0..windowMs
        }
        return failures to successes
    }

    /**
     * True when [candidateId] connected on this network
     * within [windowMs] (any location: a MASQUE h3 win
     * under WARP proves QUIC passes here for Auto too).
     * The h2/h3 carrier preference uses this — score alone
     * cannot tell a proven route from a merely unpenalized
     * one.
     */
    fun hasRecentSuccess(
        networkKey: String,
        candidateId: String,
        windowMs: Long = AutoBestPolicy.MEMORY_EXPIRY_MS,
    ): Boolean {
        val now = System.currentTimeMillis()
        return connectionHistory().any {
            it.candidateId == candidateId &&
                sameNetwork(it.networkKey, networkKey) &&
                now - it.atMs in 0..windowMs
        }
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
        country: String? = null,
    ): List<String> {
        val scored = candidateIds.mapIndexed { index, id ->
            Triple(
                id,
                candidateScore(networkKey, id, locationId, country),
                index,
            )
        }
        return scored.sortedWith(
            compareBy<Triple<String, Double?, Int>> { it.second ?: UNKNOWN_SCORE }
                .thenBy { it.third }
        ).map { it.first }
    }

    /**
     * Fastest learned method for this network, or null. With
     * [locationId] set the ranking is scoped to that location (a Tor
     * win must not make Tor the "learned best" for the Auto ladder);
     * null = any location (Home/Settings display).
     */
    fun bestForNetwork(
        networkKey: String, locationId: String? = null,
        country: String? = null,
    ): NetworkBest? {
        val now = System.currentTimeMillis()
        // Learned-best eligibility expires (v0.7.7): this
        // used the 30 d history retention, and candidateScore
        // normalizes its age weights away for a lone record,
        // so a month-old win still gated probing, took the
        // remembered budget and drove the Home suggestion /
        // recommendation. MEMORY_EXPIRY_MS (7 d) is the
        // policy the legacy rememberedBest already applied.
        // Ranking (candidateScore/rankCandidates) keeps the
        // longer retention; only best/budget/recommendation
        // eligibility — all fed from here — expires.
        val records = connectionHistory().filter {
            sameNetwork(it.networkKey, networkKey) &&
                now - it.atMs in 0..AutoBestPolicy.MEMORY_EXPIRY_MS &&
                (locationId == null || it.locationId == locationId) &&
                (country == null || it.exitCountry == country)
        }
        if (records.isEmpty()) return null
        return records.map { it.candidateId }.distinct()
            .mapNotNull { id ->
                val score = candidateScore(
                    networkKey, id, locationId, country,
                )
                    ?: return@mapNotNull null
                val mine = records.filter { it.candidateId == id }
                // Representative record for display: best
                // KNOWN ping (unknown 0 must not win), else
                // the most recent success.
                val measured = mine
                    .filter { it.pingMs in 1..600_000 }
                    .sortedBy { it.pingMs }
                // Median record, not the best-ever ping:
                // the chip quotes this number as typical.
                val representative = measured
                    .getOrNull(measured.size / 2)
                    ?: mine.maxByOrNull { it.atMs }
                    ?: return@mapNotNull null
                NetworkBest(representative, mine.size, score)
            }
            .minByOrNull { it.score }
    }

    /** Learned best per known network, most recently used first (Settings). */
    fun bestByNetwork(): List<NetworkBest> {
        val now = System.currentTimeMillis()
        val records = connectionHistory()
            .filter { now - it.atMs in 0..HISTORY_RETENTION_MS }
        // Canonical grouping (v0.7.39): casing variants
        // and legacy wifi/wifi:SSID are one network, not
        // duplicate Settings rows.
        val groups = records.groupBy { r ->
            val k = r.networkKey.lowercase()
            if (k == "wifi" || k.startsWith("wifi:")) {
                "wifi"
            } else {
                k
            }
        }
        return groups.values.mapNotNull { group ->
            val key = group.maxByOrNull { it.atMs }
                ?.networkKey ?: return@mapNotNull null
            bestForNetwork(key)
        }.sortedByDescending { it.record.atMs }
    }

    /** Per-method status on one network (Locations cards). */
    data class MethodStatus(
        val lastPingMs: Long?,
        val lastAtMs: Long?,
        val successes: Int,
        val failures: Int,
    )

    /**
     * Status of [candidateIds] on [networkKey] from existing
     * records: last ping + when + success count, or failure count
     * when it never succeeded here. Location-agnostic (a method is
     * a method); retention window applies.
     */
    fun methodStatus(
        networkKey: String,
        candidateIds: List<String>,
        locationId: String? = null,
        country: String? = null,
    ): Map<String, MethodStatus> {
        val now = System.currentTimeMillis()
        val successes = connectionHistory().filter {
            sameNetwork(it.networkKey, networkKey) &&
                now - it.atMs in 0..HISTORY_RETENTION_MS &&
                (locationId == null ||
                    it.locationId == locationId) &&
                (country == null || it.exitCountry == country)
        }
        val failures = failureHistory().filter {
            sameNetwork(it.networkKey, networkKey) &&
                now - it.atMs in 0..HISTORY_RETENTION_MS &&
                (locationId == null ||
                    it.locationId == locationId) &&
                (country == null || it.exitCountry == country)
        }
        return candidateIds.associateWith { id ->
            val mine = successes.filter { it.candidateId == id }
            val last = mine.maxByOrNull { it.atMs }
            MethodStatus(
                lastPingMs = last?.pingMs?.takeIf { it in 1..600_000 },
                lastAtMs = last?.atMs,
                successes = mine.size,
                failures = failures.count { it.candidateId == id },
            )
        }
    }

    /** Most recent successful connect anywhere (Home "last used"). */
    fun lastUsed(): ConnectionRecord? {
        val now = System.currentTimeMillis()
        return connectionHistory()
            .filter {
                now - it.atMs in
                    0..AutoBestPolicy.MEMORY_EXPIRY_MS
            }
            .maxByOrNull { it.atMs }
    }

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

    fun vpnGateMemory(): Map<String, VpnGateServerMemory> =
        synchronized(memoryLock) {
            try {
                val raw = prefs.getString("vpngate_servers", null)
                    ?: return@synchronized emptyMap()
                val cached = cachedVpnGate
                if (cached != null && raw == cachedVpnGateRaw) {
                    return@synchronized cached
                }
                val obj = JSONObject(raw)
                val parsed = obj.keys().asSequence()
                    .associateWith { host ->
                        val o = obj.optJSONObject(host)
                            ?: JSONObject()
                        VpnGateServerMemory(
                            o.optInt("ok"), o.optInt("fail"),
                            o.optLong("lastOk"),
                            o.optLong("lastFail"),
                            o.optBoolean("udp", true),
                            o.optLong("lastAuthFail"),
                            o.optLong("lastDead"),
                            o.optString("ip").take(64),
                        )
                    }
                cachedVpnGateRaw = raw
                cachedVpnGate = parsed
                parsed
            } catch (_: Throwable) {
                emptyMap()
            }
        }

    fun recordVpnGateResult(
        host: String, udp: Boolean, ok: Boolean,
        authFailed: Boolean = false, dead: Boolean = false,
        ip: String? = null,
    ) {
        synchronized(memoryLock) {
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
            // Cap: drop least-recently-active entries beyond 200
            // hosts. Sorting by lastFail alone evicted proven hosts
            // that simply never failed (lastFail=0 sorted first).
            if (obj.length() > 200) {
                val hosts = obj.keys().asSequence().toList()
                    .sortedBy { host ->
                        val o = obj.optJSONObject(host)
                        maxOf(
                            o?.optLong("lastOk") ?: 0,
                            o?.optLong("lastFail") ?: 0,
                            o?.optLong("lastAuthFail") ?: 0,
                            o?.optLong("lastDead") ?: 0,
                        )
                    }
                hosts.take(obj.length() - 200).forEach { obj.remove(it) }
            }
            val raw = obj.toString()
            cachedVpnGateRaw = null
            cachedVpnGate = null
            prefs.edit().putString("vpngate_servers", raw).apply()
        } catch (_: Throwable) {
        }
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
        prefs.getString("sstp_cert_${host.take(253)}", null)
    } catch (_: Throwable) {
        null
    }

    fun pinSstpCert(host: String, fingerprint: String) {
        try {
            synchronized(memoryLock) {
                val key = "sstp_cert_${host.take(253)}"
                val editor = prefs.edit().putString(
                    key,
                    "${fingerprint.take(128)}|" +
                        System.currentTimeMillis(),
                )
                pruneKeyNamespaceLocked(
                    editor, "sstp_cert_", key, 200,
                )
                editor.apply()
            }
        } catch (_: Throwable) {
        }
    }

    // SoftEther certificate pins: same TOFU policy as SSTP,
    // separate namespace (same volunteer, own first-seen proof).
    fun softEtherCertPin(host: String): String? = try {
        prefs.getString("softether_cert_${host.take(253)}", null)
    } catch (_: Throwable) {
        null
    }

    fun pinSoftEtherCert(host: String, fingerprint: String) {
        try {
            synchronized(memoryLock) {
                val key = "softether_cert_${host.take(253)}"
                val editor = prefs.edit().putString(
                    key,
                    "${fingerprint.take(128)}|" +
                        System.currentTimeMillis(),
                )
                pruneKeyNamespaceLocked(
                    editor, "softether_cert_", key, 200,
                )
                editor.apply()
            }
        } catch (_: Throwable) {
        }
    }

    // Proof-failed config endpoints (v0.7.22): an endpoint
    // whose in-tunnel proof failed is skipped by direct/
    // chain candidate selection for 24 h, across restarts
    // (phone log: 7 TCP-alive proof-dead tries, same
    // endpoint twice). Success clears the endpoint.
    fun proofFailedEndpoints(): Set<String> =
        synchronized(memoryLock) {
            try {
                val now = System.currentTimeMillis()
                val obj = proofObjLocked()
                obj.keys().asSequence().filter { key ->
                    now - obj.optLong(key) in
                        0..PROOF_FAILED_TTL_MS
                }.toSet()
            } catch (_: Throwable) {
                emptySet()
            }
        }

    fun recordProofFailedEndpoint(endpointKey: String) =
        recordProofFailedEndpoints(listOf(endpointKey), null)

    /**
     * Record under BOTH canonical forms, scoped by
     * route (v0.7.23): a direct proof failure (local
     * network cannot reach the endpoint) says nothing
     * about the chain route through WARP, and vice
     * versa. [scope] = "direct" | "chain" | null
     * (legacy unscoped, matches both on read).
     */
    fun recordProofFailedEndpoints(
        endpointKeys: Collection<String>,
        scope: String?,
    ) {
        synchronized(memoryLock) {
            try {
                val now = System.currentTimeMillis()
                val obj = proofObjLocked()
                for (key in endpointKeys) {
                    obj.put(
                        if (scope == null) key
                        else "$scope|$key",
                        now,
                    )
                }
                val stale = obj.keys().asSequence().filter {
                    now - obj.optLong(it) !in
                        0..PROOF_FAILED_TTL_MS
                }.toList()
                stale.forEach { obj.remove(it) }
                if (obj.length() > 500) {
                    obj.keys().asSequence().toList()
                        .sortedBy { obj.optLong(it) }
                        .take(obj.length() - 500)
                        .forEach { obj.remove(it) }
                }
                saveProofLocked(obj)
            } catch (_: Throwable) {
            }
        }
    }

    fun clearProofFailedEndpoint(endpointKey: String) =
        clearProofFailedEndpoints(listOf(endpointKey))

    /** Clear every form/scope of an endpoint (success). */
    fun clearProofFailedEndpoints(
        endpointKeys: Collection<String>,
    ) {
        synchronized(memoryLock) {
            try {
                if (prefs.getString(KEY_PROOF_FAILED, null) == null) {
                    return
                }
                val obj = proofObjLocked()
                var changed = false
                for (key in endpointKeys) {
                    for (scoped in listOf(
                        key, "direct|$key", "chain|$key",
                    )) {
                        if (obj.has(scoped)) {
                            obj.remove(scoped)
                            changed = true
                        }
                    }
                }
                if (changed) saveProofLocked(obj)
            } catch (_: Throwable) {
            }
        }
    }

    /** Scoped proof-failed check (legacy unscoped matches). */
    fun isProofFailed(
        endpointKeys: Collection<String>,
        scope: String,
    ): Boolean {
        val failed = proofFailedEndpoints()
        return endpointKeys.any { key ->
            key in failed || "$scope|$key" in failed
        }
    }

    // Burnt IP/SNI/domain memory (ACTIONABLE rank 2):
    // IP/SNI reputation matters more than the config —
    // a reconstructed SNI behind a CDN was blocked in
    // <24 h. One failure is not proof (local network,
    // dead credential), so a key burns only at
    // [BURNT_STRIKES] strikes; success clears it. Burnt
    // keys rank last and fill a country slot only when
    // no clean alternative exists (rotation/drop).
    @Volatile private var cachedBurntRaw: String? = null
    @Volatile private var cachedBurnt: JSONObject? = null

    private fun burntObjLocked(): JSONObject {
        val raw = prefs.getString(KEY_BURNT, null) ?: "{}"
        val cached = cachedBurnt
        if (cached != null && raw == cachedBurntRaw) {
            return cached
        }
        val obj = try {
            JSONObject(raw)
        } catch (_: Throwable) {
            JSONObject()
        }
        cachedBurntRaw = raw
        cachedBurnt = obj
        return obj
    }

    private fun burntTtlMs(key: String): Long =
        if (key.startsWith("ip|")) {
            7L * 24 * 3600 * 1000
        } else {
            3L * 24 * 3600 * 1000
        }

    /** Currently burnt reputation keys. */
    fun burntKeys(): Set<String> = synchronized(memoryLock) {
        try {
            val now = System.currentTimeMillis()
            val obj = burntObjLocked()
            obj.keys().asSequence().filter { key ->
                val e = obj.optJSONObject(key)
                e != null && e.optInt("n") >= BURNT_STRIKES &&
                    now - e.optLong("at") in 0..burntTtlMs(key)
            }.toSet()
        } catch (_: Throwable) {
            emptySet()
        }
    }

    /** Add one strike per key (proof/download failure). */
    fun recordBurntStrikes(keys: Collection<String>) =
        applyBurntOutcomes(listOf(true to keys))

    /** Success proves the IP/SNI alive: clear its strikes. */
    fun clearBurntKeys(keys: Collection<String>) =
        applyBurntOutcomes(listOf(false to keys))

    /**
     * Batch burnt outcomes in order (true = strike,
     * false = clear): ONE parse/serialize/prefs write
     * for the whole batch. The real-ping batch called
     * record/clear per result — up to ~364 whole-JSON
     * parses + whole-prefs-file writes per ping-all.
     * Order preserved: a key struck then cleared (or
     * vice versa) ends as the last op left it, exactly
     * as the sequential calls did.
     */
    fun applyBurntOutcomes(
        ops: List<Pair<Boolean, Collection<String>>>,
    ) {
        if (ops.all { it.second.isEmpty() }) return
        synchronized(memoryLock) {
            try {
                val now = System.currentTimeMillis()
                val obj = burntObjLocked()
                var changed = false
                for ((strike, keys) in ops) {
                    for (key in keys) {
                        if (strike) {
                            val e = obj.optJSONObject(key)
                            // Strikes decay: a strike older
                            // than 24 h no longer stacks.
                            val prior = if (e != null &&
                                now - e.optLong("at") in
                                0..24L * 3600 * 1000
                            ) {
                                e.optInt("n")
                            } else {
                                0
                            }
                            obj.put(
                                key,
                                JSONObject()
                                    .put("n", prior + 1)
                                    .put("at", now),
                            )
                            changed = true
                        } else if (obj.has(key)) {
                            obj.remove(key)
                            changed = true
                        }
                    }
                }
                if (!changed) return
                val stale = obj.keys().asSequence().filter {
                    val e = obj.optJSONObject(it)
                    e == null ||
                        now - e.optLong("at") !in
                        0..burntTtlMs(it)
                }.toList()
                stale.forEach { obj.remove(it) }
                if (obj.length() > 500) {
                    obj.keys().asSequence().toList()
                        .sortedBy {
                            obj.optJSONObject(it)
                                ?.optLong("at") ?: 0
                        }
                        .take(obj.length() - 500)
                        .forEach { obj.remove(it) }
                }
                val raw = obj.toString()
                cachedBurntRaw = raw
                cachedBurnt = obj
                prefs.edit().putString(KEY_BURNT, raw).apply()
            } catch (_: Throwable) {
            }
        }
    }

    // Endpoint rotation memory (rank 2): when each
    // IP/SNI/domain was first seen and last actually
    // used. Ranking prefers fresh endpoints (newly seen,
    // never/recently-not used) so selection rotates off
    // a hot IP/SNI before it burns.
    @Volatile private var cachedRotationRaw: String? = null
    @Volatile private var cachedRotation: JSONObject? = null

    private fun rotationObjLocked(): JSONObject {
        val raw = prefs.getString(KEY_ROTATION, null) ?: "{}"
        val cached = cachedRotation
        if (cached != null && raw == cachedRotationRaw) {
            return cached
        }
        val obj = try {
            JSONObject(raw)
        } catch (_: Throwable) {
            JSONObject()
        }
        cachedRotationRaw = raw
        cachedRotation = obj
        return obj
    }

    private fun saveRotation(obj: JSONObject) {
        // Cap: drop least-recently-used/seen beyond 2000.
        if (obj.length() > 2000) {
            obj.keys().asSequence().toList()
                .sortedBy {
                    val e = obj.optJSONObject(it)
                    maxOf(
                        e?.optLong("first") ?: 0,
                        e?.optLong("used") ?: 0,
                    )
                }
                .take(obj.length() - 2000)
                .forEach { obj.remove(it) }
        }
        val raw = obj.toString()
        cachedRotationRaw = raw
        cachedRotation = obj
        prefs.edit().putString(KEY_ROTATION, raw).apply()
    }

    /** Note first-seen for catalog endpoints (idempotent). */
    fun noteEndpointsSeen(keys: Collection<String>) {
        if (keys.isEmpty()) return
        synchronized(memoryLock) {
            try {
                val obj = rotationObjLocked()
                val now = System.currentTimeMillis()
                var changed = false
                for (key in keys) {
                    if (!obj.has(key)) {
                        obj.put(
                            key,
                            JSONObject()
                                .put("first", now)
                                .put("used", 0L)
                                .put("uses", 0),
                        )
                        changed = true
                    }
                }
                if (changed) saveRotation(obj)
            } catch (_: Throwable) {
            }
        }
    }

    /** Record an actual connect use of these keys. */
    fun recordEndpointUse(keys: Collection<String>) {
        if (keys.isEmpty()) return
        synchronized(memoryLock) {
            try {
                val obj = rotationObjLocked()
                val now = System.currentTimeMillis()
                for (key in keys) {
                    val e = obj.optJSONObject(key)
                        ?: JSONObject().put("first", now)
                    e.put("used", now)
                    e.put("uses", e.optInt("uses") + 1)
                    if (e.optLong("first") <= 0) {
                        e.put("first", now)
                    }
                    obj.put(key, e)
                }
                saveRotation(obj)
            } catch (_: Throwable) {
            }
        }
    }

    /**
     * Rotation penalty per key-list (aligned with
     * [keyLists]; lower = fresher): recently used keys
     * penalized by recency + use count, newly-seen
     * never-used keys bonused, unknown keys mildly
     * bonused (genuinely fresh endpoint).
     */
    fun endpointRotationPenalties(
        keyLists: List<List<String>>,
    ): List<Long> = synchronized(memoryLock) {
        try {
        val obj = rotationObjLocked()
        val now = System.currentTimeMillis()
        keyLists.map { keys ->
            var penalty = 0L
            for (key in keys) {
                val e = obj.optJSONObject(key)
                if (e == null) {
                    penalty -= 50
                    continue
                }
                val used = e.optLong("used")
                val first = e.optLong("first")
                penalty += when {
                    used <= 0 ->
                        if (now - first in
                            0..24L * 3600 * 1000
                        ) {
                            -100L
                        } else {
                            0L
                        }
                    // Future "used" (clock moved back)
                    // is not "just used" forever.
                    now - used in 0..3600_000 -> 300L
                    now - used in 0..6L * 3600_000 -> 200L
                    now - used in 0..24L * 3600_000 -> 120L
                    now - used in 0..3L * 24 * 3600_000 -> 60L
                    else -> 0L
                }
                penalty += minOf(e.optInt("uses"), 10) * 5L
            }
            penalty.coerceIn(-300, 900)
        }
        } catch (_: Throwable) {
            keyLists.map { 0L }
        }
    }

    /** Fingerprint of the learning stores that rank
     *  configs (smart bonus / rotation / burnt /
     *  proof-failed): Configs retained rows key on it,
     *  so clear-memory in Settings or an endpoint use
     *  during a connect cannot leave the list ranked
     *  by learning that no longer exists (or miss the
     *  rotation penalty just recorded). */
    fun configLearningFingerprint(): Int =
        listOf(
            KEY_CONFIG_SMART, KEY_ROTATION,
            KEY_BURNT, KEY_PROOF_FAILED,
        ).fold(0) { acc, key ->
            31 * acc +
                (prefs.getString(key, null)?.hashCode() ?: 0)
        }

    /** Any on-device learning store non-empty? */
    fun hasLearningMemory(): Boolean =
        prefs.all.keys.any { k ->
            k == KEY_HISTORY || k == KEY_FAILURES ||
                k == KEY_CONFIG_SMART ||
                k == KEY_PROOF_FAILED ||
                k == KEY_BURNT ||
                k == KEY_ROTATION ||
                k == "vpngate_servers" ||
                k == "dns_auto_picked" ||
                k.startsWith("best:") ||
                k.startsWith("byedpi_best_") ||
                k.startsWith("byedpi_stats_") ||
                k.startsWith("warp_scan_best_") ||
                k.startsWith("sstp_cert_") ||
                k.startsWith("softether_cert_") ||
                k == "vpnbook_proven_host"
        }

    fun clearConnectionMemory() {
        synchronized(memoryLock) {
        cachedHistoryRaw = null
        cachedFailuresRaw = null
        cachedBurntRaw = null
        cachedBurnt = null
        cachedRotationRaw = null
        cachedRotation = null
        cachedSmartRaw = null
        cachedSmart = null
        cachedProofRaw = null
        cachedProof = null
        cachedVpnGateRaw = null
        cachedVpnGate = null
        val editor = prefs.edit()
        // ALL learning stores (v0.7.39): config smart
        // history, ByeDPI learner, WARP scan best and
        // VPNBook proven host used to survive a
        // "clear memory" the UI presented as complete.
        editor.remove(KEY_HISTORY).remove(KEY_FAILURES)
            .remove("vpngate_servers").remove("dns_auto_picked")
            .remove(KEY_PROOF_FAILED)
            .remove(KEY_BURNT)
            .remove(KEY_ROTATION)
            .remove(KEY_CONFIG_SMART)
            .remove("vpnbook_proven_host")
        prefs.all.keys
            .filter {
                it.startsWith("best:") ||
                    it.startsWith("byedpi_best_") ||
                    it.startsWith("byedpi_stats_") ||
                    it.startsWith("warp_scan_best_") ||
                    it.startsWith("sstp_cert_") ||
                    it.startsWith("softether_cert_")
            }
            .forEach { editor.remove(it) }
        editor.apply()
        }
    }

    // ------------------------------------------------- smart behavior toggles

    /** Auto-switch method when quality degrades badly (default ON). */
    var smartAutoSwitch: Boolean
        get() = safeBoolean("smart_auto_switch", true)
        set(value) = prefs.edit().putBoolean("smart_auto_switch", value).apply()

    /** Reconnect with the new network's fastest method on network change. */
    var smartNetworkReconnect: Boolean
        get() = safeBoolean("smart_network_reconnect", true)
        set(value) = prefs.edit().putBoolean("smart_network_reconnect", value).apply()

    /**
     * Ask-after-test: probe methods, show pings, let the user pick.
     * Default OFF = auto-select fastest and connect by itself.
     */
    var askAfterTest: Boolean
        get() = safeBoolean("ask_after_test", false)
        set(value) = prefs.edit().putBoolean("ask_after_test", value).apply()

    /** Lighter probing/monitoring on low battery / battery saver. */
    var batteryAware: Boolean
        get() = safeBoolean("battery_aware", true)
        set(value) = prefs.edit().putBoolean("battery_aware", value).apply()

    /**
     * Battery profile (user-chosen, default OFF): the
     * monitor probes on a longer cadence even at full
     * charge. Distinct from [batteryAware], which only
     * lightens work when the battery is actually low /
     * saver is on. Screen-on core-death detection keeps
     * its fast poll either way (service monitor).
     */
    var batteryProfile: Boolean
        get() = safeBoolean("battery_profile", false)
        set(value) = prefs.edit()
            .putBoolean("battery_profile", value).apply()

    // ------------------------------------------------- session history + data
    //
    // Finished connection segments for the Settings
    // history/data card: method id, exit country, last
    // real ping, start, duration and counted bytes.
    // Privacy: NO IPs, NO credentials, NO config links,
    // NO network names — the method id is sanitized to
    // the candidate-id alphabet, so nothing else can
    // ride into the store. Capped at the newest 50.
    // Data totals are sums over these counted segments
    // only (a segment the process died inside is lost;
    // the UI says so).

    data class SessionRecord(
        val methodId: String,
        val exitCountry: String?,
        /** Last fresh real-delay ping; 0 = unmeasured. */
        val pingMs: Long,
        val startMs: Long,
        val durationMs: Long,
        val bytesUp: Long,
        val bytesDown: Long,
    )

    data class DataUsage(
        val todayUp: Long,
        val todayDown: Long,
        val totalUp: Long,
        val totalDown: Long,
        val sessions: Int,
    )

    fun recordSession(
        methodId: String,
        exitCountry: String?,
        pingMs: Long,
        startMs: Long,
        durationMs: Long,
        bytesUp: Long,
        bytesDown: Long,
    ) {
        // Candidate ids only (masque_h2, config_direct,
        // byedpi...): anything else is dropped, never
        // stored — a config name/link can never land here.
        if (!methodId.matches(Regex("[a-z0-9_]{1,64}"))) return
        if (startMs <= 0) return
        synchronized(memoryLock) {
            try {
                val record = SessionRecord(
                    methodId = methodId,
                    exitCountry = exitCountry?.uppercase()
                        ?.takeIf {
                            it.length == 2 &&
                                it.all { c -> c in 'A'..'Z' }
                        },
                    pingMs = pingMs
                        .takeIf { it in 1..600_000 } ?: 0,
                    startMs = startMs,
                    durationMs = durationMs
                        .coerceIn(0, 7L * 24 * 3600_000),
                    bytesUp = bytesUp
                        .coerceIn(0, MAX_SESSION_BYTES),
                    bytesDown = bytesDown
                        .coerceIn(0, MAX_SESSION_BYTES),
                )
                val all = (sessionHistoryLocked() + record)
                    .takeLast(MAX_SESSION_HISTORY)
                val array = JSONArray()
                all.forEach { r ->
                    array.put(
                        JSONObject()
                            .put("m", r.methodId)
                            .put("exit", r.exitCountry ?: "")
                            .put("ping", r.pingMs)
                            .put("start", r.startMs)
                            .put("dur", r.durationMs)
                            .put("up", r.bytesUp)
                            .put("down", r.bytesDown),
                    )
                }
                prefs.edit().putString(
                    KEY_SESSION_HISTORY, array.toString(),
                ).apply()
            } catch (_: Throwable) {
            }
        }
    }

    /** Newest last. */
    fun sessionHistory(): List<SessionRecord> =
        synchronized(memoryLock) { sessionHistoryLocked() }

    private fun sessionHistoryLocked(): List<SessionRecord> =
        try {
            val raw = prefs.getString(
                KEY_SESSION_HISTORY, null,
            ) ?: return emptyList()
            val array = JSONArray(raw)
            val start = maxOf(
                0, array.length() - MAX_SESSION_HISTORY,
            )
            (start until array.length()).mapNotNull { i ->
                val o = array.optJSONObject(i)
                    ?: return@mapNotNull null
                val method = o.optString("m")
                if (!method.matches(
                        Regex("[a-z0-9_]{1,64}"),
                    )
                ) {
                    return@mapNotNull null
                }
                SessionRecord(
                    methodId = method,
                    exitCountry = o.optString("exit")
                        .uppercase()
                        .takeIf {
                            it.length == 2 &&
                                it.all { c -> c in 'A'..'Z' }
                        },
                    pingMs = o.optLong("ping", 0)
                        .takeIf { it in 1..600_000 } ?: 0,
                    startMs = o.optLong("start", 0),
                    durationMs = o.optLong("dur", 0)
                        .coerceIn(0, 7L * 24 * 3600_000),
                    bytesUp = o.optLong("up", 0)
                        .coerceIn(0, MAX_SESSION_BYTES),
                    bytesDown = o.optLong("down", 0)
                        .coerceIn(0, MAX_SESSION_BYTES),
                ).takeIf { it.startMs > 0 }
            }
        } catch (_: Throwable) {
            emptyList()
        }

    fun clearSessionHistory() {
        synchronized(memoryLock) {
            try {
                prefs.edit()
                    .remove(KEY_SESSION_HISTORY).apply()
            } catch (_: Throwable) {
            }
        }
    }

    /**
     * Today (local calendar day, by segment start) and
     * all-time counted bytes from [sessionHistory].
     * Honest scope: finished, counted segments only.
     */
    fun dataUsage(
        nowMs: Long = System.currentTimeMillis(),
    ): DataUsage {
        val cal = java.util.Calendar.getInstance()
        cal.timeInMillis = nowMs
        cal.set(java.util.Calendar.HOUR_OF_DAY, 0)
        cal.set(java.util.Calendar.MINUTE, 0)
        cal.set(java.util.Calendar.SECOND, 0)
        cal.set(java.util.Calendar.MILLISECOND, 0)
        val dayStart = cal.timeInMillis
        var todayUp = 0L
        var todayDown = 0L
        var totalUp = 0L
        var totalDown = 0L
        val history = sessionHistory()
        for (r in history) {
            totalUp += r.bytesUp
            totalDown += r.bytesDown
            if (r.startMs >= dayStart) {
                todayUp += r.bytesUp
                todayDown += r.bytesDown
            }
        }
        return DataUsage(
            todayUp, todayDown, totalUp, totalDown,
            history.size,
        )
    }

    // ------------------------------------------------- profiles
    //
    // Three presets over EXISTING keys only — a profile
    // is a named combination, never a hidden mode:
    // fast = Auto location + default (MASQUE-priority)
    // carrier + ask off + battery profile off + smart
    // switches on; battery = battery profile on +
    // battery-aware on + ask off; ask = ask-after-test
    // on + battery profile off. [activeProfile] derives
    // the match from the live keys, so a manual change
    // honestly unselects the chip.

    fun applyProfile(profile: String): Boolean {
        when (profile) {
            "fast" -> {
                selectLocation("auto")
                warpMode = "auto"
                askAfterTest = false
                batteryProfile = false
                smartAutoSwitch = true
                smartNetworkReconnect = true
            }
            "battery" -> {
                batteryProfile = true
                batteryAware = true
                askAfterTest = false
            }
            "ask" -> {
                askAfterTest = true
                batteryProfile = false
            }
            else -> return false
        }
        return true
    }

    /** "fast" | "battery" | "ask" | null (custom mix). */
    fun activeProfile(): String? = when {
        askAfterTest && !batteryProfile -> "ask"
        batteryProfile && batteryAware &&
            !askAfterTest -> "battery"
        selectedLocationId == "auto" &&
            warpMode == "auto" && !askAfterTest &&
            !batteryProfile && smartAutoSwitch &&
            smartNetworkReconnect -> "fast"
        else -> null
    }

    private const val KEY_HISTORY = "conn_history_v1"
    private const val KEY_FAILURES = "conn_failures_v1"
    private const val MAX_HISTORY = 200
    private const val HISTORY_RETENTION_MS = 30L * 24 * 60 * 60 * 1000
    private const val FAILURE_PENALTY_WINDOW_MS = 24L * 60 * 60 * 1000
    // Above every realistic proven score (ping capped 2000 + duration
    // penalty capped 300 - reliability bonus), so a proven slow route
    // beats an untried one; a method with several recent failures
    // (450 each) still sinks below untried (audit: 600 ranked untried
    // ahead of a proven 900 ms route).
    private const val UNKNOWN_SCORE = 2400.0

    // ------------------------------------------------- DNS services

    /** Selected DNS service id, or "auto" (fastest measured). */
    var dnsServiceId: String
        get() = safeString("dns_service", "auto") ?: "auto"
        set(value) = prefs.edit().putString("dns_service", value).apply()

    /** Last auto-picked (fastest measured) DNS service id. */
    var dnsAutoPickedId: String?
        get() = safeString("dns_auto_picked", null)
        set(value) = prefs.edit().putString("dns_auto_picked", value).apply()

    /** Smart Iran routing: domestic traffic direct, foreign via tunnel. */
    /** Kill switch placeholder during reconnect/switch. */
    var killSwitch: Boolean
        get() = safeBoolean("kill_switch", true)
        set(value) = prefs.edit().putBoolean("kill_switch", value).apply()

    /** Session snapshot of [killSwitch], set by the VPN
     *  service at connect so probe TUN builders in the
     *  volunteer engines honour the same value as the
     *  placeholder (Settings applies next connect). */
    @Volatile var sessionKillSwitch: Boolean? = null

    val effectiveKillSwitch: Boolean
        get() = sessionKillSwitch ?: killSwitch

    var smartRouting: Boolean
        get() = safeBoolean("smart_routing", true)
        set(value) = prefs.edit().putBoolean("smart_routing", value).apply()

    /** ByeDPI light mode enabled (opportunistic, not main route). */
    var byeDpiEnabled: Boolean
        get() = safeBoolean("byedpi_enabled", false)
        set(value) = prefs.edit().putBoolean("byedpi_enabled", value).apply()

    // ------------------------------------------------- split tunneling
    // Per-app split (Settings): mode + one pick list per
    // non-ALL mode, so flipping modes keeps both lists.
    // Package names only, on-device; applied to every TUN
    // builder by SplitTunnel. Stored as a JSON array
    // (sorted, capped) instead of a StringSet so the
    // stored value is deterministic and copy-safe.

    /** "all" | "bypass" (picked go direct) | "only"
     *  (only picked ride the VPN). */
    var splitTunnelMode: String
        get() = safeString("split_tunnel_mode", "all")
            ?.takeIf { it in setOf("all", "bypass", "only") }
            ?: "all"
        set(value) = prefs.edit()
            .putString(
                "split_tunnel_mode",
                if (value in setOf("bypass", "only")) value else "all",
            )
            .apply()

    var splitTunnelBypassApps: Set<String>
        get() = readPackageSet("split_tunnel_bypass_apps")
        set(value) = writePackageSet(
            "split_tunnel_bypass_apps", value,
        )

    var splitTunnelOnlyApps: Set<String>
        get() = readPackageSet("split_tunnel_only_apps")
        set(value) = writePackageSet(
            "split_tunnel_only_apps", value,
        )

    private fun readPackageSet(key: String): Set<String> {
        val raw = prefs.getString(key, null) ?: return emptySet()
        return try {
            val array = JSONArray(raw)
            buildSet {
                for (i in 0 until array.length()) {
                    val pkg = array.optString(i)
                    if (isPackageName(pkg)) add(pkg)
                }
            }
        } catch (_: Throwable) {
            emptySet()
        }
    }

    private fun writePackageSet(key: String, value: Set<String>) {
        val clean = value.filter { isPackageName(it) }
            .sorted().take(500)
        prefs.edit()
            .putString(key, JSONArray(clean).toString())
            .apply()
    }

    /** Stored picks are fed to addAllowed/Disallowed
     *  Application; anything that is not a plain package
     *  name (corrupt restore, hand-edited prefs) is
     *  dropped instead of reaching the TUN builder. */
    private fun isPackageName(value: String): Boolean =
        value.length in 3..256 &&
            value.matches(
                Regex(
                    "[A-Za-z][A-Za-z0-9_]*(\\.[A-Za-z][A-Za-z0-9_]*)+",
                ),
            )

    // ------------------------------------------------- pinned configs
    // User-pinned V2Ray configs (Configs tab): opaque
    // SHA-256 ids of the config dedupeKey, never the key
    // itself — the dedupeKey embeds uuid/password, and a
    // pin must not become a second credential store. The
    // pin survives catalog refresh/restart; when the same
    // link reappears it is pinned again, and a rotated
    // credential is a different config, correctly unpinned.
    // UI organization only: ranking/auto-connect never
    // read this. Stored as a JSON array (pin order, capped)
    // like the split-tunnel picks.

    /** Pinned config ids, oldest pin first. */
    fun pinnedConfigIds(): List<String> = synchronized(memoryLock) {
        readPinnedConfigIdsLocked()
    }

    /** Opaque pin id for a config dedupeKey. */
    fun pinIdFor(dedupeKey: String): String =
        java.security.MessageDigest.getInstance("SHA-256")
            .digest(dedupeKey.toByteArray(Charsets.UTF_8))
            .joinToString("") {
                "%02x".format(it.toInt() and 0xff)
            }

    fun isConfigPinned(id: String): Boolean =
        isPinId(id) && id in pinnedConfigIds()

    /**
     * Toggle one pin: true = now pinned, false = now
     * unpinned, null = refused (bad id or pin cap hit,
     * nothing changed).
     */
    fun togglePinnedConfig(id: String): Boolean? =
        synchronized(memoryLock) {
            if (!isPinId(id)) return@synchronized null
            val current = readPinnedConfigIdsLocked()
            when {
                id in current -> {
                    writePinnedConfigIdsLocked(current - id)
                    false
                }
                current.size >= MAX_PINNED_CONFIGS -> null
                else -> {
                    writePinnedConfigIdsLocked(current + id)
                    true
                }
            }
        }

    private fun readPinnedConfigIdsLocked(): List<String> {
        val raw = prefs.getString(KEY_PINNED_CONFIGS, null)
            ?: return emptyList()
        return try {
            val array = JSONArray(raw)
            buildList {
                for (i in 0 until array.length()) {
                    val id = array.optString(i)
                    // Corrupt/hand-edited entries drop out
                    // instead of matching some config.
                    if (isPinId(id) && id !in this) add(id)
                    if (size >= MAX_PINNED_CONFIGS) break
                }
            }
        } catch (_: Throwable) {
            emptyList()
        }
    }

    private fun writePinnedConfigIdsLocked(ids: List<String>) {
        prefs.edit()
            .putString(
                KEY_PINNED_CONFIGS,
                JSONArray(
                    ids.filter { isPinId(it) }
                        .distinct()
                        .take(MAX_PINNED_CONFIGS),
                ).toString(),
            )
            .apply()
    }

    /** Pin ids are lowercase SHA-256 hex, nothing else. */
    private fun isPinId(value: String): Boolean =
        value.length == 64 && value.all {
            it in '0'..'9' || it in 'a'..'f'
        }

    fun byeDpiBest(networkKey: String): String? =
        prefs.getString("byedpi_best_${networkKey.take(256)}", null)

    fun rememberByeDpiBest(networkKey: String, strategy: String) {
        synchronized(memoryLock) {
            val key = "byedpi_best_${networkKey.take(256)}"
            val editor = prefs.edit()
                .putString(key, strategy.take(512))
            pruneKeyNamespaceLocked(
                editor, "byedpi_best_", key, 50,
            )
            editor.apply()
        }
    }

    /** Expire the remembered strategy on failure
     *  (v0.7.13): a dead winner was retried first on
     *  every connect forever. */
    fun forgetByeDpiBest(networkKey: String) {
        prefs.edit().remove("byedpi_best_${networkKey.take(256)}").apply()
    }

    /** ByeDPI learner stats JSON per network (v0.7.38). */
    fun byeDpiStatsJson(networkKey: String): String? =
        prefs.getString("byedpi_stats_${networkKey.take(256)}", null)

    fun saveByeDpiStatsJson(networkKey: String, json: String) {
        synchronized(memoryLock) {
            val key = "byedpi_stats_${networkKey.take(256)}"
            val editor = prefs.edit()
                .putString(key, json.take(65_536))
            // Cap tracked networks (v0.7.39).
            pruneKeyNamespaceLocked(
                editor, "byedpi_stats_", key, 20,
            )
            editor.apply()
        }
    }

    /**
     * Best WARP endpoint the bounded scan proved on this
     * network (2026-12-12): leads the next scan list so a
     * known-good endpoint is not re-discovered from zero.
     * 7-day expiry — operator filtering changes.
     */
    fun warpScanBest(networkKey: String): String? {
        val raw = prefs.getString(
            "warp_scan_best_${networkKey.take(256)}", null,
        ) ?: return null
        val endpoint = raw.substringBefore('|')
        val atMs = raw.substringAfter('|', "")
            .toLongOrNull() ?: return null
        if (System.currentTimeMillis() - atMs !in
            0..7L * 24 * 60 * 60 * 1000
        ) {
            return null
        }
        return endpoint.takeIf { it.isNotBlank() }
    }

    fun rememberWarpScanBest(
        networkKey: String,
        endpoint: String,
    ) {
        synchronized(memoryLock) {
            val key = "warp_scan_best_${networkKey.take(256)}"
            val editor = prefs.edit().putString(
                key,
                "${endpoint.take(128)}|" +
                    System.currentTimeMillis(),
            )
            pruneKeyNamespaceLocked(
                editor, "warp_scan_best_", key, 50,
            )
            editor.apply()
        }
    }

    /** Selected VPN Gate country (ISO code), null = best server overall. */
    var vpnGateCountry: String?
        get() = countryPin("vpngate_country", allowIr = true)
        set(value) = prefs.edit().putString("vpngate_country", value).apply()

    /** Selected Tor exit country (ISO code), null = Auto (any exit). */
    var torExitCountry: String?
        get() = countryPin("tor_exit_country", allowIr = true)
        set(value) = prefs.edit().putString("tor_exit_country", value).apply()

    /**
     * Stored country pin at READ (v0.6.7): a legacy IR
     * chain/config pin reads as null = best overall, and
     * an RU/CN pin (ExitPolicy, any route incl. VPN
     * Gate/Tor) likewise — excluded exits are never
     * honoured, in the probes, picker, Home and
     * diagnostics alike. Stored value left untouched.
     */
    private fun countryPin(
        key: String,
        allowIr: Boolean = false,
    ): String? = safeString(key, null)?.trim()
        ?.let { ExitPolicy.normalize(it) }
        ?.takeUnless {
            (!allowIr && it == "IR") ||
                ExitPolicy.isExcluded(it)
        }

    /** Persisted-session country: same read rule. */
    private fun sessionCountry(raw: String): String? =
        ExitPolicy.normalize(raw)
            ?.takeUnless { ExitPolicy.isExcluded(it) }

    /** Proxy-chain country (ISO), null = best overall (v0.6.4). */
    var chainCountry: String?
        get() = countryPin("chain_country")
        set(value) = prefs.edit().putString("chain_country", value).apply()

    /** Direct config-connection country (ISO), null = best. */
    var configCountry: String?
        get() = countryPin("config_country")
        set(value) = prefs.edit().putString("config_country", value).apply()

    /**
     * Unified target country (Home/Protocols picker):
     * when set, Connect keeps the selected protocol and
     * constrains it to this exit country only — no
     * other-country or other-protocol fallback. Only
     * Auto/Foreign test every method, because those
     * selections are multi-method ladders themselves.
     * Null = selected protocol, any allowed exit.
     * IR allowed; RU/CN never (ExitPolicy).
     */
    var targetCountry: String?
        get() = countryPin("target_country", allowIr = true)
        set(value) = prefs.edit()
            .putString("target_country", value).apply()

    /** VPNBook country (ISO), null = best overall. */
    var vpnBookCountry: String?
        get() = countryPin("vpnbook_country")
        set(value) = prefs.edit().putString("vpnbook_country", value).apply()

    /**
     * Last VPNBook host that proved a foreign exit (v0.6.5):
     * persisted so the next explicit connect tries it first
     * instead of re-walking the pool from page order.
     */
    var vpnBookProvenHost: String?
        get() = prefs.getString("vpnbook_proven_host", null)
        set(value) = prefs.edit()
            .putString("vpnbook_proven_host", value).apply()

    /**
     * Configs-tab chain toggle, persisted and synced with the
     * methods-list chain entry: selecting «پروکسی زنجیره‌ای»
     * turns it on, selecting «اتصال کانفیگ» turns it off, and
     * flipping the toggle updates the same flag (v0.6.4).
     */
    var configChainEnabled: Boolean
        get() = prefs.getBoolean("config_chain_enabled", false)
        set(value) = prefs.edit()
            .putBoolean("config_chain_enabled", value).apply()

    fun forgetBest(networkKey: String) {
        prefs.edit()
            .remove("best:${networkKey.take(256)}").apply()
    }

    // ------------------------------------------------- session restore
    //
    // Persisted session (v0.7.8): process death + sticky
    // restart redelivers a NULL intent, which used to fall
    // into the default full-tunnel ladder — a config or
    // DNS-only session silently became a full tunnel. The
    // session kind + the ids needed to restore THAT type
    // are persisted on connect (commit: must survive an
    // immediate kill) and cleared on user stop. A config
    // is stored by dedupe KEY only; restore refetches the
    // catalog and connects that config, or stays down.

    data class PersistedSession(
        /** "tunnel" | "dns" | "config" */
        val kind: String,
        val configKey: String? = null,
        val chain: Boolean = false,
        val locationId: String = "auto",
        val warpMode: String = "AUTO",
        val chainCountry: String? = null,
        val configCountry: String? = null,
        val vpnGateCountry: String? = null,
        val vpnBookCountry: String? = null,
        val torExitCountry: String? = null,
        val targetCountry: String? = null,
        val byeDpiEnabled: Boolean = false,
        val atMs: Long = 0L,
    )

    fun savePersistedSession(session: PersistedSession) {
        try {
            val obj = JSONObject()
                .put("kind", session.kind)
                .put("configKey", session.configKey ?: "")
                .put("chain", session.chain)
                .put("locationId", session.locationId)
                .put("warpMode", session.warpMode)
                .put("chainCountry", session.chainCountry ?: "")
                .put("configCountry", session.configCountry ?: "")
                .put("vpnGateCountry", session.vpnGateCountry ?: "")
                .put("vpnBookCountry", session.vpnBookCountry ?: "")
                .put("torExitCountry", session.torExitCountry ?: "")
                .put("targetCountry", session.targetCountry ?: "")
                .put("byeDpiEnabled", session.byeDpiEnabled)
                .put("atMs", System.currentTimeMillis())
            prefs.edit()
                .putString(KEY_PERSISTED_SESSION, obj.toString())
                .commit()
        } catch (_: Throwable) {
        }
    }

    fun persistedSession(): PersistedSession? = try {
        val raw = prefs.getString(KEY_PERSISTED_SESSION, null)
            ?: return null
        val obj = JSONObject(raw)
        val kind = obj.optString("kind")
        if (kind !in setOf("tunnel", "dns", "config")) {
            null
        } else {
            PersistedSession(
                kind = kind,
                configKey = obj.optString("configKey")
                    .ifEmpty { null },
                chain = obj.optBoolean("chain", false),
                locationId = obj.optString("locationId", "auto")
                    .ifEmpty { "auto" },
                warpMode = obj.optString("warpMode", "AUTO")
                    .ifEmpty { "AUTO" },
                chainCountry = sessionCountry(
                    obj.optString("chainCountry"),
                ),
                configCountry = sessionCountry(
                    obj.optString("configCountry"),
                ),
                vpnGateCountry = sessionCountry(
                    obj.optString("vpnGateCountry"),
                ),
                vpnBookCountry = sessionCountry(
                    obj.optString("vpnBookCountry"),
                ),
                torExitCountry = sessionCountry(
                    obj.optString("torExitCountry"),
                ),
                targetCountry = sessionCountry(
                    obj.optString("targetCountry"),
                ),
                byeDpiEnabled = obj.optBoolean(
                    "byeDpiEnabled", false,
                ),
                atMs = obj.optLong("atMs", 0L),
            )
        }
    } catch (_: Throwable) {
        null
    }

    /** Sticky-restore crash-loop quarantine (v0.7.13):
     *  >=3 restores in 10 min without a successful
     *  connect clears the session instead of looping. */
    fun noteRestoreAttempt(): Boolean {
        val now = System.currentTimeMillis()
        // Future stamps (clock moved back) used to be
        // kept forever, growing the string per attempt.
        val recent = (prefs.getString("restore_attempts", "")
            ?: "").take(256).split(",")
            .mapNotNull { it.toLongOrNull() }
            .filter { now - it in 0..600_000 }
            .takeLast(9) + now
        prefs.edit().putString(
            "restore_attempts", recent.joinToString(","),
        ).commit()
        return recent.size >= 3
    }

    fun clearRestoreAttempts() {
        prefs.edit().remove("restore_attempts").apply()
    }

    fun clearPersistedSession() {
        try {
            prefs.edit().remove(KEY_PERSISTED_SESSION).commit()
        } catch (_: Throwable) {
        }
    }

    // Pending VPN-consent config (v0.7.8): the config the
    // user tapped while the system consent dialog was up.
    // Process death during consent used to lose it (only
    // a savedInstanceState key, re-found in a catalog that
    // is empty after death). Persisted by key + chain;
    // cleared after restore, denial, or timeout.

    data class PendingConfig(
        val configKey: String,
        val chain: Boolean,
        val atMs: Long,
    )

    fun savePendingConfig(configKey: String, chain: Boolean) {
        try {
            val obj = JSONObject()
                .put("configKey", configKey)
                .put("chain", chain)
                .put("atMs", System.currentTimeMillis())
            prefs.edit()
                .putString(KEY_PENDING_CONFIG, obj.toString())
                .commit()
        } catch (_: Throwable) {
        }
    }

    fun pendingConfig(): PendingConfig? = try {
        val raw = prefs.getString(KEY_PENDING_CONFIG, null)
            ?: return null
        val obj = JSONObject(raw)
        val key = obj.optString("configKey")
        if (key.isEmpty()) {
            null
        } else {
            PendingConfig(
                key,
                obj.optBoolean("chain", false),
                obj.optLong("atMs", 0L),
            )
        }
    } catch (_: Throwable) {
        null
    }

    fun clearPendingConfig() {
        try {
            prefs.edit().remove(KEY_PENDING_CONFIG).commit()
        } catch (_: Throwable) {
        }
    }

    // Smart on-device learning (v0.7.25): config outcome
    // history per endpoint/country/protocol/time bucket.
    // Stored only in SharedPreferences; no telemetry.
    // Score is a ranking bonus (lower = better): recent
    // successes in the same time bucket help most.
    fun recordConfigOutcome(
        endpointKey: String, country: String?,
        protocol: String, success: Boolean, pingMs: Long,
    ) {
        synchronized(memoryLock) {
            try {
                val now = System.currentTimeMillis()
                val obj = smartObjLocked()
                val key = endpointKey.take(512)
                val e = obj.optJSONObject(key) ?: JSONObject()
                val bucket = NetworkIdentity.timeBucket(now)
                // Decay stored counts to now BEFORE
                // incrementing: cumulative ok/bad with a
                // refreshed "at" never aged — ten successes
                // last month outweighed today's failures
                // at full strength forever. Counts are
                // doubles now; legacy ints read via
                // optDouble and decay on first write.
                val ageMs = now - e.optLong("at")
                val decay = if (ageMs in
                    0..30L * 24 * 3600 * 1000
                ) {
                    exp(-ageMs / 86_400_000.0 / 7.0)
                } else {
                    0.0
                }
                e.put(
                    "ok",
                    e.optDouble("ok", 0.0) * decay +
                        if (success) 1.0 else 0.0,
                )
                e.put(
                    "bad",
                    e.optDouble("bad", 0.0) * decay +
                        if (success) 0.0 else 1.0,
                )
                e.put("bucket", bucket)
                e.put("country", country ?: "")
                e.put("proto", protocol.lowercase())
                if (success && pingMs in 1..600_000) {
                    e.put("ping", pingMs)
                }
                e.put("at", now)
                obj.put(key, e)
                val stale = obj.keys().asSequence().filter {
                    now - (obj.optJSONObject(it)?.optLong("at") ?: 0) !in
                        0..30L * 24 * 3600 * 1000
                }.toList()
                stale.forEach { obj.remove(it) }
                if (obj.length() > 800) {
                    obj.keys().asSequence().toList()
                        .sortedBy {
                            obj.optJSONObject(it)?.optLong("at") ?: 0
                        }.take(obj.length() - 800)
                        .forEach { obj.remove(it) }
                }
                val raw = obj.toString()
                cachedSmartRaw = raw
                cachedSmart = obj
                prefs.edit().putString(
                    KEY_CONFIG_SMART, raw,
                ).apply()
            } catch (_: Throwable) {
            }
        }
    }

    /** Ranking bonus ms-equivalent; negative = proven good. */
    fun configSmartBonus(
        endpointKey: String, country: String?, protocol: String,
    ): Long = configSmartBonuses(
        listOf(Triple(endpointKey, country, protocol)),
    ).firstOrNull() ?: 0L

    /**
     * Batch [configSmartBonus], aligned with [requests]:
     * history JSON parsed and aggregated ONCE. The catalog
     * cap ranks up to ~1500 rows on every publish; calling
     * the single form per row re-parsed and re-scanned the
     * whole history each time. Same formula per row:
     * endpoint ok/bad with 7-day decay + same-time-bucket
     * success, plus country/protocol aggregates.
     */
    fun configSmartBonuses(
        requests: List<Triple<String, String?, String>>,
    ): List<Long> = synchronized(memoryLock) {
        try {
        val obj = smartObjLocked()
        val now = System.currentTimeMillis()
        val bucket = NetworkIdentity.timeBucket(now)
        // Country ok/bad sums + protocol bonus sums, one scan.
        val countryOk = mutableMapOf<String, Int>()
        val countryBad = mutableMapOf<String, Int>()
        val protoBonus = mutableMapOf<String, Long>()
        obj.keys().forEach { k ->
            val v = obj.optJSONObject(k) ?: return@forEach
            val ageMs = now - v.optLong("at")
            if (ageMs !in 0..30L * 24 * 3600 * 1000) {
                return@forEach
            }
            val decay = exp(-ageMs / 86_400_000.0 / 7.0)
            val c = v.optString("country").lowercase()
            if (c.isNotEmpty()) {
                countryOk[c] = (countryOk[c] ?: 0) +
                    (v.optDouble("ok", 0.0) * decay).toInt()
                countryBad[c] = (countryBad[c] ?: 0) +
                    (v.optDouble("bad", 0.0) * decay).toInt()
            }
            val proto = v.optString("proto")
            if (proto.isNotEmpty()) {
                protoBonus[proto] = (protoBonus[proto] ?: 0L) +
                    (minOf(v.optDouble("ok", 0.0), 5.0) *
                        4.0 * decay).toLong()
            }
        }
        requests.map { (endpointKey, country, protocol) ->
            var bonus = 0L
            val e = obj.optJSONObject(endpointKey)
            if (e != null &&
                now - e.optLong("at") in
                0..30L * 24 * 3600 * 1000
            ) {
                val ageDays = (now - e.optLong("at")) / 86_400_000.0
                val decay = exp(-ageDays / 7.0)
                // Effective counts capped: an endpoint
                // with 50 lifetime successes must not
                // outrank every fresh proof on history
                // alone (the -600 clamp hid the scale).
                bonus -= (minOf(e.optDouble("ok", 0.0), 5.0) *
                    120 * decay).toLong()
                bonus += (minOf(e.optDouble("bad", 0.0), 5.0) *
                    200 * decay).toLong()
                if (e.optInt("bucket", -1) == bucket &&
                    e.optDouble("ok", 0.0) > 0.5
                ) {
                    bonus -= 80
                }
            }
            // Protocol aggregate capped: summed over up
            // to 800 endpoints it saturated the -600
            // clamp for every config of a common
            // protocol, drowning the endpoint signal.
            bonus -= minOf(
                protoBonus[protocol.lowercase()] ?: 0L, 60L,
            )
            if (country != null) {
                val c = country.lowercase()
                bonus -= minOf(countryOk[c] ?: 0, 10) * 12L
                bonus += minOf(countryBad[c] ?: 0, 10) * 20L
            }
            bonus.coerceIn(-600, 900)
        }
        } catch (_: Throwable) {
            requests.map { 0L }
        }
    }

    /**
     * Best country by recent config success, or null.
     * Decayed, 7-day read expiry, ping averaged (not
     * summed per endpoint), needs 2+ successes
     * (v0.7.39 — was cumulative forever).
     */
    fun smartCountrySuggestion(): String? =
        synchronized(memoryLock) {
            try {
        val obj = smartObjLocked()
        val now = System.currentTimeMillis()
        val score = mutableMapOf<String, Double>()
        val okSum = mutableMapOf<String, Double>()
        val pingSum = mutableMapOf<String, Long>()
        val pingN = mutableMapOf<String, Int>()
        obj.keys().forEach { k ->
            val v = obj.optJSONObject(k) ?: return@forEach
            val c = v.optString("country").uppercase()
            if (!c.matches(Regex("[A-Z]{2}")) ||
                c == "IR" || ExitPolicy.isExcluded(c)
            ) {
                return@forEach
            }
            val ageMs = now - v.optLong("at")
            if (ageMs !in 0..7L * 24 * 3600 * 1000) {
                return@forEach
            }
            val decay = exp(-ageMs / 86_400_000.0 / 3.0)
            score[c] = (score[c] ?: 0.0) +
                (v.optDouble("ok", 0.0) * 100.0 -
                    v.optDouble("bad", 0.0) * 150.0) * decay
            okSum[c] = (okSum[c] ?: 0.0) +
                v.optDouble("ok", 0.0) * decay
            val ping = v.optLong("ping", 0)
            if (ping in 1..600_000) {
                pingSum[c] = (pingSum[c] ?: 0L) + ping
                pingN[c] = (pingN[c] ?: 0) + 1
            }
        }
        score.entries
            .filter { (okSum[it.key] ?: 0.0) >= 1.5 }
            .maxByOrNull { (c, s) ->
                val n = pingN[c] ?: 0
                s - if (n > 0) {
                    (pingSum[c] ?: 0L) / n / 10.0
                } else {
                    0.0
                }
            }
            ?.takeIf { it.value > 0 }?.key
            } catch (_: Throwable) {
                null
            }
        }

    /** Tor PT choice: auto|obfs4|webtunnel|snowflake|dnstt. */
    var torTransport: String
        get() = safeString("tor_transport", "auto")
            ?.takeIf {
                it in setOf(
                    "auto", "webtunnel", "obfs4", "snowflake",
                    "meek_lite", "dnstt",
                )
            } ?: "auto"
        set(value) = prefs.edit()
            .putString("tor_transport", value).apply()

    // ------------------------------------------------- inbox
    // In-app notifications inbox (RahVPN idea,
    // clean-room): important local events only (update
    // available, sudden disconnect, config catalog
    // collapse/refill), persisted on-device, no server
    // push and no new permission. Bounded and deduped
    // by key so a repeated event never spams or
    // resurrects an already-read entry as unread.

    data class InboxItem(
        val key: String,
        val title: String,
        val body: String,
        val atMs: Long,
        val read: Boolean,
    )

    /** Bumped on every inbox change; Home re-reads the
     *  unread count only when this moves. */
    @Volatile var inboxRevision: Int = 0
        private set

    private fun inboxListLocked(): MutableList<InboxItem> {
        val raw = safeString(KEY_INBOX, null) ?: return mutableListOf()
        return try {
            val arr = JSONArray(raw)
            MutableList(arr.length()) { i ->
                val o = arr.optJSONObject(i) ?: JSONObject()
                InboxItem(
                    key = o.optString("k"),
                    title = o.optString("t"),
                    body = o.optString("b"),
                    atMs = o.optLong("at"),
                    read = o.optBoolean("r"),
                )
            }.filter { it.key.isNotBlank() }.toMutableList()
        } catch (_: Throwable) {
            mutableListOf()
        }
    }

    private fun saveInboxLocked(items: List<InboxItem>) {
        val arr = JSONArray()
        for (item in items.take(MAX_INBOX_ITEMS)) {
            arr.put(
                JSONObject()
                    .put("k", item.key)
                    .put("t", item.title)
                    .put("b", item.body)
                    .put("at", item.atMs)
                    .put("r", item.read),
            )
        }
        prefs.edit().putString(KEY_INBOX, arr.toString()).apply()
        inboxRevision++
    }

    /** Add one entry; false when [key] already exists
     *  (dedupe: same update version, same-day catalog
     *  event, same disconnect window). Newest first,
     *  capped at [MAX_INBOX_ITEMS] (oldest dropped). */
    fun inboxAdd(key: String, title: String, body: String): Boolean =
        synchronized(memoryLock) {
            try {
                // Normalize BEFORE dedupe (audit 125):
                // the stored key is capped at 80, so
                // comparing the raw key never matched
                // a stored long key and repeats
                // duplicated instead of deduping.
                val storedKey = key.take(80)
                val items = inboxListLocked()
                if (items.any { it.key == storedKey }) {
                    false
                } else {
                    items.add(
                        0,
                        InboxItem(
                            key = storedKey,
                            title = title.take(120),
                            body = body.take(300),
                            atMs = System.currentTimeMillis(),
                            read = false,
                        ),
                    )
                    saveInboxLocked(items)
                    true
                }
            } catch (_: Throwable) {
                false
            }
        }

    fun inboxItems(): List<InboxItem> = synchronized(memoryLock) {
        try {
            inboxListLocked()
        } catch (_: Throwable) {
            emptyList()
        }
    }

    fun inboxUnreadCount(): Int =
        inboxItems().count { !it.read }

    fun inboxMarkRead(key: String) {
        synchronized(memoryLock) {
            try {
                val items = inboxListLocked()
                val idx = items.indexOfFirst { it.key == key }
                if (idx >= 0 && !items[idx].read) {
                    items[idx] = items[idx].copy(read = true)
                    saveInboxLocked(items)
                }
            } catch (_: Throwable) {
            }
        }
    }

    fun inboxMarkAllRead() {
        synchronized(memoryLock) {
            try {
                val items = inboxListLocked()
                if (items.any { !it.read }) {
                    saveInboxLocked(
                        items.map { it.copy(read = true) },
                    )
                }
            } catch (_: Throwable) {
            }
        }
    }

    /** Alive-config count at the last complete catalog
     *  load (-1 = never): collapse/refill detection for
     *  the inbox, persisted so a restart does not
     *  re-report the same state. */
    var inboxCatalogAlive: Int
        get() = try {
            prefs.getInt("inbox_catalog_alive", -1)
        } catch (_: Throwable) {
            -1
        }
        set(value) = prefs.edit()
            .putInt("inbox_catalog_alive", value).apply()

    // -------------------------------------- gateway quarantine
    // Failed MASQUE gateway memory (fresh-search
    // tightening): a gateway whose attempt just failed
    // (dead cached ring, proof/exit rejection, hunt
    // slice failure) is quarantined for a short TTL,
    // scoped carrier+exitLoc+network like the lastconn
    // cache, and stripped from the restored ring so
    // the next connect does not quick-reconnect to it
    // first. Deprioritize, never ban: the core has no
    // exclusion list, its scan may still pick the peer
    // and proof decides; a later proof clears the
    // entry. Persisted: an app restart must not retry
    // the same dead gateway first either.

    private fun quarantineObjLocked(): JSONObject {
        val raw = safeString(KEY_GATEWAY_QUARANTINE, null) ?: "{}"
        return try {
            JSONObject(raw)
        } catch (_: Throwable) {
            JSONObject()
        }
    }

    private fun saveQuarantineLocked(obj: JSONObject) {
        val now = System.currentTimeMillis()
        val stale = obj.keys().asSequence().filter {
            obj.optLong(it) <= now
        }.toList()
        stale.forEach { obj.remove(it) }
        if (obj.length() > MAX_QUARANTINE) {
            obj.keys().asSequence().toList()
                .sortedBy { obj.optLong(it) }
                .take(obj.length() - MAX_QUARANTINE)
                .forEach { obj.remove(it) }
        }
        prefs.edit()
            .putString(KEY_GATEWAY_QUARANTINE, obj.toString())
            .apply()
    }

    /** Quarantine one gateway [peerIp] under [scope]
     *  (carrier|exitLoc|network) for [ttlMs]. */
    fun quarantineGateway(scope: String, peerIp: String, ttlMs: Long) {
        synchronized(memoryLock) {
            try {
                val obj = quarantineObjLocked()
                obj.put(
                    "$scope|$peerIp",
                    System.currentTimeMillis() + ttlMs,
                )
                saveQuarantineLocked(obj)
            } catch (_: Throwable) {
            }
        }
    }

    /** Live quarantined peer IPs under [scope]. */
    fun quarantinedGateways(scope: String): Set<String> =
        synchronized(memoryLock) {
            try {
                val obj = quarantineObjLocked()
                val now = System.currentTimeMillis()
                val prefix = "$scope|"
                obj.keys().asSequence()
                    .filter {
                        it.startsWith(prefix) &&
                            obj.optLong(it) > now
                    }
                    .map { it.removePrefix(prefix) }
                    .toSet()
            } catch (_: Throwable) {
                emptySet()
            }
        }

    /** A proven gateway is no longer quarantined. */
    fun clearGatewayQuarantine(scope: String, peerIp: String) {
        synchronized(memoryLock) {
            try {
                val obj = quarantineObjLocked()
                if (obj.has("$scope|$peerIp")) {
                    obj.remove("$scope|$peerIp")
                    saveQuarantineLocked(obj)
                }
            } catch (_: Throwable) {
            }
        }
    }

    private const val KEY_INBOX = "inbox_v1"
    private const val MAX_INBOX_ITEMS = 30
    private const val KEY_GATEWAY_QUARANTINE =
        "gateway_quarantine_v1"
    private const val MAX_QUARANTINE = 64

    private const val KEY_CONFIG_SMART = "config_smart_history"
    private const val KEY_PROOF_FAILED = "proof_failed_endpoints"
    private const val KEY_BURNT = "burnt_ip_sni_v1"
    private const val KEY_ROTATION = "endpoint_rotation_v1"
    private const val BURNT_STRIKES = 2
    private const val PROOF_FAILED_TTL_MS =
        24L * 60 * 60 * 1000
    private const val KEY_SESSION_HISTORY =
        "session_history_v1"
    private const val MAX_SESSION_HISTORY = 50
    // Per-segment byte sanity cap (1 PB): a corrupt or
    // wrapped counter can never poison the data totals.
    private const val MAX_SESSION_BYTES =
        1_000_000_000_000_000L
    private const val KEY_PINNED_CONFIGS = "pinned_configs_v1"
    private const val MAX_PINNED_CONFIGS = 50
    private const val KEY_PERSISTED_SESSION = "persisted_session"
    private const val KEY_PENDING_CONFIG = "pending_config"
}
