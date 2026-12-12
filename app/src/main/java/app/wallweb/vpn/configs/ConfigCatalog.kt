package app.wallweb.vpn.configs

import android.content.Context
import app.wallweb.vpn.ConnectionState
import app.wallweb.vpn.DiagLog
import app.wallweb.vpn.R
import app.wallweb.vpn.VpnState
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * Shared retained config catalog (v0.6.4): one load/check/
 * country pipeline feeds the Configs tab, the chain/config
 * country picker in the methods list, and the connect probes
 * in the service — so picking a country in Methods uses the
 * same checked list (real pings included) the user saw in
 * the Configs tab, and vice versa.
 *
 * Load is progressive: partial checked lists and per-chunk
 * country results publish as they arrive (grouping/chips
 * render incrementally, never all-or-nothing). Counters are
 * logged as one line: fetched/parsed/resolved/country/
 * unknown + failure reasons.
 */
object ConfigCatalog {

    data class Counters(
        val fetchedLines: Int = 0,
        val parsed: Int = 0,
        val total: Int = 0,
        val resolved: Int = 0,
        val country: Int = 0,
        val unknown: Int = 0,
        val alive: Int = 0,
        /** Truly dead only: unchecked/unsupported excluded. */
        val dead: Int = 0,
        val unchecked: Int = 0,
        val unsupported: Int = 0,
        val deadReasons: Map<String, Int> = emptyMap(),
        val sourceFailures: Map<String, String> = emptyMap(),
        val fromCache: Boolean = false,
        val cacheVersion: String? = null,
        /** Any stage truncated / source failed (v0.6.9). */
        val truncated: Boolean = false,
        /** Disk-save time of this catalog (v0.7.23): age
         * label + stale-diagnostics honesty. 0 = unknown. */
        val savedAtMs: Long = 0,
    ) {
        fun logLine(): String =
            "fetched=$fetchedLines parsed=$parsed total=$total " +
                "resolved=$resolved country=$country " +
                "unknown=$unknown alive=$alive dead=$dead " +
                "unchecked=$unchecked unsupported=$unsupported " +
                "deadReasons=$deadReasons sourceFailures=$sourceFailures " +
                "fromCache=$fromCache cacheVersion=$cacheVersion " +
                "truncated=$truncated savedAtMs=$savedAtMs"
    }

    data class CountryGroup(
        val code: String?,
        val name: String?,
        val items: List<CheckedConfig>,
    ) {
        /** Best real ping in the country, null = untested. */
        val bestRealPingMs: Long?
            get() = items.mapNotNull { it.realDelayMs }.minOrNull()
        val aliveCount: Int get() = items.count { it.alive }
        /** Verified-country rows only (v0.7.25): picker
         *  counts must match what pinned connect can use;
         *  hint-only rows are provisional grouping. */
        val verifiedCount: Int
            get() = items.count {
                it.alive && it.countryCode != null
            }
    }

    /**
     * One consistent publish (v0.7.1): the list, its
     * counters and the completeness flag read together
     * under [lock]. Every writer of the three already
     * holds that lock, so a snapshot can never pair one
     * publish's counters with another's list/flag the
     * way three separate volatile reads could.
     */
    data class Snapshot(
        val checked: List<CheckedConfig>,
        val counters: Counters,
        val loadComplete: Boolean,
    )

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main)
    private val lock = Any()

    @Volatile
    var checked: List<CheckedConfig> = emptyList()
        private set

    @Volatile
    var counters: Counters = Counters()
        private set

    @Volatile
    var loaded: Boolean = false
        private set

    @Volatile
    var loading: Boolean = false
        private set

    /**
     * True only when the latest load SUCCEEDED with a
     * non-empty list AND finished before its deadline
     * with no unchecked rows and no truncated fetch/
     * check/batch stage (v0.6.8): partial publishes, an
     * empty fetch, a thrown pipeline and a deadline-cut
     * pipeline all leave it false, so
     * ensureLoadedBlocking retries instead of reusing a
     * partial/stale list as if it were complete.
     */
    @Volatile
    var loadComplete: Boolean = false
        private set

    @Volatile
    var pinging: Boolean = false
        private set

    /** Atomic [Snapshot] of list + counters + flag. */
    fun snapshot(): Snapshot = synchronized(lock) {
        Snapshot(checked, counters, loadComplete)
    }

    /**
     * Single-flight (v0.6.5): load()/loadBlocking()/
     * ensureLoadedBlocking() serialize on this lock, so a UI
     * load, a connect probe and diagnostics can never run
     * two fetch/check pipelines at once or publish over each
     * other. [loadGeneration] tags partial publishes: a stale
     * generation's partials are dropped.
     */
    private val loadLock = java.util.concurrent.locks.ReentrantLock()

    @Volatile
    private var loadGeneration: Int = 0

    /**
     * Loading-flag owner (v0.7.6): load() claims the
     * flag before its pipeline takes [loadLock], and
     * loadBlockingLocked claims it again under its
     * generation. A stale finisher (the load() coroutine
     * whose pipeline already returned, while a newer
     * direct loadBlocking is running) must not clear
     * the newer load's flag — only the current owner
     * token clears it. Guarded by [lock].
     */
    private var loadingOwner: Long = 0

    /** Claim [loading]; returns the owner token. */
    private fun claimLoadingLocked(): Long {
        loading = true
        return ++loadingOwner
    }

    /** Clear [loading] only if [token] still owns it. */
    private fun clearLoading(token: Long) {
        synchronized(lock) {
            if (token == loadingOwner) loading = false
        }
    }

    private var loadJob: Job? = null
    private var pingJob: Job? = null
    private var countryRetryJob: Job? = null
    private val listeners =
        mutableSetOf<() -> Unit>()
    private var progressListener: ((Int, Int, Boolean) -> Unit)? = null

    fun addListener(listener: () -> Unit) {
        synchronized(lock) { listeners += listener }
    }

    fun removeListener(listener: () -> Unit) {
        synchronized(lock) { listeners -= listener }
    }

    fun setProgressListener(
        listener: ((Int, Int, Boolean) -> Unit)?,
    ) {
        progressListener = listener
    }

    private fun publish() {
        val snapshot = synchronized(lock) { listeners.toList() }
        snapshot.forEach { runCatching { it() } }
    }

    private fun updateChecked(
        items: List<CheckedConfig>,
        generation: Int,
    ) = mutateChecked(generation) { items }

    /**
     * Publish a transform of the CURRENT list under [lock]
     * (v0.6.6): the generation check and the read-modify-
     * write are atomic, so a real-ping/record publish can
     * never overwrite a newer load's partials with a stale
     * snapshot (the old generation=-1 bypass), and a stale
     * generation is dropped instead of clobbering.
     * [guard] is re-checked INSIDE the same lock (v0.7.0):
     * a late partial that passed its finished/deadline
     * check before blocking on the lock must not publish
     * after the final list landed while it waited — the
     * pre-lock check alone was a TOCTOU race.
     */
    private fun mutateChecked(
        generation: Int,
        guard: () -> Boolean = { true },
        transform: (List<CheckedConfig>) -> List<CheckedConfig>,
    ) {
        val applied = synchronized(lock) {
            if (generation != loadGeneration || !guard()) {
                false // stale publish / late partial dropped
            } else {
                applyCheckedLocked(transform(checked))
                true
            }
        }
        if (applied) publish()
    }

    /**
     * Publish against whatever generation is current at
     * publish time, atomically (recordRealDelay/recordIpInfo):
     * the transform reads the live list inside [lock], so it
     * merges into the newest publish instead of replacing it.
     */
    private fun mutateCheckedCurrent(
        transform: (List<CheckedConfig>) -> List<CheckedConfig>,
    ) {
        synchronized(lock) {
            applyCheckedLocked(transform(checked))
        }
        publish()
    }

    /** Caller must hold [lock]. */
    private fun applyCheckedLocked(items: List<CheckedConfig>) {
        checked = items
        counters = counters.copy(
            total = items.size,
            resolved = items.count { it.serverIp != null },
            country = items.count { it.groupCountryCode != null },
            unknown = items.count { it.groupCountryCode == null },
            alive = items.count { it.alive },
            // Dead excludes deadline-unchecked and
            // unsupported: neither was proven dead.
            dead = items.count {
                !it.alive && it.checked && it.config.isUsable
            },
            unchecked = items.count { !it.checked },
            unsupported = items.count { !it.config.isUsable },
            deadReasons = items.filter {
                !it.alive && it.checked && it.config.isUsable
            }.groupingBy { it.deadReason }.eachCount(),
        )
    }

    /** Current load generation, read under [lock]. */
    private fun currentGeneration(): Int =
        synchronized(lock) { loadGeneration }

    @Volatile
    private var appContext: Context? = null

    private const val DISK_FILE = "catalog-checked.jsonl"

    /**
     * Persist the checked catalog to disk (v0.7.21,
     * Farham: closing/reopening the app refreshed the
     * configs again). Restart restores this file with
     * zero fetch/recheck/lookup; only the manual Refresh
     * button or a catalog-version bump refetches.
     */
    fun saveToDisk(
        context: Context? = appContext,
        force: Boolean = false,
    ) {
        val ctx = context ?: return
        try {
            val snap = snapshot()
            val items = snap.checked
            if (items.isEmpty()) return
            // Shrink guard (v0.7.23): a partial publish
            // (deadline-cut load, half-restored list) must
            // never overwrite a much larger saved catalog.
            val existing = java.io.File(ctx.filesDir, DISK_FILE)
            if (!force && existing.exists()) {
                val existingRows = try {
                    existing.bufferedReader().useLines { lines ->
                        lines.count { it.isNotBlank() } - 1
                    }
                } catch (_: Throwable) {
                    0
                }
                if (existingRows > 100 &&
                    items.size * 2 < existingRows
                ) {
                    DiagLog.log(
                        "config catalog disk save shrink-guarded",
                        "new=${items.size} existing=$existingRows",
                    )
                    return
                }
            }
            // fetchedAt semantics (v0.7.25): age must not
            // reset on a debounced save after one ping.
            val savedAt = snap.counters.savedAtMs
                .takeIf { it > 0 } ?: System.currentTimeMillis()
            val failuresJson = org.json.JSONObject()
            for ((k, v) in snap.counters.sourceFailures) {
                failuresJson.put(k, v)
            }
            val meta = org.json.JSONObject()
                .put("version", ConfigSources.CATALOG_VERSION)
                .put("savedAtMs", savedAt)
                .put("fetchedLines", snap.counters.fetchedLines)
                .put("parsed", snap.counters.parsed)
                .put("fromCache", snap.counters.fromCache)
                .put("truncated", snap.counters.truncated)
                .put("sourceFailures", failuresJson)
                .put("complete", snap.loadComplete)
            val sb = StringBuilder()
            sb.append(meta.toString()).append("\n")
            for (item in items) {
                val row = org.json.JSONObject()
                    .put("link", item.config.link)
                    .put("source", item.config.source)
                    .put("serverIp", item.serverIp ?: org.json.JSONObject.NULL)
                    .put("tcpPingMs", item.tcpPingMs ?: org.json.JSONObject.NULL)
                    .put("realDelayMs", item.realDelayMs ?: org.json.JSONObject.NULL)
                    .put("realDelayFailed", item.realDelayFailed)
                    .put("checked", item.checked)
                    .put("ipInfo", item.ipInfo?.toJson() ?: org.json.JSONObject.NULL)
                sb.append(row.toString()).append("\n")
            }
            val file = java.io.File(ctx.filesDir, DISK_FILE)
            // Unique tmp (v0.7.23): concurrent saves
            // (load + debounced record) never share one.
            val tmp = java.io.File(
                ctx.filesDir,
                DISK_FILE + "." + System.nanoTime() + "-" +
                    Thread.currentThread().id + ".tmp",
            )
            tmp.writeText(sb.toString())
            if (!tmp.renameTo(file)) {
                file.writeText(sb.toString())
                tmp.delete()
            }
            DiagLog.log(
                "config catalog saved to disk",
                "total=${items.size} alive=${items.count { it.alive }} " +
                    "grouped=${items.count { it.groupCountryCode != null }}",
            )
        } catch (t: Throwable) {
            DiagLog.log("config catalog disk save failed", t.toString())
        }
    }

    private var saveJob: Job? = null

    /**
     * Debounced off-main disk save (v0.7.23):
     * recordRealDelay/recordIpInfo/country-retry used to
     * live only in memory, so a restart lost fresh
     * delays/countries. Coalesces bursts into one IO
     * write ~1.5 s after the last record.
     */
    fun scheduleSaveToDisk() {
        val ctx = appContext ?: return
        synchronized(lock) {
            saveJob?.cancel()
            saveJob = scope.launch {
                kotlinx.coroutines.delay(1_500)
                withContext(Dispatchers.IO) {
                    saveToDisk(ctx)
                }
            }
        }
    }

    /**
     * Restore the disk catalog (restart path). Returns
     * true when a version-matching list was restored;
     * caller must then NOT fetch/check/lookup.
     */
    fun restoreFromDisk(context: Context): Boolean {
        appContext = context.applicationContext
        if (checked.isNotEmpty()) return true
        return try {
            val file = java.io.File(context.filesDir, DISK_FILE)
            if (!file.exists()) return false
            val lines = file.readLines().filter { it.isNotBlank() }
            if (lines.size < 2) return false
            val meta = org.json.JSONObject(lines.first())
            if (meta.optString("version") !=
                ConfigSources.CATALOG_VERSION
            ) {
                DiagLog.log(
                    "config catalog disk version stale",
                    "disk=${meta.optString("version")} " +
                        "current=${ConfigSources.CATALOG_VERSION}",
                )
                return false
            }
            val items = lines.drop(1).mapNotNull { line ->
                try {
                    val row = org.json.JSONObject(line)
                    // optStringOrEmpty + validation
                    // (v0.7.23): a stored JSON null used to
                    // restore serverIp as the literal
                    // string "null", which then poisoned
                    // grouping, endpoint keys and pings.
                    val link = row.optStringOrEmpty("link")
                    if (link.isEmpty() ||
                        link.equals("null", ignoreCase = true)
                    ) {
                        return@mapNotNull null
                    }
                    val source = row.optStringOrEmpty("source")
                        .takeIf {
                            it.isNotEmpty() &&
                                !it.equals("null", true)
                        } ?: "?"
                    val config = V2RayConfigParser.parse(
                        link, source,
                    ) ?: return@mapNotNull null
                    val restoredIp = row
                        .optStringOrEmpty("serverIp")
                        .takeIf {
                            it.isNotEmpty() &&
                                IpInfoLookup.isValidIpLiteral(it)
                        }
                    CheckedConfig(
                        config = config,
                        serverIp = restoredIp,
                        // Absent/null/non-positive = untested,
                        // never a fake 0 ms (v0.7.23).
                        tcpPingMs = if (row.isNull("tcpPingMs")) {
                            null
                        } else {
                            row.optLong("tcpPingMs")
                                .takeIf { it > 0 }
                        },
                        realDelayMs = if (row.isNull("realDelayMs")) {
                            null
                        } else {
                            row.optLong("realDelayMs")
                                .takeIf { it > 0 }
                        },
                        realDelayFailed =
                            row.optBoolean("realDelayFailed"),
                        ipInfo = if (row.isNull("ipInfo")) {
                            null
                        } else {
                            IpInfoLookup.sanitizeRestored(
                                IpInfo.fromJson(
                                    row.getJSONObject("ipInfo"),
                                ),
                                restoredIp,
                            )
                        },
                        // Absent = never proven checked.
                        checked = row.optBoolean("checked", false),
                    )
                } catch (_: Throwable) {
                    null
                }
            }
            if (items.isEmpty()) return false
            val restoredFailures = mutableMapOf<String, String>()
            meta.optJSONObject("sourceFailures")?.let { obj ->
                val keys = obj.keys()
                while (keys.hasNext()) {
                    val k = keys.next()
                    restoredFailures[k] =
                        obj.optStringOrEmpty(k)
                }
            }
            val restoredSavedAt = meta.optLong("savedAtMs")
                .takeIf {
                    it > 0 &&
                        it <= System.currentTimeMillis() + 60_000
                } ?: 0L
            synchronized(lock) {
                counters = counters.copy(
                    fetchedLines = meta.optInt("fetchedLines"),
                    parsed = meta.optInt("parsed"),
                    fromCache = true,
                    cacheVersion = ConfigSources.CATALOG_VERSION,
                    truncated = meta.optBoolean("truncated"),
                    sourceFailures = restoredFailures,
                    savedAtMs = restoredSavedAt,
                )
                applyCheckedLocked(items)
                loaded = true
                // Incomplete stays incomplete across a
                // restart (v0.7.23): persisted complete
                // flag + no unchecked + no truncation +
                // tolerable source failures, all required.
                loadComplete = meta.optBoolean("complete") &&
                    items.none { !it.checked } &&
                    !meta.optBoolean("truncated") &&
                    (restoredFailures.isEmpty() ||
                        (restoredFailures.size <= 2 &&
                            items.size >= 1000))
            }
            DiagLog.log(
                "config catalog disk restore",
                "total=${items.size} " +
                    "alive=${items.count { it.alive }} " +
                    "grouped=${items.count { it.groupCountryCode != null }} " +
                    "unknown=${items.count { it.groupCountryCode == null }} " +
                    "no fetch",
            )
            publish()
            // Country retry after restore (v0.7.23):
            // rows restored without a country keep
            // grouping in the background, no refetch.
            if (items.any {
                    it.countryCode == null &&
                        (it.serverIp != null || it.alive)
                }
            ) {
                scheduleCountryRetry(
                    context, currentGeneration(),
                )
            }
            true
        } catch (t: Throwable) {
            DiagLog.log("config catalog disk restore failed", t.toString())
            false
        }
    }

    /**
     * Start a load if none is running. First load may use the
     * cache (<3 h); [forceFetch] is the manual refresh. Returns
     * false when a load/ping is already running.
     */
    fun load(
        context: Context,
        forceFetch: Boolean,
        onDone: () -> Unit = {},
    ): Boolean {
        // Load-once (v0.7.18, Farham: tab entry must not
        // auto-refresh): a non-force load with a list
        // already in memory reuses it — no refetch, no
        // alive recheck, no country re-lookup.
        appContext = context.applicationContext
        if (!forceFetch && checked.isEmpty() &&
            restoreFromDisk(context)
        ) {
            onDone()
            return false
        }
        if (!forceFetch && loaded && checked.isNotEmpty()) {
            DiagLog.log(
                "config catalog reuse",
                "inMemory total=${checked.size} " +
                    "alive=${counters.alive} no fetch",
            )
            onDone()
            return false
        }
        val loadingToken = synchronized(lock) {
            if (loadJob?.isActive == true ||
                pingJob?.isActive == true
            ) {
                return false
            }
            loadComplete = false
            claimLoadingLocked()
        }
        val app = context.applicationContext
        publish()
        loadJob = scope.launch {
            try {
                val result = withContext(Dispatchers.IO) {
                    loadBlocking(app, forceFetch)
                }
                if (result.isNotEmpty()) {
                    loaded = true
                } else if (checked.isEmpty()) {
                    loaded = false
                }
            } catch (t: Throwable) {
                DiagLog.log("config catalog load failed", t.toString())
                if (checked.isEmpty()) loaded = false
            } finally {
                // Owner-guarded (v0.7.6): a newer load
                // may own the flag by now.
                clearLoading(loadingToken)
                publish()
                onDone()
            }
        }
        return true
    }

    /**
     * Blocking load pipeline. IO dispatcher. Single-flight:
     * concurrent callers wait for the in-flight load instead
     * of starting a second pipeline; [deadlineMs] threads
     * through check + country fallback.
     */
    fun loadBlocking(
        context: Context,
        forceFetch: Boolean,
        deadlineMs: Long = System.currentTimeMillis() + 240_000,
        clearCaches: Boolean = forceFetch,
        // v0.7.22: diagnostics passes allowFetch=false —
        // it reuses memory/disk/cached sources and NEVER
        // downloads the 12 sources (manual-refresh-only).
        allowFetch: Boolean = true,
    ): List<CheckedConfig> {
        // Lock wait is bounded by the caller's deadline
        // (v0.6.6): a stuck in-flight load must not park a
        // connect/diagnostics caller past its budget.
        val remaining = deadlineMs - System.currentTimeMillis()
        val acquired = try {
            loadLock.tryLock(
                remaining.coerceAtLeast(0),
                java.util.concurrent.TimeUnit.MILLISECONDS,
            )
        } catch (_: InterruptedException) {
            false
        }
        if (!acquired) {
            DiagLog.log(
                "config catalog load lock wait timed out",
                "checked=${checked.size} complete=$loadComplete",
            )
            return checked
        }
        try {
            return loadBlockingLocked(
                context, forceFetch, deadlineMs, clearCaches,
                allowFetch,
            )
        } finally {
            loadLock.unlock()
        }
    }

    private fun loadBlockingLocked(
        context: Context,
        forceFetch: Boolean,
        deadlineMs: Long,
        clearCaches: Boolean = forceFetch,
        allowFetch: Boolean = true,
    ): List<CheckedConfig> {
        val (generation, loadingToken) = synchronized(lock) {
            loadComplete = false
            // Loading flag here (v0.7.5), not only in
            // load(): direct loadBlocking callers
            // (connect, diagnostics) left the UI and
            // ensureLoadedBlocking blind to the
            // in-flight pipeline. Owner token claimed
            // with the generation (v0.7.6).
            ++loadGeneration to claimLoadingLocked()
        }
        publish()
        try {
            appContext = context.applicationContext
            if (!forceFetch && checked.isEmpty() &&
                restoreFromDisk(context)
            ) {
                return checked
            }
            if (!allowFetch) {
                // Diagnostics (v0.7.23): memory/disk only.
                // The v0.7.22 path still fell through to a
                // full recheck of the cached sources when
                // memory was empty — a minutes-long
                // pipeline inside diagnostics. No catalog
                // anywhere = empty (caller reports SKIP).
                if (checked.isNotEmpty()) {
                    DiagLog.log(
                        "config catalog reuse, no fetch",
                        "checked=${checked.size} " +
                            "complete=$loadComplete",
                    )
                    return checked
                }
                DiagLog.log(
                    "config catalog no fetch, empty",
                    "diagnostics reuse only",
                )
                return emptyList()
            }
            val cached = if (forceFetch) {
                null
            } else {
                ConfigSources.cached(context)
            }
            // Age-reuse only a COMPLETE cache (v0.7.0): a
            // cache whose meta says truncated/source-failed
            // is never reused as fresh, however young its
            // mtime — the next load refetches instead of
            // pinning the partial list for up to 3 h.
            if (cached != null && cached.staleCacheVersion) {
                DiagLog.log(
                    "config cache version stale, refreshing once",
                    "cached=${cached.cacheVersion ?: "none"} " +
                        "current=${ConfigSources.CATALOG_VERSION} " +
                        "cachedTotal=${cached.configs.size}",
                )
            }
            val fresh = if (cached != null &&
                !cached.staleCacheVersion &&
                !cached.truncated &&
                // v0.7.20: tolerate <=2 dead sources when the
                // merged catalog is large; one dead source
                // must not refetch 3.4MB on every connect.
                (cached.failures.size <= 2 &&
                    cached.configs.size >= 1000) &&
                ConfigSources.cacheAgeMs(context) <
                3 * 60 * 60 * 1000L
            ) {
                cached
            } else {
                ConfigSources.fetch(context, deadlineMs)
            }
            // Manual refresh clears host->IP + ipinfo ONLY
            // after a successful fresh fetch (v0.6.6): a
            // failed/shrink-guarded fetch returns the cache
            // (fromCache=true) and must not wipe the country/
            // risk caches the kept list still relies on.
            if (clearCaches && !fresh.fromCache &&
                fresh.configs.isNotEmpty()
            ) {
                IpInfoLookup.clearCaches(context)
            }
            synchronized(lock) {
                counters = counters.copy(
                    fetchedLines = fresh.fetchedLines,
                    parsed = fresh.parsedTotal,
                    sourceFailures = fresh.failures,
                    fromCache = fresh.fromCache,
                    cacheVersion = fresh.cacheVersion,
                    // Cache reuse of a truncated/failed
                    // fetch is incomplete too (v0.6.9):
                    // fresh carries the persisted flags.
                    truncated = fresh.truncated ||
                        (fresh.failures.size > 2 ||
                            fresh.configs.size < 1000) &&
                        fresh.failures.isNotEmpty(),
                    savedAtMs = if (fresh.fromCache) {
                        counters.savedAtMs
                    } else {
                        System.currentTimeMillis()
                    },
                )
                if (fresh.configs.isEmpty()) {
                    // Publish the empty result (v0.7.1):
                    // derived counters (total/alive/
                    // unchecked/…) reset with the list in
                    // the same lock, so diagnostics never
                    // pairs this fetch's flags with a
                    // previous load's stale unchecked>0 —
                    // that pairing kept an empty complete
                    // fetch at SKIP instead of FAIL.
                    // Fetch counters above survive:
                    // applyCheckedLocked copies them.
                    loaded = false
                    applyCheckedLocked(emptyList())
                }
            }
            if (fresh.configs.isEmpty()) {
                DiagLog.log("config counters", counters.logLine())
                return emptyList()
            }
            // Truncation tracked across every stage
            // (v0.6.8): fetch flag, unchecked check rows,
            // batch flag — any one blocks loadComplete.
            var truncated = fresh.truncated ||
                (fresh.failures.size > 2 ||
                    fresh.configs.size < 1000) &&
                fresh.failures.isNotEmpty()
            // Progressive: partial checked rows first (no
            // country yet), then country chunks merge in.
            // Partials publish under the generation, but
            // loadComplete stays false until the pipeline
            // finishes, so connect waits for the full list.
            // Late-partial guard (v0.7.0): once checkAll
            // returns (final publish below) or the deadline
            // passes, a straggler worker's partial must
            // never overwrite the final list. Generation
            // alone did not stop same-generation stragglers,
            // and the pre-lock check alone was TOCTOU: the
            // finished/deadline state is re-checked inside
            // the publish lock via mutateChecked's guard.
            val checkFinished =
                java.util.concurrent.atomic.AtomicBoolean(false)
            var current: List<CheckedConfig> =
                ConfigChecker.checkAll(
                    fresh.configs,
                    context = context,
                    deadlineMs = deadlineMs,
                    onProgress = { done, total ->
                        progressListener?.invoke(
                            done, total, false,
                        )
                    },
                    onPartial = onPartial@{ partial ->
                        if (checkFinished.get() ||
                            System.currentTimeMillis() >= deadlineMs
                        ) {
                            return@onPartial
                        }
                        // Keep country info already merged,
                        // read+written atomically under lock;
                        // guard re-checks finished/deadline
                        // inside that lock (v0.7.0).
                        mutateChecked(
                            generation,
                            guard = {
                                !checkFinished.get() &&
                                    System.currentTimeMillis() <
                                    deadlineMs
                            },
                        ) { oldList ->
                            val known = oldList.associateBy {
                                it.config.dedupeKey
                            }
                            partial.map { item ->
                                val old =
                                    known[item.config.dedupeKey]
                                if (old?.ipInfo != null) {
                                    item.copy(
                                        ipInfo = old.ipInfo,
                                        realDelayMs =
                                            old.realDelayMs,
                                        realDelayFailed =
                                            old.realDelayFailed,
                                    )
                                } else {
                                    item
                                }
                            }
                        }
                    },
                )
            checkFinished.set(true)
            updateChecked(current, generation)
            if (current.any { !it.checked }) truncated = true
            synchronized(lock) {
                counters = counters.copy(truncated = truncated)
            }
            // Alive IPs first: the country-fallback cap/
            // deadline spends its budget on connectable
            // configs.
            val ips = current.sortedByDescending { it.alive }
                .mapNotNull { it.serverIp }
            if (ips.isNotEmpty()) {
                val batch = IpInfoLookup.batchLookup(
                    context, ips, deadlineMs = deadlineMs,
                ) { partialInfos ->
                    current = current.map { item ->
                        item.copy(
                            ipInfo = item.serverIp
                                ?.let { partialInfos[it] }
                                ?: item.ipInfo,
                        )
                    }
                    updateChecked(current, generation)
                }
                if (batch.truncated) truncated = true
                synchronized(lock) {
                    counters = counters.copy(
                        truncated = truncated,
                    )
                }
                current = current.map { item ->
                    item.copy(
                        ipInfo = item.serverIp
                            ?.let { batch.infos[it] }
                            ?: item.ipInfo,
                    )
                }
                updateChecked(current, generation)
            }
            DiagLog.log("config counters", counters.logLine())
            // Complete only on an untruncated pipeline that
            // finished before the deadline (v0.6.8): empty
            // return above, any throw, unchecked rows, a
            // truncated fetch/check/batch, or finishing at/
            // after the deadline all leave loadComplete
            // false, so the next ensureLoadedBlocking
            // retries instead of accepting partial rows.
            val finishedBeforeDeadline =
                System.currentTimeMillis() < deadlineMs
            val complete = current.isNotEmpty() &&
                !truncated && finishedBeforeDeadline &&
                current.none { !it.checked }
            if (!complete && current.isNotEmpty()) {
                DiagLog.log(
                    "config load incomplete",
                    "truncated=$truncated " +
                        "unchecked=${current.count { !it.checked }} " +
                        "beforeDeadline=$finishedBeforeDeadline",
                )
            }
            synchronized(lock) {
                if (generation == loadGeneration &&
                    current.isNotEmpty()
                ) {
                    loaded = true
                    if (complete) loadComplete = true
                }
            }
            // Unknown-country background retry (v0.7.11):
            // configs must end up grouped by country without
            // a manual refresh — transient DNS/provider
            // failures keep retrying with backoff and rows
            // move into their country group as they resolve.
            saveToDisk(context)
            if (complete) {
                app.wallweb.vpn.Notifications.alert(
                    context, "configs",
                    context.getString(R.string.app_name),
                    context.getString(
                        R.string.notif_configs_refreshed,
                        current.count { it.alive },
                        current.mapNotNull {
                            it.groupCountryCode
                        }.distinct().size,
                    ),
                )
            }
            if (current.any { it.countryCode == null }) {
                scheduleCountryRetry(context, generation)
            }
            return current
        } finally {
            // Owner-guarded (v0.7.6): only this
            // generation's claim clears the flag.
            clearLoading(loadingToken)
            publish()
        }
    }

    /**
     * Background country retry (v0.7.11): after a load, any
     * config still without a country is retried with backoff
     * (15 s / 45 s / 2 min / 5 min) — re-resolve unresolved
     * hosts bypassing the negative cache, then batch country
     * lookup for every still-unknown IP. Publishes merge into
     * the same generation; a newer load or a running ping
     * stops the round. Never refetches the config list
     * (manual-refresh rule untouched).
     */
    private fun scheduleCountryRetry(
        context: Context,
        generation: Int,
    ) {
        val app = context.applicationContext
        synchronized(lock) {
            countryRetryJob?.cancel()
            countryRetryJob = scope.launch {
                // Two rounds only (v0.7.14): remaining
                // unknowns are dns-failed dead hosts;
                // rounds 3-4 re-resolved the same dead
                // names and spammed the log.
                for (delayMs in listOf(15_000L, 60_000L)) {
                    kotlinx.coroutines.delay(delayMs)
                    // Data pass: rounds land 15/60 s after
                    // a load, i.e. usually inside a live
                    // session, and re-resolve + batch-
                    // lookup can cost hundreds of KB of
                    // the user's data for background
                    // grouping. Defer while CONNECTED
                    // (re-check each minute, max ~10 min,
                    // then run anyway so grouping still
                    // completes without a manual refresh).
                    var deferrals = 0
                    while (deferrals < 10 &&
                        VpnState.state.value ==
                        ConnectionState.CONNECTED
                    ) {
                        kotlinx.coroutines.delay(60_000L)
                        deferrals++
                        if (generation != currentGeneration()) {
                            return@launch
                        }
                    }
                    if (generation != currentGeneration()) {
                        return@launch
                    }
                    // v0.7.16: proven-dead dns-failed
                    // hosts (no IP, not alive) never move;
                    // retrying them each round only
                    // re-resolved dead names (19 in log).
                    val unknown = checked.filter {
                        it.countryCode == null &&
                            (it.serverIp != null || it.alive)
                    }
                    if (unknown.isEmpty()) return@launch
                    if (loadJob?.isActive == true ||
                        pingJob?.isActive == true
                    ) {
                        continue
                    }
                    try {
                        withContext(Dispatchers.IO) {
                            countryRetryRound(
                                app, generation, unknown,
                            )
                        }
                    } catch (t: Throwable) {
                        DiagLog.log(
                            "country retry failed", t.toString(),
                        )
                    }
                }
            }
        }
    }

    /** One retry round. Blocking — IO dispatcher. */
    private fun countryRetryRound(
        context: Context,
        generation: Int,
        unknown: List<CheckedConfig>,
    ) {
        val deadlineMs = System.currentTimeMillis() + 120_000
        // Re-resolve hosts that never resolved (force past
        // the negative cache), bounded parallel.
        val unresolvedHosts = unknown
            .filter { it.serverIp == null }
            .map { it.config.server }.distinct()
        val resolvedNow = mutableMapOf<String, String>()
        if (unresolvedHosts.isNotEmpty()) {
            val pool = java.util.concurrent.Executors
                .newFixedThreadPool(16)
            try {
                val futures = unresolvedHosts.map { host ->
                    host to pool.submit(
                        java.util.concurrent.Callable {
                            IpInfoLookup.resolveServerIp(
                                context, host,
                                deadlineMs = minOf(
                                    deadlineMs,
                                    System.currentTimeMillis() +
                                        30_000,
                                ),
                                force = true,
                            )
                        },
                    )
                }
                for ((host, future) in futures) {
                    val ip = try {
                        // isDone first (v0.7.23).
                        if (future.isDone) {
                            future.get()
                        } else {
                            future.get(
                                35,
                                java.util.concurrent
                                    .TimeUnit.SECONDS,
                            )
                        }
                    } catch (_: Throwable) {
                        null
                    }
                    if (ip != null) resolvedNow[host] = ip
                }
            } finally {
                pool.shutdownNow()
            }
        }
        val ips = unknown.mapNotNull {
            it.serverIp ?: resolvedNow[it.config.server]
        }.distinct()
        val infos = if (ips.isEmpty()) {
            emptyMap()
        } else {
            IpInfoLookup.batchLookup(
                context, ips, deadlineMs = deadlineMs,
            ).infos
        }
        var moved = 0
        mutateChecked(generation) { current ->
            current.map { item ->
                if (item.countryCode != null) {
                    item
                } else {
                    val ip = item.serverIp
                        ?: resolvedNow[item.config.server]
                    val info = ip?.let { infos[it] }
                    if (info?.countryCode != null) moved++
                    item.copy(
                        serverIp = ip ?: item.serverIp,
                        ipInfo = info ?: item.ipInfo,
                    )
                }
            }
        }
        if (moved > 0) scheduleSaveToDisk()
        DiagLog.log(
            "country retry round",
            "unknown=${unknown.size} resolvedHosts=" +
                "${resolvedNow.size} moved=$moved " +
                "stillUnknown=" +
                checked.count { it.countryCode == null },
        )
    }

    /**
     * Ensure a checked list exists (connect path). Blocking.
     * Single-flight: if a load is already running, wait for
     * it (bounded by [deadlineMs]) and reuse its result
     * instead of starting a second pipeline.
     */
    fun ensureLoadedBlocking(
        context: Context,
        deadlineMs: Long = System.currentTimeMillis() + 240_000,
    ): List<CheckedConfig> {
        // Resolver cache invalidation on config refresh
        // entry (v0.7.13).
        try {
            app.wallweb.vpn.dns.ResolverRacer.noteNetworkKey(
                app.wallweb.vpn.NetworkIdentity
                    .snapshot(context).key,
            )
        } catch (_: Throwable) {}
        // A partial publish is NOT enough (v0.6.6): country
        // grouping/connect need the completed list, so wait
        // for loadComplete, bounded by the deadline.
        if (loadComplete && checked.isNotEmpty()) return checked
        // No auto-refetch on connect/chain-warm
        // (v0.7.23): an existing memory or disk catalog
        // is used as-is even when incomplete — fetching
        // the 12 sources happens only when there is no
        // catalog at all, on first load, on a catalog
        // version bump (restore refuses), or on the
        // manual Refresh button.
        // An in-flight (manual/first) load is waited
        // for below instead of taking its partials.
        if (!loading && checked.isNotEmpty()) return checked
        if (!loading && restoreFromDisk(context) &&
            checked.isNotEmpty()
        ) {
            return checked
        }
        // A UI load may be launched but not yet holding the
        // lock; wait for it instead of racing a second
        // pipeline ahead of it.
        while (loading && !loadComplete &&
            System.currentTimeMillis() < deadlineMs
        ) {
            try {
                Thread.sleep(100)
            } catch (_: InterruptedException) {
                break
            }
        }
        if (checked.isNotEmpty()) return checked
        if (restoreFromDisk(context) &&
            checked.isNotEmpty()
        ) {
            return checked
        }
        val remaining = deadlineMs - System.currentTimeMillis()
        val acquired = try {
            loadLock.tryLock(
                remaining.coerceAtLeast(0),
                java.util.concurrent.TimeUnit.MILLISECONDS,
            )
        } catch (_: InterruptedException) {
            false
        }
        if (!acquired) {
            DiagLog.log(
                "config catalog ensure timed out waiting for load",
                "checked=${checked.size} complete=$loadComplete",
            )
            return checked
        }
        try {
            // The in-flight load finished while we waited,
            // or a catalog landed meanwhile: reuse it
            // (complete or not), never refetch over it.
            if (checked.isNotEmpty()) {
                return checked
            }
            if (restoreFromDisk(context) &&
                checked.isNotEmpty()
            ) {
                return checked
            }
            if (loading && !loadComplete) {
                // Launched load has not taken the lock yet;
                // it will run after us and publish fresher
                // data — our load still satisfies the caller.
            }
            return loadBlockingLocked(
                context, forceFetch = false, deadlineMs,
            )
        } finally {
            loadLock.unlock()
        }
    }

    /** Real-ping every alive config (v2rayNG style). */
    fun realPingAll(context: Context, onDone: () -> Unit = {}): Boolean {
        synchronized(lock) {
            if (pingJob?.isActive == true ||
                loadJob?.isActive == true
            ) {
                return false
            }
            pinging = true
        }
        val app = context.applicationContext
        publish()
        pingJob = scope.launch {
            try {
                withContext(Dispatchers.IO) {
                    realPingBlocking(app)
                }
            } catch (t: Throwable) {
                DiagLog.log("config catalog ping failed", t.toString())
            } finally {
                pinging = false
                publish()
                onDone()
            }
        }
        return true
    }

    /** Blocking real-ping of alive configs. IO dispatcher. */
    fun realPingBlocking(
        context: Context,
        items: List<CheckedConfig> = checked.filter { it.alive },
        deadlineMs: Long = System.currentTimeMillis() + 240_000,
    ): Map<String, Long?> {
        if (items.isEmpty()) return emptyMap()
        // Tag results with the generation they were measured
        // against; if a load replaced the list meanwhile,
        // the publish is dropped, not merged stale.
        val generation = currentGeneration()
        val results = ConfigChecker.realDelayBatch(
            context, items, deadlineMs = deadlineMs,
        ) { done, total ->
            progressListener?.invoke(done, total, true)
        }
        mutateChecked(generation) { current ->
            current.map { item ->
                if (item.config.dedupeKey in results) {
                    val delay = results[item.config.dedupeKey]
                    item.copy(
                        realDelayMs = delay,
                        realDelayFailed = delay == null,
                    )
                } else {
                    item
                }
            }
        }
        saveToDisk(context)
        return results
    }

    /** Merge one config's fresh real-delay result. */
    fun recordRealDelay(item: CheckedConfig, delayMs: Long?) {
        // Generation captured and applied under the same
        // lock via mutateChecked's atomic read-modify-write.
        mutateCheckedCurrent { current ->
            current.map {
                if (it.config.dedupeKey ==
                    item.config.dedupeKey
                ) {
                    it.copy(
                        realDelayMs = delayMs,
                        realDelayFailed = delayMs == null,
                    )
                } else {
                    it
                }
            }
        }
        scheduleSaveToDisk()
    }

    /**
     * Merge a full IP lookup result for one config.
     * A null-code result never overwrites a valid batch
     * country (v0.7.1): grouping keeps the batch
     * code/name/region/city, the lookup contributes its
     * range/risk/type fields.
     */
    fun recordIpInfo(item: CheckedConfig, info: IpInfo) {
        mutateCheckedCurrent { current ->
            current.map {
                if (it.config.dedupeKey ==
                    item.config.dedupeKey
                ) {
                    it.copy(
                        ipInfo = IpInfoLookup
                            .mergeCountryFallback(it.ipInfo, info),
                    )
                } else {
                    it
                }
            }
        }
            scheduleSaveToDisk()
    }

    /**
     * Country groups for the picker/chips: alive configs only,
     * best real ping first inside a country, countries ordered
     * by best real ping then alive count; unknown last.
     */
    fun countryGroups(
        items: List<CheckedConfig> = checked,
    ): List<CountryGroup> {
        // IR-country configs can never be a foreign exit
        // (v0.6.6): excluded from picker rows entirely.
        val alive = items.filter {
            it.alive &&
                !it.groupCountryCode.equals("IR", ignoreCase = true)
        }
        return alive.groupBy { it.groupCountryCode }
            .map { (code, group) ->
                CountryGroup(
                    code = code,
                    // First NON-NULL name (v0.7.0): the
                    // first row often has a code but no
                    // name (RIPE fallback) while a later
                    // row in the same country has one.
                    name = group.firstNotNullOfOrNull {
                        it.ipInfo?.countryName
                            ?.takeIf { name -> name.isNotBlank() }
                    },
                    items = group.sortedWith(
                        compareBy<CheckedConfig> {
                            when {
                                it.realDelayMs != null -> 0
                                it.realDelayFailed -> 2
                                else -> 1
                            }
                        }.thenBy {
                            it.realDelayMs ?: it.tcpPingMs
                                ?: Long.MAX_VALUE
                        },
                    ),
                )
            }
            .sortedWith(
                compareBy<CountryGroup> {
                    if (it.code == null) 1 else 0
                }.thenBy {
                    it.bestRealPingMs ?: Long.MAX_VALUE
                }.thenByDescending { it.aliveCount },
            )
    }

    /**
     * Connect candidates for a country (null = best overall):
     * alive, country-matched, best real ping first; configs
     * never real-pinged rank by TCP ping after tested ones.
     * [items] lets a caller pass a [snapshot]'s list so
     * candidates and counters describe one publish.
     */
    fun candidatesFor(
        countryCode: String?,
        items: List<CheckedConfig> = checked,
        // Route scope for proof-failed memory
        // (v0.7.23): direct failures do not blacklist
        // the chain route and vice versa.
        scope: String = "direct",
    ): List<CheckedConfig> {
        // Best pool and pinned pool both exclude IR
        // (v0.6.6): pinning IR can never connect.
        // Pinned country = VERIFIED country only
        // (v0.7.23): a name-flag hint is provisional
        // grouping, never proof of exit country, so a
        // pinned pick must not spend its tries on
        // hint-only rows. Best-overall may still use
        // them (exit proof decides). IR excluded via
        // the merged group code either way.
        // Chain pool (v0.7.26): TCP-dead direct rows are
        // exactly what the Aether first hop rescues, so
        // chain scope admits resolved usable rows even
        // when direct TCP failed (proof decides).
        val pool = items.filter {
            (it.alive || (scope == "chain" &&
                    it.serverIp != null)) &&
                !it.groupCountryCode.equals("IR", ignoreCase = true) &&
                (countryCode == null ||
                    it.countryCode.equals(
                        countryCode, ignoreCase = true,
                    ))
        }
        // Candidate quality (v0.7.21, phone log: 8 direct
        // attempts all proof-failed on country=null rows):
        // verified-country + real-ping-known first, then
        // verified untested, then hint-only, failed last.
        // v0.7.22: proof-failed endpoints (24 h memory,
        // survives restart) are skipped outright unless
        // every candidate is proof-failed (last resort for
        // a thin pinned country), and the ranked pool is
        // deduped by endpoint so the same IP:port is never
        // tried twice under different credentials. Real
        // in-tunnel delay outranks TCP ping within a tier:
        // TCP-alive proof-dead rows (tcpPing 45 ms,
        // realPing=null) must not lead.
        val proofFailed = try {
            app.wallweb.vpn.Prefs.proofFailedEndpoints()
        } catch (_: Throwable) {
            emptySet()
        }
        val fresh = pool.filter { item ->
            item.endpointKeys.none { key ->
                key in proofFailed ||
                    "$scope|$key" in proofFailed
            }
        }
        // Smart bonus precomputed once per candidate
        // (v0.7.26): comparator calls re-parsed the whole
        // history JSON on every comparison.
        val smartBonus = (if (fresh.isNotEmpty()) fresh else pool)
            .associate { item ->
                item.endpointKey to try {
                    app.wallweb.vpn.Prefs.configSmartBonus(
                        item.endpointKey, item.countryCode,
                        item.config.protocol,
                    )
                } catch (_: Throwable) { 0L }
            }
        val ranked = (if (fresh.isNotEmpty()) fresh else pool)
            .sortedWith(
                compareBy<CheckedConfig> {
                    when {
                        it.realDelayMs != null -> 0
                        it.countryCode != null &&
                            !it.realDelayFailed -> 1
                        it.countryCode == null &&
                            !it.realDelayFailed -> 2
                        else -> 3
                    }
                }.thenBy {
                    // Smart ranking (v0.7.25): on-device
                    // success history adjusts effective ping.
                    (it.realDelayMs ?: it.tcpPingMs ?: 9_999L) +
                        (smartBonus[it.endpointKey] ?: 0L)
                },
            )
        val seenEndpoints = mutableSetOf<String>()
        val deduped = ranked.filter {
            seenEndpoints.add(it.endpointKey)
        }
        // Diversity (v0.7.25): max 2 per server IP in the
        // first 10 tries so one blocked provider cannot
        // burn the whole direct cap.
        val head = mutableListOf<CheckedConfig>()
        val tail = mutableListOf<CheckedConfig>()
        val perIp = mutableMapOf<String, Int>()
        for (item in deduped) {
            val ip = item.serverIp ?: item.config.server
            val n = perIp[ip] ?: 0
            if (head.size < 10 && n >= 2) {
                tail += item
            } else {
                head += item; perIp[ip] = n + 1
            }
        }
        return head + tail
    }
}
