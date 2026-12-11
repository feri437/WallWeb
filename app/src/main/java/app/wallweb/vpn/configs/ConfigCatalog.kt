package app.wallweb.vpn.configs

import android.content.Context
import app.wallweb.vpn.DiagLog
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
        val deadReasons: Map<String, Int> = emptyMap(),
        val sourceFailures: Map<String, String> = emptyMap(),
        val fromCache: Boolean = false,
    ) {
        fun logLine(): String =
            "fetched=$fetchedLines parsed=$parsed total=$total " +
                "resolved=$resolved country=$country " +
                "unknown=$unknown alive=$alive " +
                "dead=$deadReasons sourceFailures=$sourceFailures " +
                "fromCache=$fromCache"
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
    }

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

    @Volatile
    var pinging: Boolean = false
        private set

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

    private var loadJob: Job? = null
    private var pingJob: Job? = null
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
        generation: Int = -1,
    ) {
        if (generation >= 0 && generation != loadGeneration) {
            return // stale load publishing over a newer one
        }
        synchronized(lock) {
        checked = items
        counters = counters.copy(
            total = items.size,
            resolved = items.count { it.serverIp != null },
            country = items.count { it.countryCode != null },
            unknown = items.count { it.countryCode == null },
            alive = items.count { it.alive },
            deadReasons = items.filter { !it.alive }
                .groupingBy { it.deadReason }.eachCount(),
        )
        }
        publish()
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
        synchronized(lock) {
            if (loadJob?.isActive == true ||
                pingJob?.isActive == true
            ) {
                return false
            }
            loading = true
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
                loading = false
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
    ): List<CheckedConfig> {
        loadLock.lock()
        try {
            return loadBlockingLocked(
                context, forceFetch, deadlineMs, clearCaches,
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
    ): List<CheckedConfig> {
        val generation = synchronized(lock) { ++loadGeneration }
        if (clearCaches) {
            // Manual refresh clears host->IP + ipinfo too.
            IpInfoLookup.clearCaches(context)
        }
        val cached = if (forceFetch) {
            null
        } else {
            ConfigSources.cached(context)
        }
        val fresh = if (cached != null &&
            ConfigSources.cacheAgeMs(context) < 3 * 60 * 60 * 1000L
        ) {
            cached
        } else {
            ConfigSources.fetch(context)
        }
        counters = counters.copy(
            fetchedLines = fresh.fetchedLines,
            parsed = fresh.parsedTotal,
            sourceFailures = fresh.failures,
            fromCache = fresh.fromCache,
        )
        if (fresh.configs.isEmpty()) {
            DiagLog.log("config counters", counters.logLine())
            return emptyList()
        }
        // Progressive: partial checked rows first (no country
        // yet), then country chunks merge in as they land.
        var current: List<CheckedConfig> = ConfigChecker.checkAll(
            fresh.configs,
            context = context,
            deadlineMs = deadlineMs,
            onProgress = { done, total ->
                progressListener?.invoke(done, total, false)
            },
            onPartial = { partial ->
                // Keep any country info already merged.
                val known = checked.associateBy {
                    it.config.dedupeKey
                }
                updateChecked(
                    partial.map { item ->
                        val old = known[item.config.dedupeKey]
                        if (old?.ipInfo != null) {
                            item.copy(
                                ipInfo = old.ipInfo,
                                realDelayMs = old.realDelayMs,
                                realDelayFailed = old.realDelayFailed,
                            )
                        } else {
                            item
                        }
                    },
                    generation,
                )
            },
        )
        updateChecked(current, generation)
        // Alive IPs first: the country-fallback cap/deadline
        // spends its budget on connectable configs.
        val ips = current.sortedByDescending { it.alive }
            .mapNotNull { it.serverIp }
        if (ips.isNotEmpty()) {
            val infos = IpInfoLookup.batchLookup(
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
            current = current.map { item ->
                item.copy(
                    ipInfo = item.serverIp?.let { infos[it] }
                        ?: item.ipInfo,
                )
            }
            updateChecked(current, generation)
        }
        DiagLog.log("config counters", counters.logLine())
        return current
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
        if (checked.isNotEmpty()) return checked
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
                "checked=${checked.size}",
            )
            return checked
        }
        try {
            if (checked.isNotEmpty()) return checked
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
    ): Map<String, Long?> {
        if (items.isEmpty()) return emptyMap()
        val results = ConfigChecker.realDelayBatch(context, items) {
                done, total ->
            progressListener?.invoke(done, total, true)
        }
        updateChecked(checked.map { item ->
            if (item.config.dedupeKey in results) {
                val delay = results[item.config.dedupeKey]
                item.copy(
                    realDelayMs = delay,
                    realDelayFailed = delay == null,
                )
            } else {
                item
            }
        })
        return results
    }

    /** Merge one config's fresh real-delay result. */
    fun recordRealDelay(item: CheckedConfig, delayMs: Long?) {
        updateChecked(checked.map {
            if (it.config.dedupeKey == item.config.dedupeKey) {
                it.copy(
                    realDelayMs = delayMs,
                    realDelayFailed = delayMs == null,
                )
            } else {
                it
            }
        })
    }

    /** Merge a full IP lookup result for one config. */
    fun recordIpInfo(item: CheckedConfig, info: IpInfo) {
        updateChecked(checked.map {
            if (it.config.dedupeKey == item.config.dedupeKey) {
                it.copy(ipInfo = info)
            } else {
                it
            }
        })
    }

    /**
     * Country groups for the picker/chips: alive configs only,
     * best real ping first inside a country, countries ordered
     * by best real ping then alive count; unknown last.
     */
    fun countryGroups(
        items: List<CheckedConfig> = checked,
    ): List<CountryGroup> {
        val alive = items.filter { it.alive }
        return alive.groupBy { it.countryCode }
            .map { (code, group) ->
                CountryGroup(
                    code = code,
                    name = group.firstOrNull()?.ipInfo?.countryName,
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
     */
    fun candidatesFor(countryCode: String?): List<CheckedConfig> {
        val pool = checked.filter {
            it.alive &&
                (countryCode == null ||
                    it.countryCode.equals(
                        countryCode, ignoreCase = true,
                    ))
        }
        return pool.sortedWith(
            compareBy<CheckedConfig> {
                when {
                    it.realDelayMs != null -> 0
                    it.realDelayFailed -> 2
                    else -> 1
                }
            }.thenBy {
                it.realDelayMs ?: it.tcpPingMs ?: Long.MAX_VALUE
            },
        )
    }
}
