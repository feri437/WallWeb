package app.wallweb.vpn.configs

import android.content.Context
import app.wallweb.vpn.ConnectionState
import app.wallweb.vpn.DiagLog
import app.wallweb.vpn.NetworkIdentity
import app.wallweb.vpn.Prefs
import app.wallweb.vpn.R
import app.wallweb.vpn.VpnState
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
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
        /** Best FRESH real ping in the country (stale
         *  measures never pose as the country's current
         *  ping), null = untested/stale. */
        // Cached: getters ran filter+min / count on
        // every access, incl. inside sort comparators
        // (aliveCount) and per row render. Freshness
        // is 6 h, group lifetime is one publish.
        @Volatile private var cachedBestPing: CheckedConfig? = null
        @Volatile private var bestPingComputed = false
        @Volatile private var cachedAliveCount = -1
        @Volatile private var cachedVerifiedCount = -1

        val bestRealPingItem: CheckedConfig?
            get() {
                if (bestPingComputed) return cachedBestPing
                val best = items
                    .filter { it.freshRealDelayMs() != null }
                    .minByOrNull { it.freshRealDelayMs()!! }
                cachedBestPing = best
                bestPingComputed = true
                return best
            }
        val bestRealPingMs: Long?
            get() = bestRealPingItem?.freshRealDelayMs()
        val bestRealPingAtMs: Long
            get() = bestRealPingItem?.realDelayAtMs ?: 0
        /** Best by throughput-first ranking (rank 2);
         *  country order follows this, ping is display.
         *  Groups are built ranked (countryGroups, with
         *  on-device signals), so best is the first row
         *  — re-ranking here with a bare comparator
         *  disagreed with that order. */
        val bestRankedItem: CheckedConfig?
            get() = items.firstOrNull()
        val bestThroughputKbps: Long?
            get() = bestRankedItem?.freshThroughputKbps()
        val aliveCount: Int
            get() {
                if (cachedAliveCount < 0) {
                    cachedAliveCount = items.count { it.alive }
                }
                return cachedAliveCount
            }
        /** Verified-country rows only (v0.7.25): picker
         *  counts must match what pinned connect can use;
         *  hint-only rows are provisional grouping. */
        val verifiedCount: Int
            get() {
                if (cachedVerifiedCount < 0) {
                    cachedVerifiedCount = items.count {
                        it.alive &&
                            (it.countryCode != null ||
                                it.provenExitCountry != null)
                    }
                }
                return cachedVerifiedCount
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
        /** Reserve pools of the same publish, so a
         *  snapshot reader (diagnostics) ranks chain
         *  candidates from this state, not whatever
         *  pool a later publish installed. */
        val reserve: List<CheckedConfig> = emptyList(),
        val chainReserve: List<CheckedConfig> = emptyList(),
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
        Snapshot(
            checked, counters, loadComplete,
            reserveItems, chainReserveItems,
        )
    }

    /**
     * Connect-path staleness (field failure: a US config
     * worked for hours, died, and the next connect burned
     * its whole tries cap proof-failing against a disk
     * catalog restored with an old savedAt — the manual-
     * refresh-only contract meant nothing ever refetched,
     * so every reconnect replayed the same rotten pool).
     * Tab entry still never auto-refreshes; only an
     * explicit connect may, and only when the catalog is
     * older than the source-cache freshness window the
     * load pipeline already uses (3 h), or when every
     * proof in the first phase failed (see the service).
     */
    const val STALE_CONNECT_AGE_MS: Long =
        3L * 60 * 60 * 1000
    const val VERY_STALE_CONNECT_AGE_MS: Long =
        24L * 60 * 60 * 1000

    /**
     * Rows the Configs section shows (v1.0.21 collapse
     * fix): direct catalog PLUS chain-held reserve.
     * Chain-held rows used to vanish from count/groups
     * entirely, so a mass real-delay failure read as
     * "only 5 configs" while hundreds sat in the chain
     * pool. They render marked as chain rows; direct
     * connect pools still use [checked] only.
     */
    fun displayItems(): List<CheckedConfig> =
        synchronized(lock) {
            val directKeys = checked.map {
                it.config.dedupeKey
            }.toSet()
            // Cap SHOWN chain rows per country: the
            // reserve holds 40/country and rendering
            // direct 20 + chain 40 = 60 rows/country
            // reintroduced the hang the cap fixed.
            // The pool itself is untouched; the best
            // 10 chain rows per country render marked.
            val shownChain = chainReserveItems
                .filter { it.config.dedupeKey !in directKeys }
                .groupBy { it.groupCountryCode ?: "??" }
                .values.flatMap { rows ->
                    rows.sortedBy {
                        it.tcpPingMs ?: Long.MAX_VALUE
                    }.take(CHAIN_SHOWN_PER_COUNTRY)
                }
            // Joint display cap (1.1): 20 rows per country
            // TOTAL, not direct 20 + chain 10 = 30. Shown
            // chain rows displace the direct display tail
            // (pool untouched; pinned rows stay exempt).
            val chainByCountry = shownChain.groupBy {
                it.groupCountryCode ?: "??"
            }
            val shownDirect = checked
                .groupBy { it.groupCountryCode ?: "??" }
                .values.flatMap { rows ->
                    val ccKey = rows.first()
                        .groupCountryCode ?: "??"
                    val room = (MAX_PER_COUNTRY -
                        (chainByCountry[ccKey]?.size ?: 0))
                        .coerceAtLeast(0)
                    val pinnedIds = try {
                        Prefs.pinnedConfigIds().toSet()
                    } catch (_: Throwable) {
                        emptySet()
                    }
                    fun isPinned(item: CheckedConfig) =
                        pinnedIds.isNotEmpty() &&
                            Prefs.pinIdFor(
                                item.config.dedupeKey,
                            ) in pinnedIds
                    val pinned = rows.filter { isPinned(it) }
                    pinned + rows.filterNot { isPinned(it) }
                        .take((room - pinned.size)
                            .coerceAtLeast(0))
                }
            shownDirect + shownChain
        }

    const val CHAIN_SHOWN_PER_COUNTRY = 10

    fun chainHeldKeys(): Set<String> = synchronized(lock) {
        val directKeys = checked.map {
            it.config.dedupeKey
        }.toSet()
        chainReserveItems.map { it.config.dedupeKey }
            .filter { it !in directKeys }.toSet()
    }

    /** Direct rows below this = collapsed catalog. */
    const val DIRECT_FLOOR = 50

    fun directCollapsed(): Boolean =
        (checked.isNotEmpty() ||
            chainReserveItems.isNotEmpty()) &&
            checked.count { it.alive } < DIRECT_FLOOR

    /** Age of the current catalog by its fetch/save
     *  stamp; null = stamp unknown (legacy cache). */
    fun catalogAgeMs(
        nowMs: Long = System.currentTimeMillis(),
    ): Long? = counters.savedAtMs
        .takeIf { it > 0 }
        ?.let { (nowMs - it).coerceAtLeast(0) }

    /** True when a connect should not trust this pool
     *  for a full tries phase: older than
     *  [STALE_CONNECT_AGE_MS], or a cache restore whose
     *  age is unknown (unknown age is never fresh). */
    fun isStaleForConnect(
        nowMs: Long = System.currentTimeMillis(),
    ): Boolean {
        if (checked.isEmpty()) return false
        val age = catalogAgeMs(nowMs)
        return age == null && counters.fromCache ||
            age != null && age > STALE_CONNECT_AGE_MS
    }

    fun isVeryStaleForConnect(
        nowMs: Long = System.currentTimeMillis(),
    ): Boolean {
        if (checked.isEmpty()) return false
        val age = catalogAgeMs(nowMs)
        return age == null && counters.fromCache ||
            age != null && age > VERY_STALE_CONNECT_AGE_MS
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
    private var riskFillJob: Job? = null
    // First grouped catalog auto real-delay (Farham
    // 2026-12-13): once per process, requested by the
    // Configs tab; pending while the first load runs.
    @Volatile private var firstRealPingPending = false
    @Volatile private var firstRealPingDone = false
    @Volatile private var firstRealPingRetryAtMs = 0L
    @Volatile private var firstRealPingAttempts = 0
    @Volatile private var firstRealPingBlockedRetries = 0
    // Manual refresh retests fresh failures too; plain
    // entry reuses the cached failure verdict (2 h).
    @Volatile private var firstRealPingForceFailed = false
    private var firstRealPingRetryJob: Job? = null

    /** Auto real-delay requested but not finished yet. */
    val firstRealPingActive: Boolean
        get() = firstRealPingPending && !firstRealPingDone
    @Volatile private var lastRiskFillAtMs: Long = 0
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

    /** Clear the progress listener only if [listener]
     *  still owns it: on a tab switch the new fragment
     *  can register before the old one's onDestroyView
     *  runs, and the old view must not silence the new
     *  view's progress text (same identity rule the
     *  refresh listeners already follow). */
    fun clearProgressListener(
        listener: (Int, Int, Boolean) -> Unit,
    ) {
        synchronized(lock) {
            if (progressListener === listener) {
                progressListener = null
            }
        }
    }

    private fun publish() {
        val snapshot = synchronized(lock) { listeners.toList() }
        snapshot.forEach { runCatching { it() } }
    }

    /**
     * Carry measured state onto a fresh pipeline row for
     * the same config on the SAME resolved IP: real
     * delay, throughput and IP info each carry
     * independently (a fresh delay without a download
     * sample used to wipe the throughput ranking, and
     * partial publishes wiped both). Timestamps travel
     * unchanged, so carried values age honestly.
     */
    private fun carryMeasured(
        item: CheckedConfig,
        prev: CheckedConfig?,
    ): CheckedConfig {
        if (prev == null || prev.serverIp == null ||
            prev.serverIp != item.serverIp
        ) {
            return item
        }
        var out = item
        // Fresh direct-failed verdict carries too:
        // refresh used to resurrect a chain-kept
        // config into the direct catalog as untested
        // and drop it from the chain pool.
        // Collapse rescue: when the direct catalog is
        // already collapsed, a carried failed verdict
        // would re-exile the whole fresh fetch and the
        // refill could never recover. Fresh rows then
        // start unmeasured instead.
        if (out.realDelayMs == null && !out.realDelayFailed &&
            prev.realDelayFailed &&
            checked.count { it.alive } >= DIRECT_FLOOR &&
            prev.realDelayAtMs > 0 &&
            System.currentTimeMillis() - prev.realDelayAtMs in
            -60_000L..CheckedConfig.FRESH_MS
        ) {
            out = out.copy(
                realDelayFailed = true,
                realDelayAtMs = prev.realDelayAtMs,
            )
        }
        if (out.realDelayMs == null && !out.realDelayFailed &&
            prev.realDelayMs != null
        ) {
            out = out.copy(
                realDelayMs = prev.realDelayMs,
                realDelayAtMs = prev.realDelayAtMs,
                realDelayFailed = prev.realDelayFailed,
            )
        }
        if (out.throughputKbps == null &&
            prev.throughputKbps != null
        ) {
            out = out.copy(
                throughputKbps = prev.throughputKbps,
                throughputAtMs = prev.throughputAtMs,
            )
        }
        if (out.provenExitCountry == null &&
            prev.freshProvenExitCountry != null
        ) {
            out = out.copy(
                provenExitCountry =
                    prev.freshProvenExitCountry,
                provenExitAtMs = prev.provenExitAtMs,
            )
        }
        if (prev.ipInfo != null &&
            prev.ipInfo.ip.equals(
                item.serverIp, ignoreCase = true,
            )
        ) {
            val freshInfo = out.ipInfo
            out = if (freshInfo == null) {
                out.copy(ipInfo = prev.ipInfo)
            } else {
                // A fresh row whose risk fill transiently
                // failed (unknown score/type) must not
                // wipe the exact score + source the
                // previous row already had (audit).
                out.copy(
                    ipInfo = IpInfoLookup.preserveExactRisk(
                        prev.ipInfo, freshInfo,
                    ),
                )
            }
        }
        return out
    }

    /**
     * Merge IP-info delta into [items], copying only
     * rows whose info actually changed. The old
     * current.map { it.copy(ipInfo = ...) } copied
     * EVERY row (1500 CheckedConfigs) on every
     * progressive chunk, then re-published/trimmed.
     * Returns [items] itself when nothing changed so
     * callers can skip the publish.
     */
    private fun mergeIpInfos(
        items: List<CheckedConfig>,
        infos: Map<String, IpInfo>,
    ): List<CheckedConfig> {
        if (infos.isEmpty()) return items
        var changed = false
        val out = items.map { item ->
            val delta = item.serverIp?.let { infos[it] }
            // A delta from a transient risk failure
            // (unknown score/type) preserves the row's
            // last exact score + source instead of
            // wiping it (audit).
            val info = delta?.let {
                IpInfoLookup.preserveExactRisk(item.ipInfo, it)
            }
            if (info == null || info == item.ipInfo) {
                item
            } else {
                changed = true
                item.copy(ipInfo = info)
            }
        }
        return if (changed) out else items
    }

    private fun updateChecked(
        items: List<CheckedConfig>,
        generation: Int,
    ) = mutateChecked(generation, pipeline = true) { old ->
        // Carry real ping across refresh (v0.7.35):
        // pipeline rows start null and used to wipe it.
        // Reserves first, direct last (wins): a
        // chain-kept row is not in `old`, so refresh
        // lost its failed verdict entirely.
        val known = (prevKnownForCarry + reserveItems +
            chainReserveItems + old)
            .associateBy { it.config.dedupeKey }
        items.map { item ->
            carryMeasured(item, known[item.config.dedupeKey])
        }
    }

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
        // True only for full pipeline publishes (raw
        // list incl. dead/unchecked rows): their
        // dead/unchecked/unsupported counters replace
        // the previous ones. Capped publishes (record*,
        // refill, country retry) carry only alive rows
        // and must not reset those counters to zero.
        pipeline: Boolean = false,
        transform: (List<CheckedConfig>) -> List<CheckedConfig>,
    ): Boolean {
        val applied = synchronized(lock) {
            if (generation != loadGeneration || !guard()) {
                false // stale publish / late partial dropped
            } else {
                applyCheckedLocked(
                    transform(checked), pipeline,
                )
                true
            }
        }
        if (applied) publish()
        return applied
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

    /**
     * Per-country cap (Farham 2026-12-12: «کانفیگا زیادن،
     * برنامه هنگ می‌کنه؛ هر کشور حداکثر ۲۰ تا کافیه، بقیه و
     * خرابا رو حذف کن»): the published/stored catalog keeps
     * only the best [MAX_PER_COUNTRY] alive configs per
     * group country (unknown is its own bucket). Dead,
     * unchecked, unsupported and real-ping-failed rows are
     * dropped entirely — never stored, never rendered.
     * Ranking is BEST-first, never first-come (Farham:
     * «بهترین ۲۰ تا هر کشور»): the same throughput-first
     * order connect candidates use ([ConfigRanking]) —
     * burnt IP/SNI and 24 h proof-failed endpoints last
     * (dropped when clean alternatives fill the bucket);
     * proof + fresh download sample first, throttled
     * (proof, ~zero KB) below untested, Reality+Vision+
     * fp=chrome preference, ping secondary, fresh
     * endpoints rotate ahead of recently used ones.
     * One row per endpoint per country so a single
     * server cannot fill the bucket.
     * Applied at every publish (see [applyCheckedLocked]),
     * so progressive partials are already capped for the
     * UI while the load pipeline's local list stays whole
     * until countries settle; the final publish, disk
     * restore (migration of a pre-cap 1500 catalog) and
     * every record merge all land trimmed.
     */
    const val MAX_PER_COUNTRY = 20

    /**
     * Minimum per country (Farham): every country in
     * the catalog should hold at least this many alive
     * configs. Refill draws from the reserve (next
     * [RESERVE_PER_COUNTRY] ranked rows) after every
     * real-ping/proof failure round until the country
     * is back at/above the minimum — or the reserve is
     * genuinely exhausted (scarce country: fewer than
     * 5 alive configs exist in the sources; dead rows
     * are never shown to fake the count).
     */
    const val MIN_PER_COUNTRY = 5
    const val RESERVE_PER_COUNTRY = 40

    /** Ranked excess rows (next 20/country), memory-only:
     *  backfill after real-ping failures (v0.7.31) so a
     *  country does not shrink below 20 while working
     *  #21-40 rows were discarded by TCP ranking. */
    @Volatile
    private var reserveItems: List<CheckedConfig> = emptyList()

    /** Reserve snapshot taken before a load clears the
     *  pools, so carryMeasured still sees chain-kept
     *  verdicts (official 1.0 audit). */
    @Volatile
    private var prevKnownForCarry: List<CheckedConfig> =
        emptyList()

    /** Chain-only reserve (v0.7.32): usable rows that
     *  are TCP-dead/unresolved direct — exactly what
     *  the Aether first hop rescues. Direct real-delay
     *  failures join them too (Farham 2026-12-14): a
     *  config need not ping direct to move traffic
     *  through the proxy chain, so the real-delay pass
     *  must not delete it from every pool. Persisted
     *  with the catalog, capped per country, never
     *  shown as a direct row. */
    @Volatile
    private var chainReserveItems: List<CheckedConfig> =
        emptyList()

    /**
     * On-device ranking signals for [items], read once
     * per ranking (batch APIs, parsed once): burnt
     * IP/SNI, proof-failed endpoints, smart-history
     * bonus, endpoint rotation penalty. [scope] null =
     * catalog-agnostic (either route's proof failure
     * counts); candidatesFor passes its route scope.
     */
    private fun rankingSignals(
        items: List<CheckedConfig>,
        scope: String? = null,
    ): Map<String, ConfigRanking.Signals> {
        val proofFailed = try {
            Prefs.proofFailedEndpoints()
        } catch (_: Throwable) {
            emptySet()
        }
        val burnt = try {
            Prefs.burntKeys()
        } catch (_: Throwable) {
            emptySet()
        }
        val bonuses = try {
            Prefs.configSmartBonuses(
                items.map {
                    Triple(
                        it.endpointKey,
                        it.provenExitCountry ?: it.countryCode,
                        it.config.protocol,
                    )
                },
            )
        } catch (_: Throwable) {
            items.map { 0L }
        }
        val rotations = try {
            Prefs.endpointRotationPenalties(
                items.map { it.reputationKeys },
            )
        } catch (_: Throwable) {
            items.map { 0L }
        }
        return items.mapIndexed { index, item ->
            item.config.dedupeKey to ConfigRanking.Signals(
                // Chain hides the server IP behind WARP:
                // only SNI/domain burnt applies there.
                burnt = item.reputationKeys.any { key ->
                    key in burnt &&
                        (scope != "chain" ||
                            !key.startsWith("ip|"))
                },
                proofFailed = item.endpointKeys.any { key ->
                    key in proofFailed || (
                        if (scope == null) {
                            "direct|$key" in proofFailed ||
                                "chain|$key" in proofFailed
                        } else {
                            "$scope|$key" in proofFailed
                        }
                        )
                },
                smartBonusMs = bonuses.getOrNull(index) ?: 0L,
                rotationPenalty =
                    rotations.getOrNull(index) ?: 0L,
            )
        }.toMap()
    }

    fun trimToCap(
        items: List<CheckedConfig>,
        cap: Int = MAX_PER_COUNTRY,
    ): List<CheckedConfig> =
        trimWithReserve(items, cap).first

    /**
     * Cap + next-[cap] reserve in ONE ranked pass.
     * applyCheckedLocked used to call trimToCap twice
     * (cap 20, then cap 40 for excess) — each call
     * re-read every Prefs learning store, rebuilt the
     * signals map and re-sorted, under the catalog
     * lock, on every partial publish.
     */
    private fun trimWithReserve(
        items: List<CheckedConfig>,
        cap: Int = MAX_PER_COUNTRY,
    ): Pair<List<CheckedConfig>, List<CheckedConfig>> {
        // RU/CN exits (ExitPolicy) never publish:
        // a lookup revealing RU/CN drops the row here.
        // Pinned configs are exempt from cap/dead-row
        // trimming (audit): a pin that ranks below 20
        // or temporarily fails must not disappear.
        val pinnedIds = try {
            Prefs.pinnedConfigIds().toSet()
        } catch (_: Throwable) {
            emptySet()
        }
        fun isPinned(item: CheckedConfig): Boolean =
            pinnedIds.isNotEmpty() &&
                Prefs.pinIdFor(
                    item.config.dedupeKey,
                ) in pinnedIds
        val pinned = items.filter {
            !it.excludedExit && isPinned(it)
        }.distinctBy { it.config.dedupeKey }
        val pinnedKeys = pinned.map {
            it.config.dedupeKey
        }.toSet()
        val keep = items.filter {
            it.alive && !it.realDelayFailed &&
                !it.excludedExit &&
                it.config.dedupeKey !in pinnedKeys
        }
        if (keep.isEmpty()) return pinned to emptyList()
        val ranked = keep.sortedWith(
            ConfigRanking.comparator(rankingSignals(keep)),
        )
        val perCountry = mutableMapOf<String?, Int>()
        val seenEndpoints = mutableSetOf<String>()
        val kept = pinned.toMutableList()
        val excess = mutableListOf<CheckedConfig>()
        for (item in ranked) {
            val country = item.groupCountryCode
            val count = perCountry[country] ?: 0
            if (count >= cap + RESERVE_PER_COUNTRY) continue
            if (!seenEndpoints.add(
                    "$country|${item.endpointKey}",
                )
            ) {
                continue
            }
            perCountry[country] = count + 1
            if (count < cap) kept += item else excess += item
        }
        return kept to excess
    }

    /** Merge a reserve pool: fresh candidates first,
     *  then the previous pool, deduped by key, kept
     *  rows excluded, capped per country. Caller holds
     *  [lock]. A publish must never WIPE a pool just
     *  because its raw list was already capped — one
     *  detail real-ping failure (raw == catalog, one
     *  row dropped by the cap) used to empty both
     *  reserves, so no country could backfill again
     *  until the next manual refresh. Stale pools are
     *  cleared where a new catalog generation starts
     *  (load / disk restore), not here. */
    private fun mergeReserveLocked(
        fresh: List<CheckedConfig>,
        previous: List<CheckedConfig>,
        keptKeys: Set<String>,
        valid: (CheckedConfig) -> Boolean,
    ): List<CheckedConfig> {
        val perCountry = mutableMapOf<String?, Int>()
        val seen = mutableSetOf<String>()
        return (fresh.asSequence() + previous.asSequence())
            .filter { item ->
            val key = item.config.dedupeKey
            // A row that has since failed its real ping
            // (or turned unsupported/unchecked) must not
            // ride the previous pool back into a refill.
            if (!valid(item) || key in keptKeys ||
                !seen.add(key)
            ) {
                false
            } else {
                val c = item.groupCountryCode
                val n = perCountry[c] ?: 0
                if (n >= RESERVE_PER_COUNTRY) {
                    false
                } else {
                    perCountry[c] = n + 1
                    true
                }
            }
        }.toList()
    }

    /** Caller must hold [lock]. [pipeline] = raw list
     *  is a full pipeline publish (see mutateChecked). */
    private fun applyCheckedLocked(
        rawItems: List<CheckedConfig>,
        pipeline: Boolean = false,
    ) {
        // Every publish lands capped (see trimToCap): the
        // UI, picker, connect pool and disk only ever see
        // the trimmed catalog.
        val (items, rankedExcess) = trimWithReserve(rawItems)
        val keptKeys = items.map {
            it.config.dedupeKey
        }.toSet()
        // Ranked excess of THIS publish (next 20/country)
        // merged over the previous reserve: a full
        // pipeline publish refreshes the pool, a capped
        // publish (record*, country move, one dropped
        // row) only prunes kept keys from it.
        val excess = rankedExcess
        // An empty publish (failed fetch wiping the
        // catalog) clears both pools: stale reserves
        // must never resurrect a catalog on backfill.
        if (rawItems.isEmpty()) {
            reserveItems = emptyList()
            chainReserveItems = emptyList()
        } else if (items.isEmpty()) {
            // All direct rows failed: exactly when
            // chain matters most. Keep/merge the
            // chain reserve instead of wiping it.
            reserveItems = emptyList()
        } else {
            reserveItems = mergeReserveLocked(
                excess, reserveItems, keptKeys,
            ) {
                it.alive && !it.realDelayFailed &&
                    !it.excludedExit
            }
        }
        // One predicate for fresh + previous chain
        // rows: TCP-dead/unresolved direct, OR direct
        // real-delay failed. The second branch is the
        // keep-for-chain rule — applyRealDelayResults
        // publishes the failed row, trim drops it from
        // the direct catalog, and it lands here instead
        // of being deleted. Chain proof (traffic
        // through MASQUE) decides, not direct ping.
        fun isChainReserve(item: CheckedConfig): Boolean =
            item.checked &&
                item.config.isUsable &&
                item.unsupportedReason == null &&
                (!item.alive || item.serverIp == null ||
                    item.realDelayFailed) &&
                !item.excludedExit &&
                !item.groupCountryCode.equals(
                    "IR", ignoreCase = true,
                )
        val chainCandidates = rawItems.filter {
            isChainReserve(it)
        }
        if (rawItems.isNotEmpty()) {
            chainReserveItems = mergeReserveLocked(
                chainCandidates, chainReserveItems, keptKeys,
            ) { isChainReserve(it) }
        }
        checked = items
        // Single-pass counters (was 4 counts over items
        // + 3 counts + filter/group over rawItems, per
        // publish, under lock).
        var resolved = 0
        var country = 0
        var alive = 0
        for (item in items) {
            if (item.serverIp != null) resolved++
            if (item.groupCountryCode != null) country++
            if (item.alive) alive++
        }
        var dead = counters.dead
        var unchecked = counters.unchecked
        var unsupported = counters.unsupported
        var deadReasons = counters.deadReasons
        if (pipeline) {
            dead = 0
            unchecked = 0
            unsupported = 0
            val reasons = mutableMapOf<String, Int>()
            for (item in rawItems) {
                if (!item.checked) unchecked++
                if (!item.config.isUsable) {
                    unsupported++
                } else if (!item.alive && item.checked) {
                    dead++
                    val reason = item.deadReason
                    reasons[reason] = (reasons[reason] ?: 0) + 1
                }
            }
            deadReasons = reasons
        }
        counters = counters.copy(
            total = items.size,
            resolved = resolved,
            country = country,
            unknown = items.size - country,
            alive = alive,
            // Dead excludes deadline-unchecked and
            // unsupported: neither was proven dead.
            // Only a pipeline publish (raw list incl.
            // dead rows) recomputes these; a capped
            // publish would reset them to zero and the
            // picker/diagnostics dead+partial labels
            // would vanish after one recorded ping.
            dead = dead,
            unchecked = unchecked,
            unsupported = unsupported,
            deadReasons = deadReasons,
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
    /** Serializes disk saves: snapshot order must match
     *  write order, or a slow older save (load) landing
     *  after a newer debounced save (recorded ping)
     *  resurrects the older catalog on restart. */
    private val saveLock = Any()

    fun saveToDisk(
        context: Context? = appContext,
        force: Boolean = false,
    ) {
        val ctx = context ?: return
        synchronized(saveLock) {
        try {
            val snap = snapshot()
            // Snapshot is already capped: every publish
            // lands via applyCheckedLocked/trimWithReserve
            // (kept-snapshot restore was capped too).
            // Re-trimming here re-ran ranking + Prefs
            // reads on every debounced save. Chain-kept
            // rows ride along after the direct rows:
            // memory-only chain reserve meant a restart
            // deleted every direct-failed config the
            // real-delay pass had kept for the chain.
            val checkedKeys = snap.checked.map {
                it.config.dedupeKey
            }.toSet()
            val chainItems = snap.chainReserve.filter {
                it.config.dedupeKey !in checkedKeys
            }.distinctBy { it.config.dedupeKey }
            val items = snap.checked + chainItems
            if (items.isEmpty()) return
            // Shrink guard (v0.7.23): a partial publish
            // (deadline-cut load, half-restored list) must
            // never overwrite a much larger saved catalog.
            // Rescaled for the per-country cap: a full
            // capped catalog is a few hundred rows, so only
            // a genuinely small partial (<300) is guarded
            // against a pre-cap 1500-row file; the restore
            // migration rewrites that file trimmed with
            // force=true.
            val existing = java.io.File(ctx.filesDir, DISK_FILE)
            // A COMPLETE load that genuinely shrank
            // (sources died, countries vanished) must
            // persist: guarding it resurrects the old
            // catalog on every restart and the manual
            // refresh never sticks.
            if (!force && !snap.loadComplete &&
                snap.checked.isNotEmpty() &&
                existing.exists()
            ) {
                // Compare DIRECT rows to direct rows:
                // the file now also holds chain-kept
                // rows, and counting them would let a
                // shrunken direct catalog hide behind a
                // large chain reserve (or block a legit
                // save). checkedRows rides in the meta;
                // older files fall back to the row count.
                val existingRows = try {
                    existing.bufferedReader().use { reader ->
                        val metaLine = reader.readLine()
                        val declared = metaLine?.let {
                            org.json.JSONObject(it)
                                .optInt("checkedRows", -1)
                        } ?: -1
                        if (declared >= 0) {
                            declared
                        } else {
                            var rows = 0
                            while (reader.readLine() != null) {
                                rows++
                            }
                            rows
                        }
                    }
                } catch (_: Throwable) {
                    0
                }
                if (existingRows > 100 &&
                    snap.checked.size < 300 &&
                    snap.checked.size * 2 < existingRows
                ) {
                    DiagLog.log(
                        "config catalog disk save shrink-guarded",
                        "new=${snap.checked.size} " +
                            "existing=$existingRows",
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
                // Pipeline counters ride along so a
                // restart shows the same dead/partial
                // labels, not zeros.
                .put("dead", snap.counters.dead)
                .put("unchecked", snap.counters.unchecked)
                .put("unsupported", snap.counters.unsupported)
                .put("checkedRows", snap.checked.size)
                .put("chainRows", chainItems.size)
            val file = java.io.File(ctx.filesDir, DISK_FILE)
            // Unique tmp (v0.7.23): concurrent saves
            // (load + debounced record) never share one.
            val tmp = java.io.File(
                ctx.filesDir,
                DISK_FILE + "." + System.nanoTime() + "-" +
                    Thread.currentThread().id + ".tmp",
            )
            try {
                // Streamed row by row: StringBuilder +
                // toString() + toByteArray() held three
                // copies of the whole catalog per save.
                java.io.FileOutputStream(tmp).use { out ->
                    val writer = out.bufferedWriter()
                    writer.write(meta.toString())
                    writer.newLine()
                    for (item in items) {
                        val row = org.json.JSONObject()
                            .put("link", item.config.link)
                            .put("source", item.config.source)
                            .put("serverIp", item.serverIp ?: org.json.JSONObject.NULL)
                            .put("tcpPingMs", item.tcpPingMs ?: org.json.JSONObject.NULL)
                            .put("tcpPingAtMs", item.tcpPingAtMs)
                            .put("realDelayMs", item.realDelayMs ?: org.json.JSONObject.NULL)
                            .put("realDelayAtMs", item.realDelayAtMs)
                            .put("realDelayFailed", item.realDelayFailed)
                            .put("throughputKbps", item.throughputKbps ?: org.json.JSONObject.NULL)
                            .put("throughputAtMs", item.throughputAtMs)
                            .put("checked", item.checked)
                            .put(
                                "provenExitCountry",
                                item.provenExitCountry
                                    ?: org.json.JSONObject.NULL,
                            )
                            .put(
                                "provenExitAtMs",
                                item.provenExitAtMs,
                            )
                            .put("ipInfo", item.ipInfo?.toJson() ?: org.json.JSONObject.NULL)
                        writer.write(row.toString())
                        writer.newLine()
                    }
                    writer.flush()
                    // Flush to storage before the rename:
                    // a kill/power loss right after a save
                    // must not leave a torn/empty catalog
                    // as the only copy.
                    out.channel.force(true)
                }
                if (!tmp.renameTo(file)) {
                    tmp.copyTo(file, overwrite = true)
                }
            } finally {
                tmp.delete()
            }
            DiagLog.log(
                "config catalog saved to disk",
                "total=${snap.checked.size} " +
                    "alive=${snap.checked.count { it.alive }} " +
                    "grouped=${snap.checked.count { it.groupCountryCode != null }} " +
                    "chainKept=${chainItems.size}",
            )
        } catch (t: Throwable) {
            DiagLog.log("config catalog disk save failed", t.toString())
        }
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
        // Generation at entry: a manual load starting
        // while the disk file parses bumps it, and this
        // restore must then not land its older list (or
        // its loadComplete) over the fresh pipeline.
        val generationAtEntry = currentGeneration()
        return try {
            val file = java.io.File(context.filesDir, DISK_FILE)
            if (!file.exists()) return false
            // Bounded streamed restore: readLines() +
            // filter + drop held three copies of the
            // whole file, with no size/row cap on a
            // corrupt file. Written catalog is the
            // capped direct rows plus chain-kept rows;
            // 3000-row / 8 MB caps cover that and the
            // pre-cap migration file.
            if (file.length() > 8L * 1024 * 1024) return false
            fun parseRow(line: String): CheckedConfig? {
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
                        return null
                    }
                    val source = row.optStringOrEmpty("source")
                        .takeIf {
                            it.isNotEmpty() &&
                                !it.equals("null", true)
                        } ?: "?"
                    val config = V2RayConfigParser.parse(
                        link, source,
                    ) ?: return null
                    val restoredIp = row
                        .optStringOrEmpty("serverIp")
                        .takeIf {
                            it.isNotEmpty() &&
                                IpInfoLookup.isValidIpLiteral(it)
                        }
                    return CheckedConfig(
                        config = config,
                        serverIp = restoredIp,
                        // Absent/null/non-positive = untested,
                        // never a fake 0 ms. A value WITHOUT
                        // its timestamp (legacy cache) is
                        // dropped to untested: cached numbers
                        // of unknown age/metric must not pose
                        // as current measurements.
                        tcpPingMs = if (row.isNull("tcpPingMs") ||
                            row.optLong("tcpPingAtMs") <= 0
                        ) {
                            null
                        } else {
                            row.optLong("tcpPingMs")
                                .takeIf { it > 0 }
                        },
                        tcpPingAtMs = row.optLong("tcpPingAtMs"),
                        realDelayMs = if (row.isNull("realDelayMs") ||
                            row.optLong("realDelayAtMs") <= 0
                        ) {
                            null
                        } else {
                            row.optLong("realDelayMs")
                                .takeIf { it > 0 }
                        },
                        realDelayAtMs = row.optLong("realDelayAtMs"),
                        realDelayFailed =
                            row.optBoolean("realDelayFailed"),
                        // 0 kbps is a real throttled measure;
                        // absent/null/no-timestamp = unmeasured.
                        throughputKbps = if (
                            row.isNull("throughputKbps") ||
                            row.optLong("throughputAtMs") <= 0
                        ) {
                            null
                        } else {
                            row.optLong("throughputKbps")
                                .takeIf { it in 0..200_000 }
                        },
                        throughputAtMs =
                            row.optLong("throughputAtMs"),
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
                        provenExitCountry = row
                            .optStringOrEmpty("provenExitCountry")
                            .uppercase()
                            .takeIf {
                                it.matches(Regex("[A-Z]{2}")) &&
                                    it !in setOf(
                                        "XX", "T1", "ZZ", "EU",
                                        "A1", "A2",
                                    )
                            },
                        provenExitAtMs =
                            row.optLong("provenExitAtMs")
                                .takeIf {
                                    val age =
                                        System.currentTimeMillis() - it
                                    it > 0 &&
                                        age in -86_400_000L..604_800_000L
                                } ?: 0L,
                    )
                } catch (_: Throwable) {
                    return null
                }
            }
            var meta: org.json.JSONObject? = null
            var staleVersion: String? = null
            val items = mutableListOf<CheckedConfig>()
            file.bufferedReader().use { reader ->
                var line = reader.readLine()
                while (line != null && line.isBlank()) {
                    line = reader.readLine()
                }
                if (line == null) return false
                val parsedMeta = org.json.JSONObject(line)
                meta = parsedMeta
                if (parsedMeta.optString("version") !=
                    ConfigSources.CATALOG_VERSION
                ) {
                    staleVersion =
                        parsedMeta.optString("version")
                    return@use
                }
                while (items.size < 3_000) {
                    val rowLine = reader.readLine() ?: break
                    if (rowLine.isBlank() ||
                        rowLine.length > 16_384
                    ) {
                        continue
                    }
                    parseRow(rowLine)?.let { items += it }
                }
            }
            if (staleVersion != null) {
                DiagLog.log(
                    "config catalog disk version stale",
                    "disk=$staleVersion " +
                        "current=${ConfigSources.CATALOG_VERSION}",
                )
                return false
            }
            val metaObj = meta ?: return false
            if (items.isEmpty()) return false
            // Migration (per-country cap): a pre-cap disk
            // catalog (1500 rows, dead included) is trimmed
            // on restore and rewritten below, so storage
            // shrinks on upgrade without a refresh.
            val trimmedItems = trimToCap(items)
            // Chain-only file (direct collapsed to
            // zero): still restore — applyChecked
            // rebuilds the chain reserve from the raw
            // rows; returning false lost it on restart.
            if (trimmedItems.isEmpty() && items.isEmpty()) {
                return false
            }
            val restoredFailures = mutableMapOf<String, String>()
            metaObj.optJSONObject("sourceFailures")?.let { obj ->
                val keys = obj.keys()
                while (keys.hasNext()) {
                    val k = keys.next()
                    restoredFailures[k] =
                        obj.optStringOrEmpty(k)
                }
            }
            val restoredSavedAt = metaObj.optLong("savedAtMs")
                .takeIf {
                    it > 0 &&
                        it <= System.currentTimeMillis() + 60_000
                } ?: 0L
            val applied = synchronized(lock) {
                if (checked.isNotEmpty() ||
                    generationAtEntry != loadGeneration
                ) {
                    // A load/catalog landed while parsing:
                    // it wins, the disk list is older.
                    false
                } else {
                // Restored catalog starts a fresh pool:
                // reserves of a wiped in-memory catalog
                // must not backfill over disk rows.
                reserveItems = emptyList()
                chainReserveItems = emptyList()
                counters = counters.copy(
                    fetchedLines = metaObj.optInt("fetchedLines"),
                    parsed = metaObj.optInt("parsed"),
                    fromCache = true,
                    cacheVersion = ConfigSources.CATALOG_VERSION,
                    truncated = metaObj.optBoolean("truncated"),
                    sourceFailures = restoredFailures,
                    savedAtMs = restoredSavedAt,
                    dead = metaObj.optInt("dead"),
                    unchecked = metaObj.optInt("unchecked"),
                    unsupported = metaObj.optInt("unsupported"),
                )
                // Raw rows, not trimmed: applyChecked
                // trims the direct catalog itself and
                // rebuilds the chain reserve from the
                // direct-failed/dead rows in the file.
                // Passing trimmedItems here deleted
                // every chain-kept config on restart.
                applyCheckedLocked(items)
                loaded = true
                // Incomplete stays incomplete across a
                // restart (v0.7.23): persisted complete
                // flag + no unchecked + no truncation +
                // tolerable source failures, all required.
                // Size floor rescaled for the per-country
                // cap (a full capped catalog is a few
                // hundred rows, never 1000).
                // Trimmed list decides: unchecked DEAD
                // rows a pre-cap file held (dropped by
                // the cap) must not pin the restored
                // catalog incomplete forever.
                loadComplete = trimmedItems.isNotEmpty() &&
                    metaObj.optBoolean("complete") &&
                    trimmedItems.none { !it.checked } &&
                    !metaObj.optBoolean("truncated") &&
                    (restoredFailures.isEmpty() ||
                        (restoredFailures.size <= 2 &&
                            trimmedItems.size >= 200))
                true
                }
            }
            if (!applied) return checked.isNotEmpty()
            val restoredSnap = snapshot()
            DiagLog.log(
                "config catalog disk restore",
                "total=${trimmedItems.size} " +
                    "alive=${trimmedItems.count { it.alive }} " +
                    "grouped=${trimmedItems.count { it.groupCountryCode != null }} " +
                    "unknown=${trimmedItems.count { it.groupCountryCode == null }} " +
                    "chainKept=${restoredSnap.chainReserve.size} " +
                    "trimmedFrom=${items.size} no fetch",
            )
            // Rewrite storage trimmed immediately when the
            // migration actually dropped rows (force: the
            // shrink guard must not keep the 1500-row file).
            // Direct + chain-kept is the stored shape now,
            // so compare against that, not direct alone —
            // otherwise every restart rewrites the file.
            if (restoredSnap.checked.size +
                restoredSnap.chainReserve.size != items.size
            ) {
                saveToDisk(context, force = true)
            }
            try {
                Prefs.noteEndpointsSeen(
                    trimmedItems.flatMap { it.reputationKeys },
                )
            } catch (_: Throwable) {
            }
            publish()
            // v0.7.28: restore is zero-network —
            // no country retry on process restart
            // (manual-refresh-only contract).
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
        // Disk restore runs inside the IO job below,
        // never synchronously here: load() is called on
        // the main thread (tab entry, country picker)
        // and parsing the saved catalog there froze the
        // first frame. The loading flag still flips
        // synchronously, so callers render "loading",
        // and the restore publish re-renders the list.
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
        if (forceFetch) {
            // Manual refresh re-arms automatic real-delay
            // (v1.0.21, Farham: "refresh, auto real-delay
            // did not run"): the once-per-process done
            // flag from the first appearance blocked the
            // pass on the refreshed unmeasured rows.
            // Fresh successes still skip via skipFresh;
            // failed verdicts never block the pass.
            firstRealPingDone = false
            firstRealPingPending = true
            firstRealPingAttempts = 0
            firstRealPingBlockedRetries = 0
            firstRealPingRetryAtMs = 0L
            firstRealPingForceFailed = true
            DiagLog.log(
                "config refresh re-arms auto real delay", "",
            )
        }
        publish()
        loadJob = scope.launch {
            try {
                val result = withContext(Dispatchers.IO) {
                    if (!forceFetch && checked.isEmpty() &&
                        restoreFromDisk(app)
                    ) {
                        checked
                    } else {
                        loadBlocking(app, forceFetch)
                    }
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
                if (checked.isNotEmpty()) {
                    maybeFirstRealPing(app)
                }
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
        // Connect-path stale refresh: a fetch that comes
        // back empty (sources filtered/down) must not wipe
        // the stale-but-maybe-working catalog the connect
        // still has to fall back on.
        keepExistingOnEmpty: Boolean = false,
        // Connect-fast pipeline (v0.7.58 field log: a
        // stale-catalog connect burned 4 proof fails, then
        // a ~53 s FULL refresh — fetch mirror chains +
        // check + country + risk fill for the whole capped
        // catalog — then more fails, 110 s total). A
        // connect refresh only needs a fresh, checked,
        // country-grouped pool for the picked country:
        // stage budgets below cap fetch/country/risk, the
        // target country's rows check first, and risk fill
        // is short + target-first. Manual refresh keeps
        // the full pipeline. Caps (min5/max20, RU/CN
        // exclusion, verified-country pinning) are
        // unchanged — a stage cut is honest truncation
        // (loadComplete stays false), never a rule change.
        connectFast: Boolean = false,
        targetCountry: String? = null,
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
                allowFetch, keepExistingOnEmpty,
                connectFast, targetCountry,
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
        keepExistingOnEmpty: Boolean = false,
        connectFast: Boolean = false,
        targetCountry: String? = null,
    ): List<CheckedConfig> {
        val pipelineStartedAt = System.currentTimeMillis()
        appContext = context.applicationContext
        // Reuse/restore BEFORE claiming a generation:
        // claiming first cleared loadComplete and bumped
        // the generation even when this call only read
        // the existing catalog — one diagnostics run
        // permanently marked a complete catalog
        // incomplete (SKIP forever, manual-refresh-only
        // meant nothing ever set it back) and dropped
        // in-flight ping publishes as "stale".
        if (!forceFetch && checked.isNotEmpty()) {
            DiagLog.log(
                "config catalog reuse, no fetch",
                "checked=${checked.size} " +
                    "complete=$loadComplete",
            )
            return checked
        }
        if (!forceFetch && restoreFromDisk(context)) {
            return checked
        }
        if (!allowFetch) {
            // Diagnostics (v0.7.23): memory/disk only.
            // No catalog anywhere = empty (caller
            // reports SKIP); never a source recheck.
            DiagLog.log(
                "config catalog no fetch, empty",
                "diagnostics reuse only",
            )
            return emptyList()
        }
        // Snapshot for keepExistingOnEmpty BEFORE the
        // generation claim clears loadComplete and the
        // pipeline clears the reserve pools: an empty
        // connect-refresh restores exactly this state.
        val keptSnapshot = if (keepExistingOnEmpty) {
            snapshot()
        } else {
            null
        }
        val keptLoaded = loaded
        val keptLoadComplete = loadComplete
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
            // New catalog generation (past the restore /
            // no-fetch early returns, which keep the
            // current catalog): reserve pools are rebuilt
            // from this pipeline's publishes; last
            // refresh's excess must not resurrect as
            // backfill over a fresh list.
            synchronized(lock) {
                // Snapshot for carryMeasured BEFORE
                // clearing: chain-kept rows are not in
                // the old direct list, so clearing first
                // resurrected them as untested direct.
                prevKnownForCarry =
                    reserveItems + chainReserveItems
                reserveItems = emptyList()
                chainReserveItems = emptyList()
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
                // Connect-fast fetch cap: sources race in
                // parallel and most land in the first
                // seconds; a slow mirror chain must not
                // hold the connect for the full 45 s global
                // fetch deadline. Whatever arrived is used
                // (truncated stays honest); the check stage
                // keeps the rest of the refresh budget.
                ConfigSources.fetch(
                    context,
                    if (connectFast) {
                        minOf(
                            deadlineMs,
                            System.currentTimeMillis() + 15_000,
                        )
                    } else {
                        deadlineMs
                    },
                )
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
                if (fresh.configs.isEmpty() &&
                    keptSnapshot != null &&
                    keptSnapshot.checked.isNotEmpty()
                ) {
                    // Connect-refresh came back empty:
                    // restore the pre-refresh catalog
                    // whole (list, counters, reserves,
                    // completeness) — the stale pool is
                    // still the connect's fallback, and
                    // its old savedAt keeps it honestly
                    // stale for the next attempt.
                    counters = keptSnapshot.counters
                    checked = keptSnapshot.checked
                    reserveItems = keptSnapshot.reserve
                    chainReserveItems =
                        keptSnapshot.chainReserve
                    loaded = keptLoaded
                    loadComplete = keptLoadComplete
                } else if (fresh.configs.isEmpty()) {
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
                    applyCheckedLocked(
                        emptyList(), pipeline = true,
                    )
                }
            }
            if (fresh.configs.isEmpty()) {
                DiagLog.log("config counters", counters.logLine())
                if (keptSnapshot != null &&
                    keptSnapshot.checked.isNotEmpty()
                ) {
                    DiagLog.log(
                        "config catalog refresh empty, kept existing",
                        "kept=${keptSnapshot.checked.size} " +
                            "ageMs=${catalogAgeMs()}",
                    )
                    publish()
                    return keptSnapshot.checked
                }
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
            // Connect-fast + pinned country: check only
            // the target-relevant SUBSET, target first.
            // Re-checking the whole ~1500-row world
            // catalog inside a 32 s connect refresh is
            // what deadline-cut 651 rows unchecked and
            // shrank the catalog to 161 (v0.7.63 log):
            // fetch ate ~15 s, resolve+TCP for every
            // country ate the rest, and the pinned pool
            // was no fresher than the kept one. Bands:
            // kept rows already grouped/pinned to the
            // target (proven exit included), target-hint
            // rows, no-hint rows (true target rows hide
            // here; capped), then a few per other hint
            // country. Everything not checked is carried
            // from the kept snapshot below, so the
            // catalog never shrinks; the subset cut is
            // honest truncation (loadComplete stays
            // false, manual refresh still checks all).
            val orderedConfigs = if (connectFast &&
                targetCountry != null
            ) {
                val keptByKey = (
                    (keptSnapshot?.checked ?: emptyList()) +
                        (keptSnapshot?.reserve ?: emptyList())
                    ).associateBy { it.config.dedupeKey }
                fun band(config: V2RayConfig): Int {
                    val kept = keptByKey[config.dedupeKey]
                    if (kept != null &&
                        (kept.matchesPinnedCountry(
                            targetCountry,
                        ) || kept.groupCountryCode.equals(
                            targetCountry, ignoreCase = true,
                        ))
                    ) {
                        return 0
                    }
                    val hint = ConfigSources.hintCountry(
                        config.name,
                    )
                    return when {
                        hint.equals(
                            targetCountry, ignoreCase = true,
                        ) -> 1
                        hint == null -> 2
                        else -> 3
                    }
                }
                val sorted = fresh.configs.sortedBy { band(it) }
                val selected = mutableListOf<V2RayConfig>()
                var noHintTaken = 0
                val perOtherHint = mutableMapOf<String, Int>()
                for (config in sorted) {
                    if (selected.size >= 600) break
                    when (band(config)) {
                        0, 1 -> selected += config
                        2 -> if (noHintTaken < 350) {
                            selected += config
                            noHintTaken++
                        }
                        else -> {
                            val hint = ConfigSources
                                .hintCountry(config.name)
                                ?: "?"
                            val n = perOtherHint[hint] ?: 0
                            if (n < 8) {
                                selected += config
                                perOtherHint[hint] = n + 1
                            }
                        }
                    }
                }
                if (selected.size < fresh.configs.size) {
                    truncated = true
                    DiagLog.log(
                        "config catalog connect check subset",
                        "target=$targetCountry " +
                            "checking=${selected.size} " +
                            "of=${fresh.configs.size}",
                    )
                }
                selected
            } else {
                fresh.configs
            }
            var current: List<CheckedConfig> =
                ConfigChecker.checkAll(
                    orderedConfigs,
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
                            pipeline = true,
                        ) { oldList ->
                            val known = oldList.associateBy {
                                it.config.dedupeKey
                            }
                            val partialKeys = partial.map {
                                it.config.dedupeKey
                            }.toSet()
                            // Connect refresh partials must
                            // not wipe the kept catalog
                            // (other countries / reserve
                            // backfill) while the subset
                            // checks: kept rows ride along
                            // until a fresh row replaces
                            // them by dedupeKey.
                            val carriedKept = (
                                (keptSnapshot?.checked
                                    ?: emptyList()) +
                                    (keptSnapshot?.reserve
                                        ?: emptyList())
                                ).filter {
                                    it.config.dedupeKey !in
                                        partialKeys
                                }
                            partial.map { item ->
                                // Delay/throughput/IP info
                                // carried with ORIGINAL
                                // timestamps: age stays
                                // visible, never refreshed
                                // by a list reload.
                                carryMeasured(
                                    item,
                                    known[item.config.dedupeKey],
                                )
                            } + carriedKept
                        }
                    },
                )
            checkFinished.set(true)
            // Truncated connect refresh must not SHRINK
            // the catalog (v0.7.62 log: deadline-cut check
            // left 794 unchecked, catalog fell 261 -> 162
            // and the shrink was saved to disk, thinning
            // every country incl. the pinned one). Merge
            // kept rows the pipeline never reached back
            // in; fresh rows win by dedupeKey, and the
            // 24 h proof-failed memory still guards the
            // connect pool. Manual refresh (no kept
            // snapshot) keeps full-replace semantics.
            if (keptSnapshot != null &&
                keptSnapshot.checked.isNotEmpty() &&
                (current.any { !it.checked } ||
                    orderedConfigs.size < fresh.configs.size)
            ) {
                // A fresh UNCHECKED row must not supersede
                // the kept checked row for the same config:
                // the old merge keyed carried rows against
                // ALL fresh keys including unchecked ones,
                // so every overlapping kept row was dropped
                // and its unchecked twin was then trimmed
                // as not-alive — the merge carried almost
                // nothing and the catalog shrank anyway
                // (651 unchecked, shrink-guarded disk save,
                // v0.7.63 log). Unchecked = untested, the
                // kept verdict stands. Checked fresh rows
                // (alive or dead) still win.
                val keptByKey = keptSnapshot.checked
                    .associateBy { it.config.dedupeKey }
                var replacedUnchecked = 0
                val mergedFresh = current.map { item ->
                    if (!item.checked) {
                        keptByKey[item.config.dedupeKey]
                            ?.also { replacedUnchecked++ }
                            ?: item
                    } else {
                        item
                    }
                }
                val freshKeys = mergedFresh
                    .map { it.config.dedupeKey }.toSet()
                val carried = keptSnapshot.checked.filter {
                    it.config.dedupeKey !in freshKeys
                }
                // Reserve survives the refresh too, or
                // backfill/proof waves lose their pool
                // every connect refresh.
                val carriedReserve = keptSnapshot.reserve
                    .filter {
                        it.config.dedupeKey !in freshKeys &&
                            carried.none { row ->
                                row.config.dedupeKey ==
                                    it.config.dedupeKey
                            }
                    }
                DiagLog.log(
                    "config catalog truncated refresh kept-merge",
                    "fresh=${current.size} " +
                        "carried=${carried.size} " +
                        "carriedReserve=${carriedReserve.size} " +
                        "replacedUnchecked=$replacedUnchecked " +
                        "kept=${keptSnapshot.checked.size}",
                )
                current = mergedFresh + carried + carriedReserve
            }
            updateChecked(current, generation)
            if (current.any { !it.checked }) truncated = true
            synchronized(lock) {
                counters = counters.copy(truncated = truncated)
            }
            // Country lookup for alive rows only: dead /
            // real-ping-failed rows are dropped by the cap
            // and never need a group.
            val ips = current
                .filter { it.alive && !it.realDelayFailed }
                .mapNotNull { it.serverIp }
                .distinct()
            if (ips.isNotEmpty()) {
                // Connect-fast: offline DB-IP + cache hits
                // are instant and cover most rows; only the
                // per-IP HTTPS provider fallbacks are slow,
                // so they get a short slice and the rest
                // stays honestly unknown (background country
                // retry + manual refresh fill it later).
                val batch = IpInfoLookup.batchLookup(
                    context, ips,
                    deadlineMs = if (connectFast) {
                        minOf(
                            deadlineMs,
                            System.currentTimeMillis() + 8_000,
                        )
                    } else {
                        deadlineMs
                    },
                ) { partialInfos ->
                    val merged = mergeIpInfos(current, partialInfos)
                    if (merged !== current) {
                        current = merged
                        updateChecked(current, generation)
                    }
                }
                if (batch.truncated) truncated = true
                synchronized(lock) {
                    counters = counters.copy(
                        truncated = truncated,
                    )
                }
                val merged = mergeIpInfos(current, batch.infos)
                if (merged !== current) {
                    current = merged
                    updateChecked(current, generation)
                }
            }
            // Cleanliness % for the kept catalog (Farham:
            // ipin-style percent + risk on every config):
            // fill risk for the capped rows only, during
            // this load/refresh — never per row render.
            // Cached per IP for 7 days and persisted with
            // the catalog below, so restarts and re-renders
            // are zero-network. Budget-capped so the fill
            // cannot eat the whole load deadline.
            // Connect-fast risk fill: this stage alone
            // could eat most of a connect refresh (one
            // ipwho call per capped IP, 16-wide, up to
            // 90 s) for a cosmetic badge. Cap it at 6 s
            // and put the picked country's rows first so
            // their IP-health lands; the rest keeps its
            // cached percent or honest unknown until a
            // manual refresh. Ranking/connect never wait
            // on risk.
            val keptTrimmed = trimToCap(current)
            val keptInfos = (
                if (connectFast && targetCountry != null) {
                    keptTrimmed.sortedBy { item ->
                        if (item.groupCountryCode.equals(
                                targetCountry,
                                ignoreCase = true,
                            )
                        ) {
                            0
                        } else {
                            1
                        }
                    }
                } else {
                    keptTrimmed
                }
                ).mapNotNull { item ->
                    item.serverIp?.let { it to item.ipInfo }
                }.toMap()
            if (keptInfos.isNotEmpty()) {
                val filled = IpInfoLookup.fillRiskBatch(
                    context, keptInfos,
                    deadlineMs = minOf(
                        deadlineMs,
                        System.currentTimeMillis() +
                            if (connectFast) 6_000 else 8_000,
                    ),
                ) { partialInfos ->
                    val merged = mergeIpInfos(current, partialInfos)
                    if (merged !== current) {
                        current = merged
                        updateChecked(current, generation)
                    }
                }
                if (filled.isNotEmpty()) {
                    val merged = mergeIpInfos(current, filled)
                    if (merged !== current) {
                        current = merged
                        updateChecked(current, generation)
                    }
                }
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
            // Callers get the capped catalog, same as the
            // published/stored one (the local pipeline list
            // still holds dead/excess rows at this point).
            val trimmed = trimToCap(current)
            // First-seen memory: endpoints appearing in a
            // later refresh are "fresh" for rotation.
            try {
                Prefs.noteEndpointsSeen(
                    trimmed.flatMap { it.reputationKeys },
                )
            } catch (_: Throwable) {
            }
            DiagLog.log(
                "config catalog capped",
                "kept=${trimmed.size} from=${current.size} " +
                    "maxPerCountry=$MAX_PER_COUNTRY " +
                    "connectFast=$connectFast " +
                    "pipelineMs=" +
                    "${System.currentTimeMillis() - pipelineStartedAt}",
            )
            saveToDisk(context)
            if (complete) {
                // Inbox: catalog collapse/refill only
                // (a normal refresh is not inbox-worthy
                // and would spam it). Collapse = healthy
                // pool (>= DIRECT_FLOOR alive) fell below
                // the floor; refill = back above it.
                // Day-keyed dedupe, previous count
                // persisted across restarts.
                try {
                    val aliveNow = trimmed.count { it.alive }
                    val alivePrev = Prefs.inboxCatalogAlive
                    val day =
                        System.currentTimeMillis() / 86_400_000L
                    if (alivePrev >= DIRECT_FLOOR &&
                        aliveNow < DIRECT_FLOOR
                    ) {
                        Prefs.inboxAdd(
                            "configs-collapse:$day",
                            context.getString(
                                R.string
                                    .inbox_configs_collapsed_title,
                            ),
                            context.getString(
                                R.string
                                    .inbox_configs_collapsed_body,
                                aliveNow,
                            ),
                        )
                    } else if (alivePrev in 0 until DIRECT_FLOOR &&
                        aliveNow >= DIRECT_FLOOR
                    ) {
                        Prefs.inboxAdd(
                            "configs-refill:$day",
                            context.getString(
                                R.string
                                    .inbox_configs_refilled_title,
                            ),
                            context.getString(
                                R.string
                                    .inbox_configs_refilled_body,
                                aliveNow,
                            ),
                        )
                    }
                    Prefs.inboxCatalogAlive = aliveNow
                } catch (_: Throwable) {
                }
                app.wallweb.vpn.Notifications.alert(
                    context, "configs",
                    context.getString(R.string.app_name),
                    context.getString(
                        R.string.notif_configs_refreshed,
                        trimmed.count { it.alive },
                        trimmed.mapNotNull {
                            it.groupCountryCode
                        }.distinct().size,
                    ),
                )
            }
            if (trimmed.any { it.countryCode == null }) {
                scheduleCountryRetry(context, generation)
            }
            return trimmed
        } finally {
            // Owner-guarded (v0.7.6): only this
            // generation's claim clears the flag.
            clearLoading(loadingToken)
            publish()
            // Direct loadBlocking callers (connect /
            // diagnostics) have no load() finally to
            // revive a pending first real-delay pass.
            if (checked.isNotEmpty()) {
                maybeFirstRealPing(context.applicationContext)
            }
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
                    // Background grouping yields to
                    // screen-off / battery-thermal QoS:
                    // re-resolve + batch lookup is radio
                    // work nobody watches. Skip this
                    // round; a later load/refresh or
                    // the next round retries grouping.
                    if (NetworkIdentity
                            .screenOff(app) ||
                        ((Prefs.batteryAware ||
                            Prefs.batteryProfile) &&
                            NetworkIdentity
                                .qosConstrained(app))
                    ) {
                        DiagLog.log(
                            "config country retry skipped",
                            "screen-off or QoS constrained",
                        )
                        continue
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
                        // Country-only delta must not wipe
                        // an exact risk score (audit).
                        ipInfo = info?.let {
                            IpInfoLookup.preserveExactRisk(
                                item.ipInfo, it,
                            )
                        } ?: item.ipInfo,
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
                NetworkIdentity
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

    /**
     * Force-refresh the catalog for an explicit connect
     * whose pool is stale or just proof-failed end to
     * end (see [isStaleForConnect]). Blocking, IO.
     * Unlike the manual Refresh button this keeps the
     * host->IP / ipinfo caches (connect budget + data:
     * the fresh list and its TCP recheck are what
     * matter, country/risk for known hosts is reused)
     * and never wipes the existing catalog on an empty
     * fetch. An already-running load is waited for
     * instead of stacking a second pipeline behind it.
     * Returns true when a non-empty catalog is present
     * afterwards (fresh, or the kept stale fallback).
     */
    fun refreshForConnectBlocking(
        context: Context,
        deadlineMs: Long,
        reason: String,
        targetCountry: String? = null,
    ): Boolean {
        appContext = context.applicationContext
        DiagLog.log(
            "config catalog connect refresh",
            "reason=$reason ageMs=${catalogAgeMs()} " +
                "fromCache=${counters.fromCache} " +
                "savedAtMs=${counters.savedAtMs} " +
                "total=${checked.size} " +
                "budgetMs=${deadlineMs - System.currentTimeMillis()}",
        )
        if (loading) {
            while (loading &&
                System.currentTimeMillis() < deadlineMs
            ) {
                try {
                    Thread.sleep(150)
                } catch (_: InterruptedException) {
                    break
                }
            }
            DiagLog.log(
                "config catalog connect refresh waited load",
                "total=${checked.size} " +
                    "complete=$loadComplete ageMs=${catalogAgeMs()}",
            )
            return checked.isNotEmpty()
        }
        val result = loadBlocking(
            context, forceFetch = true,
            deadlineMs = deadlineMs,
            clearCaches = false,
            keepExistingOnEmpty = true,
            connectFast = true,
            targetCountry = targetCountry,
        )
        DiagLog.log(
            "config catalog connect refresh done",
            "reason=$reason total=${result.size} " +
                "complete=$loadComplete " +
                "fromCache=${counters.fromCache} " +
                "ageMs=${catalogAgeMs()}",
        )
        return result.isNotEmpty()
    }

    @Volatile private var lastRadarMs: Long = 0L

    /**
     * First time the grouped configs appear, take a
     * real delay for them automatically (Farham
     * 2026-12-13) — TCP numbers alone are not ping.
     * Once per process; later refreshes stay manual.
     */
    @Volatile private var lastCollapseRefillMs: Long = 0L

    /**
     * Collapsed direct catalog (v1.0.21): refill from
     * sources instead of sitting at a handful of rows.
     * Bounded to once an hour; chain-held rows stay
     * visible meanwhile, so this never loops or nags.
     */
    fun maybeRefillCollapsed(context: Context): Boolean {
        if (loading || pinging || !directCollapsed()) {
            return false
        }
        // Manual-refresh contract + battery (1.1): a
        // collapsed refill is a force fetch, so it never
        // runs screen-off or QoS-constrained, and its
        // hourly bound persists across process death.
        if (NetworkIdentity.screenOff(context) ||
            NetworkIdentity.qosConstrained(context)
        ) {
            return false
        }
        val now = System.currentTimeMillis()
        val persisted = try {
            Prefs.collapseRefillLastMs
        } catch (_: Throwable) {
            0L
        }
        if (now - maxOf(lastCollapseRefillMs, persisted) <
            3_600_000L
        ) {
            return false
        }
        DiagLog.log(
            "config catalog collapsed refill",
            "direct=${checked.count { it.alive }} " +
                "chainHeld=${chainReserveItems.size}",
        )
        val started = load(context, forceFetch = true)
        if (started) {
            lastCollapseRefillMs = now
            try {
                Prefs.collapseRefillLastMs = now
            } catch (_: Throwable) {
            }
        }
        return started
    }

    fun requestFirstRealPing(context: Context) {
        maybeRefillCollapsed(context)
        if (firstRealPingDone) return
        val app = context.applicationContext
        appContext = app
        firstRealPingPending = true
        // A fresh Configs appearance revives an
        // exhausted/incomplete pass immediately.
        firstRealPingRetryAtMs = 0L
        firstRealPingAttempts = 0
        firstRealPingBlockedRetries = 0
        synchronized(lock) {
            firstRealPingRetryJob?.cancel()
            firstRealPingRetryJob = null
        }
        maybeFirstRealPing(app)
    }

    private fun scheduleFirstRealPingRetry(
        app: Context,
        delayMs: Long,
    ) {
        synchronized(lock) {
            if (firstRealPingDone) return
            // Replace, never keep an older shorter
            // retry: it would fire before retryAt,
            // return, and strand the incomplete pass.
            firstRealPingRetryJob?.cancel()
            firstRealPingRetryJob = scope.launch {
                delay(delayMs)
                synchronized(lock) {
                    firstRealPingRetryJob = null
                }
                maybeFirstRealPing(app)
            }
        }
    }

    private fun maybeFirstRealPing(app: Context) {
        if (!firstRealPingPending || firstRealPingDone) {
            return
        }
        if (System.currentTimeMillis() <
            firstRealPingRetryAtMs
        ) {
            return
        }
        val anyAlive = checked.any {
            it.alive && !it.excludedExit &&
                !it.groupCountryCode.equals(
                    "IR", ignoreCase = true,
                )
        }
        if (loading || pinging || checked.isEmpty() ||
            !anyAlive
        ) {
            // Pending used to die here when the blocker
            // was radar/manual ping or a direct load:
            // nothing called back after that job ended,
            // so rows stayed on TCP labels. Completion
            // hooks revive it; this bounded retry also
            // covers job-flag races. No network here.
            if (firstRealPingBlockedRetries < 100) {
                firstRealPingBlockedRetries++
                scheduleFirstRealPingRetry(app, 3_000L)
            }
            return
        }
        // Screen-off: do not start (and do not stamp
        // the 2 h entry cooldown for) a pass whose
        // chunks the screen gate would all skip —
        // that burned the cooldown unmeasured and
        // left stale rows on TCP until it expired.
        // Bounded 60 s retry covers wake-into-tab;
        // after that the next entry revives it.
        if (NetworkIdentity.screenOff(app)) {
            if (firstRealPingBlockedRetries < 10) {
                firstRealPingBlockedRetries++
                scheduleFirstRealPingRetry(app, 60_000L)
            }
            return
        }
        firstRealPingBlockedRetries = 0
        // Entry cooldown (code 127): one automatic pass
        // per 2 h across processes. A budget-cut or
        // mass-failure tail stays cached/TCP on entry
        // instead of re-probing every app open; manual
        // refresh (forceFailed) and the manual button
        // remain explicit and bypass this.
        if (!firstRealPingForceFailed) {
            val lastAuto = try {
                Prefs.autoRealDelayLastMs
            } catch (_: Throwable) {
                0L
            }
            val age = System.currentTimeMillis() - lastAuto
            if (lastAuto > 0 && age in -60_000L until
                CheckedConfig.FAILED_FRESH_MS
            ) {
                firstRealPingDone = true
                firstRealPingPending = false
                DiagLog.log(
                    "config first real delay cached",
                    "auto cooldown ageMs=$age, no pass",
                )
                return
            }
        }
        // Cached entry is instant: fresh successes (6 h)
        // and fresh failures (2 h) already on screen are
        // the result; no pass, no spinner, every entry.
        val staleCount = checked.count {
            it.alive && !it.excludedExit &&
                it.groupCountryCode != null &&
                !it.groupCountryCode.equals(
                    "IR", ignoreCase = true,
                ) && it.needsAutoRealDelay(
                    forceFailed = firstRealPingForceFailed,
                )
        }
        if (staleCount == 0) {
            firstRealPingDone = true
            firstRealPingPending = false
            firstRealPingForceFailed = false
            DiagLog.log(
                "config first real delay cached",
                "all grouped rows fresh, no pass",
            )
            return
        }
        // First grouped appearance auto-measures, but
        // not while QoS-constrained (low battery/thermal,
        // 1.1): retry bounded like screen-off instead of
        // burning radio + the 2 h cooldown unmeasured.
        if (NetworkIdentity.qosConstrained(app)) {
            if (firstRealPingBlockedRetries < 10) {
                firstRealPingBlockedRetries++
                scheduleFirstRealPingRetry(app, 60_000L)
            }
            return
        }
        firstRealPingPending = false
        DiagLog.log(
            "config first real delay auto",
            "grouped=${checked.count { it.groupCountryCode != null }} " +
                "alive=${checked.count { it.alive }}",
        )
        val started = realPingAll(
            app, skipFresh = true,
            forceFailed = firstRealPingForceFailed,
            // Bounded auto pass (was up to 240 s + retries):
            // best rows first, tail stays cached/TCP and
            // is picked up next entry/refresh, not now.
            budgetMs = 60_000L,
            onMeasured = { measured, budgetHit ->
                // Done only when no grouped alive row is
                // left unmeasured (endpoint dupes are
                // omitted per pass and keep TCP labels
                // until their own pass measures them).
                // measured==0 with remaining==0 is done
                // too: radar/manual already measured
                // every row, so there was nothing to do.
                val remaining = checked.count {
                    it.alive && !it.excludedExit &&
                        it.groupCountryCode != null &&
                        !it.groupCountryCode.equals(
                            "IR", ignoreCase = true,
                        ) && it.needsAutoRealDelay(
                            forceFailed =
                                firstRealPingForceFailed,
                        )
                }
                if (remaining == 0 || budgetHit) {
                    // Budget hit: stop for this process.
                    // Retrying in 15 s x4 made one entry
                    // burn minutes; cached rows show now,
                    // stale tail retests next entry.
                    firstRealPingDone = true
                    firstRealPingPending = false
                    firstRealPingAttempts = 0
                    firstRealPingForceFailed = false
                    DiagLog.log(
                        "config first real delay done",
                        "measured=$measured " +
                            "remaining=$remaining " +
                            "budgetHit=$budgetHit",
                    )
                } else {
                    // Screen-off/deadline/omitted rows:
                    // retry bounded instead of leaving
                    // the request pending with no caller.
                    firstRealPingPending = true
                    firstRealPingAttempts++
                    firstRealPingRetryAtMs =
                        System.currentTimeMillis() + 15_000L
                    DiagLog.log(
                        "config first real delay incomplete",
                        "measured=$measured " +
                            "remaining=$remaining " +
                            "attempt=$firstRealPingAttempts",
                    )
                    if (firstRealPingAttempts <= 4) {
                        scheduleFirstRealPingRetry(
                            app, 15_000L,
                        )
                    }
                }
            },
        )
        if (started) {
            // Stamp the 2 h cooldown only once a pass
            // really started (1.1): stamping before a
            // !started race burned it with nothing
            // measured and blocked the retry.
            try {
                Prefs.autoRealDelayLastMs =
                    System.currentTimeMillis()
            } catch (_: Throwable) {
            }
        } else {
            firstRealPingPending = true
            if (firstRealPingBlockedRetries < 100) {
                firstRealPingBlockedRetries++
                scheduleFirstRealPingRetry(app, 3_000L)
            }
        }
    }

    /**
     * Cyber Radar, bounded (v1.0.7, Narcic lesson):
     * while the app is open on Home and disconnected,
     * keep the head of the catalog warm with ONE
     * parallel real-delay batch of at most 16 configs,
     * at most once per 10 minutes, 20 s deadline.
     * Never a background loop: Home calls this on
     * resume only, so screen-off/app-closed = no
     * probes, no data/battery burn. Connect then
     * starts from fresh proven rows, not from zero.
     */
    fun radarWarm(context: Context): Boolean {
        // Battery profile (v1.0.12): no radar probing.
        // Thermal/battery QoS (v1.0.21): hot or low
        // battery also skips radar.
        if (Prefs.batteryProfile) return false
        if (NetworkIdentity
                .screenOff(context)
        ) {
            return false
        }
        if (NetworkIdentity
                .qosConstrained(context)
        ) {
            return false
        }
        val now = System.currentTimeMillis()
        synchronized(lock) {
            // Persisted cap too (audit 125): a cold
            // start used to re-radar at once, so
            // repeated process deaths could probe
            // 16 configs far oftener than 10 min.
            // Future stamp (clock moved) never blocks.
            val persisted = try {
                Prefs.radarLastMs
            } catch (_: Throwable) {
                0L
            }
            if (pingJob?.isActive == true ||
                loadJob?.isActive == true ||
                now - lastRadarMs in 0 until 600_000L ||
                now - persisted in 0 until 600_000L
            ) {
                return false
            }
            // Stale/untested only (code 127): radar used
            // to take the freshest successes first and
            // re-probe them on every Home entry, which
            // read as "real delay on every app open"
            // despite the entry cache.
            val head = checked.filter {
                it.alive && !it.excludedExit &&
                    it.needsAutoRealDelay(now) &&
                    !it.groupCountryCode.equals(
                        "IR", ignoreCase = true,
                    ) &&
                    !it.groupCountryCode.equals(
                        "RU", ignoreCase = true,
                    ) &&
                    !it.groupCountryCode.equals(
                        "CN", ignoreCase = true,
                    )
            }.sortedBy {
                it.tcpPingMs ?: Long.MAX_VALUE
            }.take(16)
            if (head.isEmpty()) return false
            lastRadarMs = now
            try {
                Prefs.radarLastMs = now
            } catch (_: Throwable) {
            }
            pinging = true
            val app = context.applicationContext
            DiagLog.log(
                "config radar warm",
                "head=${head.size} bounded=16/10min",
            )
            pingJob = scope.launch {
                try {
                    withContext(Dispatchers.IO) {
                        realPingBlocking(
                            app, head,
                            deadlineMs = System
                                .currentTimeMillis() + 20_000,
                            refill = false,
                        )
                    }
                } catch (t: Throwable) {
                    DiagLog.log(
                        "config radar failed", t.toString(),
                    )
                } finally {
                    pinging = false
                    publish()
                    // Radar ending must not strand a
                    // pending first real-delay request.
                    maybeFirstRealPing(app)
                }
            }
            return true
        }
    }

    /** Real-ping every alive config (v2rayNG style). */
    fun realPingAll(
        context: Context,
        onDone: () -> Unit = {},
        skipFresh: Boolean = false,
        forceFailed: Boolean = false,
        budgetMs: Long = 240_000L,
        onMeasured: (Int, Boolean) -> Unit = { _, _ -> },
    ): Boolean {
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
                    // IR exits can never connect: probing
                    // them burns batch slots/time for a
                    // ping nobody may use.
                    val nowMs = System.currentTimeMillis()
                    val pinnedIds = try {
                        Prefs.pinnedConfigIds().toSet()
                    } catch (_: Throwable) {
                        emptySet()
                    }
                    val targets = checked.filter {
                        it.alive && !it.excludedExit &&
                            !it.groupCountryCode.equals(
                                "IR", ignoreCase = true,
                            ) &&
                            // Auto: skip fresh success AND
                            // fresh failure (cached verdicts).
                            // Unmeasured/stale only.
                            (!skipFresh ||
                                it.needsAutoRealDelay(
                                    nowMs, forceFailed,
                                ))
                    }.sortedWith(
                        // Pinned first, then fastest TCP:
                        // inside a bounded budget the rows
                        // most likely to win measure first.
                        compareByDescending<CheckedConfig> {
                            pinnedIds.isNotEmpty() &&
                                Prefs.pinIdFor(
                                    it.config.dedupeKey,
                                ) in pinnedIds
                        }.thenBy {
                            it.tcpPingMs ?: Long.MAX_VALUE
                        },
                    )
                    // Repeat passes: endpoint duplicates
                    // are omitted untested per batch (no
                    // inherited ping), so one pass left
                    // them on TCP labels forever. Each
                    // next pass probes the remaining
                    // unmeasured rows as owners.
                    val deadline =
                        System.currentTimeMillis() + budgetMs
                    var measuredTotal = 0
                    var passTargets = targets
                    var passes = 0
                    // Rows already probed this call: a
                    // mass-failure batch stays unmeasured
                    // (inconclusive), so without this the
                    // repeat filter re-probed the same
                    // dead batch for up to 240 s.
                    val attemptedKeys = mutableSetOf<String>()
                    while (passTargets.isNotEmpty() &&
                        passes < 16 &&
                        System.currentTimeMillis() < deadline
                    ) {
                        val measured = realPingBlocking(
                            app, passTargets,
                            deadlineMs = deadline,
                        )
                        measuredTotal += measured.size
                        attemptedKeys += measured.keys
                        passes++
                        if (measured.isEmpty()) break
                        passTargets = checked.filter {
                            it.alive && !it.excludedExit &&
                                !it.groupCountryCode.equals(
                                    "IR", ignoreCase = true,
                                ) &&
                                it.realDelayMs == null &&
                                !it.realDelayFailed &&
                                it.config.dedupeKey !in
                                attemptedKeys
                        }
                    }
                    onMeasured(
                        measuredTotal,
                        System.currentTimeMillis() >= deadline &&
                            passTargets.isNotEmpty(),
                    )
                }
            } catch (t: Throwable) {
                DiagLog.log("config catalog ping failed", t.toString())
            } finally {
                pinging = false
                publish()
                maybeRefillCollapsed(app)
                onDone()
                // Manual ping ending revives pending
                // auto; auto incomplete respects its
                // retry time instead of looping now.
                maybeFirstRealPing(app)
            }
        }
        return true
    }

    /**
     * Apply one real-delay batch (proof + throughput)
     * and feed burnt IP/SNI memory. Strikes only when
     * the batch proved the network itself works (some
     * success): an all-fail batch is a local-network /
     * filtering event, not evidence every IP/SNI burnt.
     * Success clears strikes; proof-but-throttled
     * (throughput < usable) also strikes.
     */
    private fun applyRealDelayResults(
        generation: Int,
        items: List<CheckedConfig>,
        results: Map<
            String,
            app.wallweb.vpn.vpn.TunnelProber.RealDelay?>,
    ) {
        // Mass-failure guard (v1.0.21, Farham phone bug
        // "configs became 5 total"): a chunk where almost
        // everything fails is a network/filtering event,
        // not proof every config died. Exiling all of
        // them to the invisible chain reserve collapsed
        // the direct catalog to the handful of successes
        // and persisted that way. Such failures are
        // inconclusive: row stays direct, unmeasured
        // (TCP label), still chain-eligible via the
        // direct pool. Only a batch with a sane success
        // rate may exile its failures to chain-held.
        val successCount = results.values.count { it != null }
        val failureCount = results.size - successCount
        // Floor rule too: small/partial chunks and a
        // sustained ~30% success rate bypassed the
        // per-chunk guard and exiled the catalog chunk
        // by chunk. Never exile below the direct floor.
        val massFailure = (results.size >= 10 &&
            successCount * 4 < results.size) ||
            (failureCount >= 5 &&
                successCount * 2 < results.size &&
                checked.count { it.alive } - failureCount <
                DIRECT_FLOOR)
        if (massFailure) {
            DiagLog.log(
                "config real delay mass failure inconclusive",
                "tested=${results.size} ok=$successCount " +
                    "failures kept direct, not exiled",
            )
        }
        mutateChecked(generation) { current ->
            current.map { item ->
                if (item.config.dedupeKey in results) {
                    val delay = results[item.config.dedupeKey]
                    // Mass failure is inconclusive: never
                    // erase a prior measured success.
                    val keepPrior = delay == null &&
                        massFailure && item.realDelayMs != null
                    item.copy(
                        realDelayMs = if (keepPrior) {
                            item.realDelayMs
                        } else {
                            delay?.ms
                        },
                        realDelayAtMs = if (keepPrior) {
                            item.realDelayAtMs
                        } else {
                            delay?.measuredAtMs
                                ?: System.currentTimeMillis()
                        },
                        realDelayFailed =
                            delay == null && !massFailure,
                        throughputKbps = if (keepPrior) {
                            item.throughputKbps
                        } else {
                            delay?.throughputKbps
                        },
                        throughputAtMs = if (keepPrior) {
                            item.throughputAtMs
                        } else {
                            delay?.throughputAtMs ?: 0
                        },
                        provenExitCountry =
                            delay?.exitCountry?.uppercase()
                                ?.takeIf {
                                    it.matches(
                                        Regex("[A-Z]{2}"),
                                    )
                                }
                                ?: item.provenExitCountry,
                        provenExitAtMs =
                            if (delay?.exitCountry != null) {
                                delay.measuredAtMs
                            } else {
                                item.provenExitAtMs
                            },
                    )
                } else {
                    item
                }
            }
        }
        // Persist each chunk promptly (debounced):
        // closing the app mid-pass must not lose the
        // cache and re-probe everything next entry.
        if (results.isNotEmpty()) scheduleSaveToDisk()
        try {
            val byKey = items.associateBy {
                it.config.dedupeKey
            }
            val anySuccess = results.values.any { it != null }
            // Throttled strikes need a usable-throughput
            // witness: a batch where EVERY tunnel moves
            // ~zero bytes is a local-network throttle
            // event, not proof every IP/SNI burnt.
            val anyUsable = results.values.any {
                it != null &&
                    (it.throughputKbps == null ||
                        it.throughputKbps >=
                        ConfigRanking.USABLE_KBPS)
            }
            // One batched Prefs write for all outcomes
            // (was record/clear per result: whole-JSON
            // parse + prefs-file write each).
            val burntOps =
                mutableListOf<Pair<Boolean, Collection<String>>>()
            for ((key, delay) in results) {
                val item = byKey[key] ?: continue
                when {
                    delay == null -> if (anySuccess && !massFailure) {
                        burntOps += true to item.reputationKeys
                    }
                    delay.throughputKbps != null &&
                        delay.throughputKbps <
                        ConfigRanking.USABLE_KBPS ->
                        if (anyUsable) {
                            burntOps +=
                                true to item.reputationKeys
                        }
                    else -> burntOps +=
                        false to item.reputationKeys
                }
            }
            Prefs.applyBurntOutcomes(burntOps)
        } catch (_: Throwable) {
        }
    }

    /** Blocking real-ping of alive configs. IO dispatcher. */
    fun realPingBlocking(
        context: Context,
        items: List<CheckedConfig> = checked.filter { it.alive },
        deadlineMs: Long = System.currentTimeMillis() + 240_000,
        refill: Boolean = true,
    ): Map<String, app.wallweb.vpn.vpn.TunnelProber.RealDelay?> {
        if (items.isEmpty()) return emptyMap()
        // Tag results with the generation they were measured
        // against; if a load replaced the list meanwhile,
        // the publish is dropped, not merged stale.
        val generation = currentGeneration()
        val appliedKeys = mutableSetOf<String>()
        val results = ConfigChecker.realDelayBatch(
            context, items, deadlineMs = deadlineMs,
            gentle = VpnState.state.value ==
                app.wallweb.vpn.ConnectionState.CONNECTED,
            onChunkResults = { chunk ->
                appliedKeys += chunk.keys
                applyRealDelayResults(
                    generation,
                    items.filter {
                        it.config.dedupeKey in chunk
                    },
                    chunk,
                )
            },
        ) { done, total ->
            progressListener?.invoke(done, total, true)
        }
        applyRealDelayResults(
            generation, items,
            results.filterKeys { it !in appliedKeys },
        )
        // Backfill (v0.7.31): countries that lost rows to
        // real-ping failures refill from the reserve, and
        // the refills get a real-ping pass themselves.
        // Only as many refills as there are empty slots
        // (the old filter pulled EVERY reserve row of a
        // country that lost one row — up to 20 probes for
        // one slot), and repeat while refills themselves
        // fail, bounded so a dead reserve cannot loop.
        var rounds = 0
        while (refill && rounds < 6 &&
            System.currentTimeMillis() < deadlineMs &&
            // A load replaced the catalog mid-ping: its
            // reserve is the new generation's, and
            // taking refill rows from it for a publish
            // that will be dropped as stale would eat
            // the new pool.
            generation == currentGeneration()
        ) {
            rounds++
            val refill = takeReserveRefill()
            if (refill.isEmpty()) break
            if (!mutateChecked(generation) {
                    cur -> cur + refill
                }
            ) {
                break
            }
            // A refill the cap dropped again (endpoint
            // already kept) lands back in the reserve via
            // the publish merge; remove it for good or
            // the next round probes the same row again.
            val refillKeys = refill.map {
                it.config.dedupeKey
            }.toSet()
            synchronized(lock) {
                reserveItems = reserveItems.filter {
                    it.config.dedupeKey !in refillKeys
                }
            }
            val refillApplied = mutableSetOf<String>()
            val refillResults = ConfigChecker
                .realDelayBatch(
                    context, refill,
                    deadlineMs = deadlineMs,
                    gentle = VpnState.state.value ==
                        app.wallweb.vpn
                            .ConnectionState.CONNECTED,
                    onChunkResults = { chunk ->
                        refillApplied += chunk.keys
                        applyRealDelayResults(
                            generation,
                            refill.filter {
                                it.config.dedupeKey in chunk
                            },
                            chunk,
                        )
                    },
                ) { done, total ->
                    progressListener?.invoke(done, total, true)
                }
            applyRealDelayResults(
                generation, refill,
                refillResults.filterKeys {
                    it !in refillApplied
                },
            )
        }
        val belowMin = snapshot().checked
            .filter { it.alive }
            .groupingBy { it.groupCountryCode }
            .eachCount()
            .filter { (code, n) ->
                code != null && n < MIN_PER_COUNTRY
            }
        if (belowMin.isNotEmpty()) {
            DiagLog.log(
                "config catalog below min per country",
                "min=$MIN_PER_COUNTRY below=$belowMin " +
                    "(reserve exhausted or scarce source)",
            )
        }
        // Refill rows never went through the load-time
        // risk fill (only the kept 20 did), so their
        // cleanliness badge read "?" until the next
        // refresh. Fill any kept row still missing risk,
        // budget-capped inside the ping deadline.
        val unknownRisk = snapshot().checked
            .filter {
                it.alive && it.serverIp != null &&
                    it.ipInfo?.cleanlinessPercent == null
            }
            .mapNotNull { item ->
                item.serverIp?.let { it to item.ipInfo }
            }.toMap()
        if (false && unknownRisk.isNotEmpty() &&
            deadlineMs - System.currentTimeMillis() > 3_000
        ) {
            val filled = IpInfoLookup.fillRiskBatch(
                context, unknownRisk,
                deadlineMs = minOf(
                    deadlineMs,
                    System.currentTimeMillis() + 60_000,
                ),
            )
            if (filled.isNotEmpty()) {
                mutateChecked(generation) { cur ->
                    mergeIpInfos(cur, filled)
                }
            }
        }
        saveToDisk(context)
        return results
    }

    /** Take exactly the reserve rows needed to bring
     *  every country back to [MAX_PER_COUNTRY], best
     *  ranked first, and remove them from the reserve.
     *  Counts + pool read and removal happen under one
     *  lock (two concurrent refills could otherwise
     *  take the same rows), and rows re-rank at take
     *  time: burnt/smart signals moved since the pool
     *  was stored, so stored order is stale. */
    private fun takeReserveRefill(): List<CheckedConfig> {
        val (counts, pool) = synchronized(lock) {
            checked.filter { it.alive }
                .groupingBy { it.groupCountryCode }
                .eachCount() to reserveItems
        }
        val ranked = pool
            .filter { it.alive && !it.realDelayFailed }
            .sortedWith(rankingComparator(pool))
        val refill = ranked
            .groupBy { it.groupCountryCode }
            .flatMap { (code, rows) ->
                val need = MAX_PER_COUNTRY - (counts[code] ?: 0)
                if (need > 0) rows.take(need) else emptyList()
            }
        if (refill.isNotEmpty()) {
            val refillKeys = refill.map {
                it.config.dedupeKey
            }.toSet()
            synchronized(lock) {
                reserveItems = reserveItems.filter {
                    it.config.dedupeKey !in refillKeys
                }
            }
        }
        return refill
    }

    /**
     * Mark a row dead on connect-proof evidence (direct
     * proof timeout / IR exit): the row leaves the
     * direct catalog at once (realDelayFailed is
     * dropped by the cap, kept in the chain reserve)
     * and its country slot backfills from the
     * reserve, so the very next try — and the Configs
     * tab — stop offering a config the tunnel just
     * proved dead direct. Before this, only the 24 h
     * proof-failed endpoint memory knew, while the row
     * stayed "alive" with its old ping on screen and
     * led the pool again whenever it was the last
     * resort. Catalog-local only: a later refresh
     * re-checks the endpoint from scratch (the durable
     * guard is the route-scoped proof-failed memory).
     * No burnt strike here — the connect path records
     * its own, and double-striking would burn IP/SNI
     * on a single failure.
     */
    fun markConnectProofFailed(item: CheckedConfig) {
        val now = System.currentTimeMillis()
        mutateCheckedCurrent { current ->
            current.map {
                if (it.config.dedupeKey ==
                    item.config.dedupeKey
                ) {
                    it.copy(
                        realDelayMs = null,
                        realDelayAtMs = now,
                        realDelayFailed = true,
                        throughputKbps = null,
                        throughputAtMs = 0,
                    )
                } else {
                    it
                }
            }
        }
        val refill = takeReserveRefill()
        if (refill.isNotEmpty()) {
            mutateCheckedCurrent { cur -> cur + refill }
            DiagLog.log(
                "config catalog proof-dead backfill",
                "dead=${item.config.name} " +
                    "refill=${refill.map { it.config.name }}",
            )
        }
        scheduleSaveToDisk()
    }

    /**
     * Record proven exit countries (dedupeKey -> exit)
     * from a proof race / connect attempt. The row
     * regroups to its real exit country at publish
     * (trim buckets by groupCountryCode), so a US-edge /
     * DE-exit row stops filling the US cap and the US
     * slot backfills from reserve; a DE-server / US-exit
     * row becomes a real US candidate. Persisted with
     * the catalog, so the next connect does not re-learn
     * it by burning tries. Reserve rows are updated too:
     * a reserve row proven wrong-exit must not backfill
     * the pinned country later.
     */
    fun recordProvenExits(exits: Map<String, String>) {
        val clean = exits.mapNotNull { (key, code) ->
            val c = code.trim().uppercase()
                .let { if (it == "UK") "GB" else it }
            if (c.matches(Regex("[A-Z]{2}")) &&
                c !in setOf("XX", "T1", "ZZ", "EU", "A1", "A2")
            ) {
                key to c
            } else {
                null
            }
        }.toMap()
        if (clean.isEmpty()) return
        val now = System.currentTimeMillis()
        var moved = 0
        mutateCheckedCurrent { current ->
            current.map { item ->
                val exit = clean[item.config.dedupeKey]
                if (exit == null ||
                    exit == item.provenExitCountry
                ) {
                    item
                } else {
                    if (!exit.equals(
                            item.groupCountryCode,
                            ignoreCase = true,
                        )
                    ) {
                        moved++
                    }
                    item.copy(
                        provenExitCountry = exit,
                        provenExitAtMs = now,
                    )
                }
            }
        }
        synchronized(lock) {
            reserveItems = reserveItems.map { item ->
                val exit = clean[item.config.dedupeKey]
                if (exit == null) {
                    item
                } else {
                    item.copy(
                        provenExitCountry = exit,
                        provenExitAtMs = now,
                    )
                }
            }
            chainReserveItems = chainReserveItems.map { item ->
                val exit = clean[item.config.dedupeKey]
                if (exit == null) {
                    item
                } else {
                    item.copy(
                        provenExitCountry = exit,
                        provenExitAtMs = now,
                    )
                }
            }
        }
        val refill = takeReserveRefill()
        if (refill.isNotEmpty()) {
            mutateCheckedCurrent { cur -> cur + refill }
        }
        DiagLog.log(
            "config catalog proven exits recorded",
            "exits=$clean regrouped=$moved " +
                "refill=${refill.size}",
        )
        scheduleSaveToDisk()
    }

    /** Merge one config's fresh real-delay result. */
    fun recordRealDelay(
        item: CheckedConfig, delayMs: Long?,
        measuredAtMs: Long = System.currentTimeMillis(),
        throughputKbps: Long? = null,
        throughputAtMs: Long = 0,
    ) {
        // Burnt memory: one strike per failed/throttled
        // test (burns at 2), success clears.
        try {
            if (delayMs == null ||
                (throughputKbps != null &&
                    throughputKbps <
                    ConfigRanking.USABLE_KBPS)
            ) {
                Prefs.recordBurntStrikes(
                    item.reputationKeys,
                )
            } else {
                Prefs.clearBurntKeys(
                    item.reputationKeys,
                )
            }
        } catch (_: Throwable) {
        }
        // Generation captured and applied under the same
        // lock via mutateChecked's atomic read-modify-write.
        mutateCheckedCurrent { current ->
            current.map {
                if (it.config.dedupeKey ==
                    item.config.dedupeKey
                ) {
                    it.copy(
                        realDelayMs = delayMs,
                        realDelayAtMs = measuredAtMs,
                        realDelayFailed = delayMs == null,
                        throughputKbps = throughputKbps,
                        throughputAtMs = throughputAtMs,
                    )
                } else {
                    it
                }
            }
        }
        // A failed detail test drops the row by the cap;
        // backfill its slot from the reserve at once so
        // the country does not sit at 19 until the next
        // refresh / ping-all. The refill is TCP-alive
        // and untested; its risk badge is filled async.
        if (delayMs == null) {
            val refill = takeReserveRefill()
            if (refill.isNotEmpty()) {
                mutateCheckedCurrent { cur -> cur + refill }
                val refillKeys = refill.map {
                    it.config.dedupeKey
                }.toSet()
                synchronized(lock) {
                    reserveItems = reserveItems.filter {
                        it.config.dedupeKey !in refillKeys
                    }
                }
                val ctx = appContext
                if (ctx != null) {
                    scope.launch {
                        val infos = refill
                            .filter {
                                it.serverIp != null &&
                                    it.ipInfo
                                        ?.cleanlinessPercent ==
                                        null
                            }
                            .mapNotNull { row ->
                                row.serverIp?.let {
                                    it to row.ipInfo
                                }
                            }.toMap()
                        if (infos.isEmpty()) return@launch
                        val filled = withContext(
                            Dispatchers.IO,
                        ) {
                            IpInfoLookup.fillRiskBatch(
                                ctx, infos,
                                deadlineMs =
                                    System.currentTimeMillis() +
                                        60_000,
                            )
                        }
                        if (filled.isNotEmpty()) {
                            mutateCheckedCurrent { cur ->
                                mergeIpInfos(cur, filled)
                            }
                            scheduleSaveToDisk()
                        }
                    }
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
     * Synchronous risk fill for a bounded item set
     * (choose-a-location config pool): fills unknown
     * server-IP risk, merges + publishes + persists,
     * so the pool can be ranked by risk before tries.
     * Blocking — IO dispatcher.
     */
    fun fillRiskForItems(
        context: Context,
        items: List<CheckedConfig>,
        deadlineMs: Long,
    ) {
        val infos = items
            .filter {
                it.serverIp != null &&
                    it.ipInfo?.cleanlinessPercent == null
            }
            .mapNotNull { item ->
                item.serverIp?.let { it to item.ipInfo }
            }.toMap()
        if (infos.isEmpty()) return
        val filled = IpInfoLookup.fillRiskBatch(
            context, infos, deadlineMs = deadlineMs,
        ) { partial ->
            mutateCheckedCurrent { cur ->
                mergeIpInfos(cur, partial)
            }
        }
        if (filled.isNotEmpty()) {
            mutateCheckedCurrent { cur ->
                mergeIpInfos(cur, filled)
            }
            scheduleSaveToDisk()
        }
    }

    /**
     * Background IP-risk fill for the visible catalog
     * (Farham: risk not shown in the configs list).
     * A disk-restored / reused catalog never re-ran the
     * load pipeline's risk stage, and a rate-limited
     * fill left badges unknown with no retry. This
     * fills unknown rows in bounded chunks, best-ranked
     * first, publishing progressively; single-flight
     * with a cooldown so tab re-entry cannot hammer
     * the providers. Never refetches the config list.
     */
    @Suppress("UNREACHABLE_CODE", "UNUSED_PARAMETER")
    fun ensureRiskFill(context: Context) {
        // ipin.io-only health (v1.0.9): no official
        // ipin API access exists, so background fills
        // can never produce the score — they only
        // burned data/battery and delayed first load.
        // Type/native still fill on detail lookup.
        return
        val app = context.applicationContext
        appContext = app
        synchronized(lock) {
            if (riskFillJob?.isActive == true) return
            if (loading) return
            val now = System.currentTimeMillis()
            if (now - lastRiskFillAtMs < 10 * 60_000L) {
                return
            }
            val unknown = checked.count {
                it.alive && it.serverIp != null &&
                    it.ipInfo?.cleanlinessPercent == null
            }
            if (unknown == 0) return
            lastRiskFillAtMs = now
            riskFillJob = scope.launch {
                try {
                    withContext(Dispatchers.IO) {
                        var rounds = 0
                        while (rounds < 6) {
                            rounds++
                            val rows = checked
                                .filter {
                                    it.alive &&
                                        it.serverIp != null &&
                                        it.ipInfo
                                            ?.cleanlinessPercent ==
                                            null &&
                                        // Attempted-unknown
                                        // rows are suppressed
                                        // 15 min inside the
                                        // fill; including
                                        // them re-chunked the
                                        // same head every
                                        // round and starved
                                        // the rest (badges
                                        // stayed unknown).
                                        !(it.ipInfo
                                            ?.lookupAttempted ==
                                            true &&
                                            System
                                                .currentTimeMillis() -
                                                (it.ipInfo
                                                    ?.fetchedAtMs
                                                    ?: 0) <
                                                15 * 60_000L)
                                }
                                .sortedWith(
                                    rankingComparator(checked),
                                )
                            if (rows.isEmpty()) break
                            val chunk = rows.take(64)
                            val before = chunk.count {
                                it.ipInfo?.riskScore != null &&
                                    it.ipInfo.riskScore >= 0
                            }
                            fillRiskForItems(
                                app, chunk,
                                deadlineMs =
                                    System.currentTimeMillis() +
                                        45_000,
                            )
                            val after = checked.count {
                                it.alive &&
                                    it.ipInfo
                                        ?.cleanlinessPercent !=
                                        null
                            }
                            DiagLog.log(
                                "config risk background fill",
                                "round=$rounds " +
                                    "chunk=${chunk.size} " +
                                    "knownRows=$after",
                            )
                            // No progress (providers
                            // rate-limited/down): stop;
                            // cooldown gates the retry.
                            val progressed = checked.any {
                                row ->
                                chunk.any {
                                    it.serverIp ==
                                        row.serverIp
                                } &&
                                    row.ipInfo
                                        ?.cleanlinessPercent !=
                                        null
                            }
                            if (!progressed && before == 0) {
                                break
                            }
                        }
                    }
                } catch (t: Throwable) {
                    DiagLog.log(
                        "config risk background fill failed",
                        t.toString(),
                    )
                }
            }
        }
    }

    /**
     * The shared ranking comparator WITH on-device
     * signals (burnt/proof-failed/smart/rotation) for
     * [items] — the same order connect candidates use.
     * Surfaces sorting configs themselves must use this,
     * not a bare ConfigRanking.comparator(), or the
     * order the user sees is not the order connect tries.
     */
    fun rankingComparator(
        items: List<CheckedConfig>,
        scope: String? = null,
    ): Comparator<CheckedConfig> =
        ConfigRanking.comparator(rankingSignals(items, scope))

    /**
     * Country groups for the picker/chips: alive configs
     * only, throughput-first ranking inside a country,
     * countries ordered by their best ranked config
     * (proof+throughput, ping secondary); unknown last.
     */
    fun countryGroups(
        items: List<CheckedConfig> = checked,
    ): List<CountryGroup> {
        // IR-country configs can never be a foreign exit
        // (v0.6.6): excluded from picker rows entirely.
        val alive = items.filter {
            it.alive && !it.excludedExit &&
                !it.groupCountryCode.equals("IR", ignoreCase = true)
        }
        // One signals read + one comparator for every
        // group AND the country order: per-group signals
        // re-parsed the learning stores per country, and
        // the country sort used a bare comparator (no
        // burnt/smart/rotation) rebuilt on every
        // comparison, so picker order could disagree
        // with the ranked rows inside it.
        val comparator = rankingComparator(alive)
        val groups = alive.groupBy { it.groupCountryCode }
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
                    items = group.sortedWith(comparator),
                )
            }
        // Best item per group precomputed once (items
        // are already ranked, so first = best); the
        // sort never re-ranks a group per comparison.
        val bestByCode = groups.associate {
            it.code to it.items.first()
        }
        return groups.sortedWith(
            compareBy<CountryGroup> {
                if (it.code == null) 1 else 0
            }.then { a: CountryGroup,
                    b: CountryGroup ->
                    comparator.compare(
                        bestByCode[a.code]!!,
                        bestByCode[b.code]!!,
                    )
                }
                .thenByDescending { it.aliveCount }
                .thenBy { it.code ?: "ZZ" },
        )
    }

    /**
     * Connect candidates for a country (null = best
     * overall): alive, country-matched, throughput-first
     * ranking ([ConfigRanking]: proof+download sample,
     * Reality+Vision+chrome, ping secondary, rotation).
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
        // Chain reserve of the caller's snapshot, so
        // snapshot readers rank one publish's state.
        chainReserve: List<CheckedConfig> = chainReserveItems,
        // Direct reserve (ranked excess past the
        // per-country cap): connect-only. The cap is a
        // UI/storage bound, not a connect bound — a
        // pinned pool of 20 with 16 race-dead and 1
        // wrong-exit row is effectively 3, while 40
        // ranked reserve rows sat unused until a
        // sequential failure backfilled one at a time
        // (v0.7.63 US log). Proof waves draw from here.
        includeReserve: Boolean = false,
        reserve: List<CheckedConfig> = reserveItems,
    ): List<CheckedConfig> {
        // Best pool and pinned pool both exclude IR
        // (v0.6.6): pinning IR can never connect.
        // Pinned country = proven exit when known,
        // else VERIFIED server-IP country only
        // (matchesPinnedCountry): a name-flag hint is
        // provisional grouping, never proof of exit
        // country, so a pinned pick must not spend its
        // tries on hint-only rows, and a row proven to
        // exit elsewhere never re-enters the pin.
        // Best-overall may still use hint rows (exit
        // proof decides). IR excluded via the merged
        // group code either way.
        // Chain pool (v0.7.26): TCP-dead direct rows are
        // exactly what the Aether first hop rescues, so
        // chain scope admits resolved usable rows even
        // when direct TCP failed (proof decides).
        // Direct real-delay failures are admitted the
        // same way: no direct ping is required, only
        // traffic through the chain.
        val extra = when {
            scope == "chain" -> chainReserve
            includeReserve -> reserve
            else -> emptyList()
        }
        val source = if (extra.isNotEmpty()) {
            (items.asSequence() + extra.asSequence())
                .distinctBy { it.config.dedupeKey }
                .toList()
        } else {
            items
        }
        val pool = source.filter {
            // Direct: alive and not real-ping-failed (a
            // failed row a caller passed in raw must not
            // lead the direct tries). Chain: TCP-dead
            // rows are the point, but only checked,
            // usable ones — unchecked/unsupported rows
            // prove nothing and Xray cannot load them.
            (if (scope == "chain") {
                // Unresolved rows stay: the chain dials
                // through WARP, no local resolve needed.
                it.checked && it.config.isUsable &&
                    it.unsupportedReason == null
            } else {
                it.alive && !it.realDelayFailed
            }) && !it.excludedExit &&
                !it.groupCountryCode.equals("IR", ignoreCase = true) &&
                (countryCode == null ||
                    it.matchesPinnedCountry(countryCode) ||
                    // Chain + pinned country: a TCP-dead
                    // row never got a country lookup, so
                    // hint-grouped rows are admitted and
                    // exit proof enforces the country
                    // exactly (wrong hint = one proof).
                    (scope == "chain" &&
                        it.freshProvenExitCountry == null &&
                        it.countryCode == null &&
                        it.hintCountryCode.equals(
                            countryCode, ignoreCase = true,
                        )))
        }
        // Candidate quality: throughput-first ranking
        // with on-device memory. Burnt IP/SNI and
        // proof-failed (24 h, route-scoped) endpoints are
        // skipped outright unless every candidate is one
        // (last resort for a thin pinned country); the
        // ranked pool is deduped by endpoint so the same
        // IP:port is never tried twice under different
        // credentials.
        val signals = rankingSignals(pool, scope)
        val fresh = pool.filter { item ->
            val sig = signals[item.config.dedupeKey]
            sig == null || (!sig.burnt && !sig.proofFailed)
        }
        val ranked = (if (fresh.isNotEmpty()) fresh else pool)
            .sortedWith(ConfigRanking.comparator(signals))
        val seenEndpoints = mutableSetOf<String>()
        val deduped = ranked.filter {
            seenEndpoints.add(it.endpointKey)
        }
        // Diversity + rotation (v0.7.25, rank 2): max 2
        // per server IP and max 2 per SNI/domain in the
        // first 10 tries, so one blocked provider or one
        // burnt SNI cannot burn the whole direct cap and
        // selection rotates across domains/IPs.
        val head = mutableListOf<CheckedConfig>()
        val tail = mutableListOf<CheckedConfig>()
        val perIp = mutableMapOf<String, Int>()
        val perSni = mutableMapOf<String, Int>()
        for (item in deduped) {
            val ip = item.serverIp ?: item.config.server
            val sni = item.config.sni.lowercase()
                .ifEmpty {
                    item.config.host.lowercase()
                        .ifEmpty {
                            item.config.server.lowercase()
                        }
                }
            val ipN = perIp[ip] ?: 0
            val sniN = perSni[sni] ?: 0
            if (head.size < 10 && (ipN >= 2 || sniN >= 2)) {
                tail += item
            } else {
                head += item
                perIp[ip] = ipN + 1
                perSni[sni] = sniN + 1
            }
        }
        return head + tail
    }
}
