package app.wallweb.vpn.configs

import kotlin.math.floor
import kotlin.math.log2

/**
 * Config ranking by REAL short-download speed, not ping
 * (ACTIONABLE rank 2): Iran's documented throttle pattern
 * is "connected, ~0 KB/s" — a fast HTTPS trace through a
 * throttled tunnel proves egress, not usability. So the
 * order is: proof + fresh throughput sample first
 * (throughput bucket), Reality+Vision+fp=chrome
 * preference next, ping only secondary, then endpoint
 * rotation freshness (fresh IP/SNI/domain preferred over
 * a recently used / burnt one).
 *
 * One comparator for every surface (catalog cap,
 * country groups, connect candidates, configs tab) so
 * the list the user sees is the order connect tries.
 * Pure: on-device memory (burnt / proof-failed / smart
 * history / rotation) arrives as [Signals], computed
 * once per ranking by the caller.
 */
object ConfigRanking {

    /** Below this a proven tunnel is throttled, not usable. */
    const val USABLE_KBPS: Long = 100

    /**
     * TCP-connect time above which an UNPROVEN row is
     * not a realistic proof candidate: one connect RTT
     * >900 ms means TLS + transport upgrade + inner
     * trace TLS needs ~5 RTTs, past every proof budget
     * (v0.7.63 log tried tcpPing>1000 rows sequentially
     * at a 3.5 s budget — arithmetically dead before
     * they started). Such rows rank below every feasible
     * unproven row whatever their transport shape or IP
     * risk; proven rows are exempt (proof already landed
     * at that RTT, throughput tier decides).
     */
    const val FEASIBLE_TCP_MS: Long = 900

    fun proofFeasible(item: CheckedConfig, nowMs: Long): Boolean {
        if (item.freshRealDelayMs(nowMs) != null) return true
        val tcp = item.freshTcpPingMs(nowMs) ?: return true
        return tcp <= FEASIBLE_TCP_MS
    }

    data class Signals(
        /** Burnt IP/SNI/domain (Prefs strikes >= threshold). */
        val burnt: Boolean = false,
        /** 24 h proof-failed endpoint memory. */
        val proofFailed: Boolean = false,
        /** Smart-history bonus, ms-equivalent (lower better). */
        val smartBonusMs: Long = 0,
        /** Rotation penalty (lower = fresher endpoint). */
        val rotationPenalty: Long = 0,
    )

    /**
     * Reality+Vision+fp=chrome preference (higher better):
     * REALITY is the base, Vision flow on top of it, and a
     * chrome uTLS fingerprint on TLS/REALITY. A plain
     * TLS+chrome link scores 1, never near Reality+Vision.
     */
    fun transportPreference(config: V2RayConfig): Int {
        val security = config.security.lowercase()
        var score = 0
        if (security == "reality") {
            score += 4
            if (config.flow.lowercase()
                    .contains("xtls-rprx-vision")
            ) {
                score += 2
            }
        }
        if ((security == "reality" || security == "tls") &&
            config.fingerprint.lowercase() == "chrome"
        ) {
            score += 1
        }
        return score
    }

    /**
     * Throughput bucket: log2 steps above [USABLE_KBPS],
     * capped. Bucket (not raw kbps) is primary so a noisy
     * 64 KiB sample cannot flip order on jitter, and ping
     * still decides inside a bucket.
     */
    fun throughputBucket(kbps: Long): Int {
        if (kbps < USABLE_KBPS) return -1
        val steps = floor(
            log2(kbps.toDouble() / USABLE_KBPS),
        ).toInt()
        return steps.coerceIn(0, 8)
    }

    /**
     * Evidence tier (lower better):
     * 0 proof + fresh usable throughput
     * 1 proof (fresh real delay), throughput unmeasured
     * 2 untested, verified country
     * 3 untested, name-hint only (or verified-split off)
     * 4 proof but throttled (fresh throughput < usable):
     *   "connected, zero KB" ranks BELOW untested — an
     *   untested config may work, this one proved it
     *   barely moves bytes
     * 5 real-delay failed
     */
    fun evidenceTier(
        item: CheckedConfig,
        nowMs: Long,
        verifiedSplit: Boolean = true,
    ): Int {
        // A recorded failure newer than any throughput
        // sample wins over both: restored rows can carry
        // a stale delay + failed flag together, and the
        // flag is the latest verdict.
        if (item.realDelayFailed &&
            item.realDelayAtMs >= item.throughputAtMs
        ) {
            return 5
        }
        val throughput = item.freshThroughputKbps(nowMs)
        if (throughput != null) {
            return if (throughput >= USABLE_KBPS) 0 else 4
        }
        if (item.freshRealDelayMs(nowMs) != null) return 1
        if (item.realDelayFailed) return 5
        return if (verifiedSplit &&
            (item.countryCode != null ||
                item.provenExitCountry != null)
        ) {
            2
        } else {
            3
        }
    }

    fun comparator(
        signals: Map<String, Signals> = emptyMap(),
        nowMs: Long = System.currentTimeMillis(),
        verifiedSplit: Boolean = true,
    ): Comparator<CheckedConfig> {
        // Precompute every rank field once; the comparator
        // never re-reads clocks or memory per comparison.
        data class Row(
            val item: CheckedConfig,
            val memoryTier: Int,
            val feasible: Int,
            val tier: Int,
            val bucket: Int,
            val preference: Int,
            val pingScore: Long,
            val rotation: Long,
        )
        // Identity cache: two rows sharing a dedupeKey
        // (same link, different resolved IP/country/
        // measures) must not inherit the first row's
        // rank fields.
        val cache =
            java.util.IdentityHashMap<CheckedConfig, Row>()
        fun row(item: CheckedConfig): Row =
            cache.getOrPut(item) {
                val sig = signals[item.config.dedupeKey]
                    ?: Signals()
                val throughput =
                    item.freshThroughputKbps(nowMs)
                Row(
                    item = item,
                    // Burnt worse than proof-failed; both
                    // last, filling a cap slot only when
                    // no clean alternative exists (drop
                    // when alternatives exist).
                    memoryTier = when {
                        sig.burnt -> 2
                        sig.proofFailed -> 1
                        else -> 0
                    },
                    feasible = if (
                        proofFeasible(item, nowMs)
                    ) 0 else 1,
                    tier = evidenceTier(
                        item, nowMs, verifiedSplit,
                    ),
                    bucket = throughput?.let {
                        throughputBucket(it)
                    } ?: -1,
                    preference = transportPreference(
                        item.config,
                    ),
                    // Ping secondary: fresh real delay,
                    // else fresh TCP, else a neutral UDP
                    // score (untested UDP has no TCP ping
                    // and must not rank out forever).
                    pingScore = (item.freshRealDelayMs(nowMs)
                        ?: item.freshTcpPingMs(nowMs)
                        ?: if (item.config.isUdpTransport) {
                            600L
                        } else {
                            9_999L
                        }) + sig.smartBonusMs,
                    rotation = sig.rotationPenalty,
                )
            }
        return Comparator { a, b ->
            val ra = row(a)
            val rb = row(b)
            var cmp = ra.memoryTier.compareTo(rb.memoryTier)
            // Feasibility before evidence tier/shape: an
            // unproven >900 ms-RTT row cannot pass proof
            // inside any budget, so it must not fill a
            // cap slot or a race wave ahead of feasible
            // rows. Proven rows are feasible by definition.
            if (cmp == 0) {
                cmp = ra.feasible.compareTo(rb.feasible)
            }
            if (cmp == 0) cmp = ra.tier.compareTo(rb.tier)
            // Throughput bucket primary inside tier 0.
            if (cmp == 0) cmp = rb.bucket.compareTo(ra.bucket)
            // Reality+Vision+chrome before ping.
            if (cmp == 0) {
                cmp = rb.preference.compareTo(ra.preference)
            }
            if (cmp == 0) {
                cmp = ra.pingScore.compareTo(rb.pingScore)
            }
            // Fresh endpoints rotate in ahead of recently
            // used IP/SNI/domain at equal quality.
            if (cmp == 0) {
                cmp = ra.rotation.compareTo(rb.rotation)
            }
            // Stale measures: tiebreak only, never ranking.
            if (cmp == 0) {
                cmp = (rb.item.throughputKbps ?: -1L)
                    .compareTo(ra.item.throughputKbps ?: -1L)
            }
            if (cmp == 0) {
                cmp = (ra.item.realDelayMs ?: Long.MAX_VALUE)
                    .compareTo(
                        rb.item.realDelayMs ?: Long.MAX_VALUE,
                    )
            }
            if (cmp == 0) {
                cmp = ra.item.config.dedupeKey
                    .compareTo(rb.item.config.dedupeKey)
            }
            cmp
        }
    }
}
