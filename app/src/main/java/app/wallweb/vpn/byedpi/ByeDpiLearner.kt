package app.wallweb.vpn.byedpi

import org.json.JSONArray
import org.json.JSONObject
import kotlin.math.ln
import kotlin.math.sqrt
import kotlin.random.Random

/**
 * Diversity learning for ByeDPI strategies (Nova idea,
 * original implementation — no Nova code): instead of
 * probing the whole list on every connect, the app
 * learns from real traffic on this network, keeps the
 * best strategy of every technique family (niche), and
 * only searches again when the champion degrades.
 *
 * On-device only; nothing leaves the phone. Stats are
 * per network key, decayed so old filtering regimes
 * fade, and pruned niche-first so the population never
 * collapses to one repeated idea.
 */
object ByeDpiLearner {

    /** Hard probe cap per search (battery/data). */
    const val MAX_PROBES_PER_SEARCH = 12

    /** Champion success younger than this = no search. */
    const val CHAMPION_FRESH_MS = 6L * 60 * 60_000

    /** Keep at most this many tracked strategies/network. */
    const val MAX_TRACKED = 40

    /** Iranian carrier the physical network runs on. */
    enum class Operator {
        MCI, IRANCELL, RIGHTEL, SAMANTEL, SHATEL,
        MODEM, OTHER,
    }

    /**
     * Operator-aware ordering prior (Patt tips):
     * the OOB method only beats the MCI IPv6
     * blacklist, so OOB strategies lead only on
     * MCI with IPv6 actually available and are
     * deprioritized everywhere else; fragment+fake
     * (F&F) leads on Irancell. A prior, not a ban:
     * local evidence (a proven success, a current
     * failure streak) always overrides it — see
     * [operatorTier].
     */
    data class OperatorContext(
        val operator: Operator = Operator.OTHER,
        val ipv6Available: Boolean = false,
    ) {
        val oobPreferred: Boolean
            get() = operator == Operator.MCI &&
                ipv6Available
    }

    /**
     * Classify a carrier via the one shared
     * classifier ([app.wallweb.vpn.NetworkIdentity]):
     * MCCMNC (MCI 43211, Irancell 43235, Rightel
     * 43220/21, SamanTel 43210, Shatel 43208/50) or
     * operator/SIM name EN+FA. [carrier] may be a raw
     * name or a network key ("cell:<name>",
     * "wifi[:…]", "ethernet" = modem). Only MCI and
     * Irancell carry a ByeDPI prior (OOB / F&F);
     * Rightel/SamanTel/Shatel/modem/other are
     * explicitly neutral — MVNO host networks are
     * not disclosed consistently, so no prior is
     * borrowed, and local learning decides.
     */
    fun operatorOf(
        carrier: String?,
        operatorCode: String? = null,
    ): Operator = when (
        app.wallweb.vpn.NetworkIdentity.classifyOperator(
            carrier, operatorCode = operatorCode,
        )
    ) {
        app.wallweb.vpn.NetworkIdentity.Operator.MCI ->
            Operator.MCI
        app.wallweb.vpn.NetworkIdentity.Operator.IRANCELL ->
            Operator.IRANCELL
        app.wallweb.vpn.NetworkIdentity.Operator.RIGHTEL ->
            Operator.RIGHTEL
        app.wallweb.vpn.NetworkIdentity.Operator.SAMANTEL ->
            Operator.SAMANTEL
        app.wallweb.vpn.NetworkIdentity.Operator.SHATEL ->
            Operator.SHATEL
        app.wallweb.vpn.NetworkIdentity.Operator.MODEM ->
            Operator.MODEM
        else -> Operator.OTHER
    }

    /** Primary (pre-auto-group) section of a strategy. */
    private fun primarySection(strategy: String): String =
        strategy.split(Regex("\\s+-A[rt s]"))
            .firstOrNull() ?: strategy

    private fun primaryTokens(
        strategy: String,
    ): List<String> =
        primarySection(strategy).trim()
            .split(Regex("\\s+"))
            .filter { it.isNotEmpty() }

    private fun hasShortFlag(
        tokens: List<String>, flags: String,
    ): Boolean = tokens.any {
        it.length >= 2 && it[0] == '-' && it[1] in flags
    }

    private fun hasLongFlag(
        tokens: List<String>, names: Set<String>,
    ): Boolean = tokens.any {
        it.startsWith("--") &&
            it.substring(2).substringBefore('=') in names
    }

    /**
     * True when the PRIMARY technique is OOB /
     * disorder-OOB (-o/-q). An -o5 sitting in an
     * auto fallback group does not make the whole
     * strategy an OOB strategy — its first group
     * is what the probe judges first.
     */
    fun usesOob(strategy: String): Boolean {
        val tokens = primaryTokens(strategy)
        return hasShortFlag(tokens, "oq") ||
            hasLongFlag(tokens, setOf("oob", "disoob"))
    }

    /**
     * Fragment+fake (F&F): the primary section both
     * fragments the ClientHello (split / TLS-record
     * split / disorder, i.e. out-of-order fragments)
     * and sends a fake (-f). Fake-SNI / fake-TLS-mod
     * alone are not the fake half, and a fake hiding
     * in an auto tail does not count.
     */
    fun isFragmentFake(strategy: String): Boolean {
        val tokens = primaryTokens(strategy)
        val fragment = hasShortFlag(tokens, "srd") ||
            hasLongFlag(
                tokens,
                setOf("split", "tlsrec", "disorder"),
            )
        val fake = hasShortFlag(tokens, "f") ||
            hasLongFlag(tokens, setOf("fake"))
        return fragment && fake
    }

    /**
     * Ordering tier under the operator prior:
     * 0 = promoted (OOB on MCI+IPv6, F&F on
     * Irancell), 1 = neutral, 2 = deprioritized
     * (unproven OOB anywhere OOB is not preferred,
     * incl. MCI without IPv6). Evidence overrides
     * the prior: a strategy with a recorded success
     * is never demoted, and one on a current
     * failure streak is never promoted.
     */
    fun operatorTier(
        strategy: String,
        context: OperatorContext,
        stat: Stat? = null,
    ): Int {
        val failing = (stat?.failStreak ?: 0) > 0
        return when {
            !failing && context.oobPreferred &&
                usesOob(strategy) -> 0
            !failing &&
                context.operator == Operator.IRANCELL &&
                isFragmentFake(strategy) -> 0
            !context.oobPreferred && usesOob(strategy) &&
                (stat?.successes ?: 0.0) < 1.0 -> 2
            else -> 1
        }
    }

    /**
     * Stable operator-tier sort for paths without
     * learner stats (diagnostics): promoted first,
     * deprioritized OOB last, input order kept
     * inside a tier.
     */
    fun operatorOrder(
        strategies: List<String>,
        context: OperatorContext,
    ): List<String> = strategies.sortedBy {
        operatorTier(it, context)
    }

    data class Stat(
        val strategy: String,
        var successes: Double = 0.0,
        var failures: Double = 0.0,
        var lastSuccessMs: Long = 0L,
        var lastFailureMs: Long = 0L,
        var failStreak: Int = 0,
    ) {
        val niche: String get() = nicheOf(strategy)
        val observations: Double get() = successes + failures
        val successRate: Double
            get() = (successes + 1.0) / (observations + 2.0)
    }

    /**
     * Technique family of a strategy. Order matters:
     * the most distinctive flag wins, so e.g. a fake-SNI
     * strategy is not filed under generic fake.
     */
    fun nicheOf(strategy: String): String {
        // Primary section only (v0.7.39): the -Ar/-At/-As
        // auto tail in nearly every preset filed almost
        // everything as oob/fake-ttl, so diversity
        // round-robin was within one family.
        val primary = primarySection(strategy)
        val s = " $primary "
        return when {
            "-n" in s || "--fake-sni" in s -> "fake-sni"
            "-Q" in s || "--fake-tls-mod" in s -> "fake-tls"
            "--tlsrec" in s || " -r" in s -> "tlsrec"
            // -Y is drop-sack; -S is md5sig (the old
            // mapping filed md5sig strategies as
            // drop-sack, collapsing two niches into one).
            "-Y" in s || "--drop-sack" in s -> "drop-sack"
            "-S" in s || "--md5sig" in s -> "fake-md5"
            "-q" in s || "--disoob" in s -> "disoob"
            "-o" in s || "--oob" in s -> "oob"
            "-d" in s || "--disorder" in s -> "disorder"
            "-f" in s || "--fake" in s -> "fake-ttl"
            else -> "split"
        }
    }

    /** Record one real observation (probe or live traffic). */
    fun record(
        stats: MutableMap<String, Stat>,
        strategy: String,
        success: Boolean,
        nowMs: Long,
    ) {
        val stat = stats.getOrPut(strategy) { Stat(strategy) }
        // Decay toward the prior so a regime change is
        // learnable and counts stay bounded.
        stat.successes *= 0.98
        stat.failures *= 0.98
        if (success) {
            stat.successes += 1.0
            stat.lastSuccessMs = nowMs
            stat.failStreak = 0
        } else {
            stat.failures += 1.0
            stat.lastFailureMs = nowMs
            stat.failStreak += 1
        }
        prune(stats)
    }

    /**
     * Prune niche-first: the champion (best rate, most
     * observations) of every niche always survives;
     * only then are the weakest extras dropped.
     */
    fun prune(stats: MutableMap<String, Stat>) {
        if (stats.size <= MAX_TRACKED) return
        val champions = stats.values
            .groupBy { it.niche }
            .values
            .map { group ->
                group.maxWithOrNull(
                    compareBy<Stat> { it.successRate }
                        .thenBy { it.observations },
                )!!.strategy
            }
            .toSet()
        val ranked = stats.values.sortedWith(
            compareByDescending<Stat> { it.strategy in champions }
                .thenByDescending { it.successRate }
                .thenByDescending { it.observations },
        )
        val keep = ranked.take(MAX_TRACKED)
            .map { it.strategy }.toSet()
        stats.keys.retainAll(keep)
    }

    /** Best known strategy overall, or null if unproven. */
    fun champion(
        strategies: List<String>,
        stats: Map<String, Stat>,
    ): String? = strategies
        .mapNotNull { stats[it] }
        .filter {
            it.successes >= 1.0 && it.failStreak == 0 &&
                it.lastSuccessMs > 0 &&
                System.currentTimeMillis() -
                it.lastSuccessMs in
                0..30L * 24 * 3600 * 1000
        }
        // Lower confidence bound-ish: one lucky success
        // must not outrank a proven strategy.
        .maxWithOrNull(
            compareBy<Stat> {
                it.successRate *
                    (it.observations /
                        (it.observations + 2.0))
            }.thenBy { it.lastSuccessMs },
        )?.strategy

    /**
     * Regime detector: search only on degradation.
     * A fresh champion with no failure streak is simply
     * re-proved alone (one probe); anything else earns
     * a full diverse search.
     */
    fun needsSearch(
        strategies: List<String>,
        stats: Map<String, Stat>,
        nowMs: Long,
    ): Boolean {
        val champ = champion(strategies, stats) ?: return true
        val stat = stats[champ] ?: return true
        if (stat.failStreak > 0) return true
        if (nowMs - stat.lastSuccessMs > CHAMPION_FRESH_MS) {
            return true
        }
        return stat.successRate < 0.5
    }

    /**
     * Probe order: Thompson sampling (Beta posterior per
     * strategy) with niche round-robin — the best sample
     * of each family first, then the runners-up — capped
     * at [MAX_PROBES_PER_SEARCH]. Unseen strategies get
     * the uniform prior, so exploration never dies, but
     * proven winners lead. [preferredNiches] (per-service
     * profile) break ties toward that service's family.
     * [operator] partitions the search into prior tiers
     * (see [operatorTier]): promoted strategies are
     * probed first (niche round-robin inside the tier),
     * deprioritized OOB last — with the probe cap that
     * normally keeps unproven OOB out of the search
     * entirely off MCI+IPv6, without banning it.
     */
    fun order(
        strategies: List<String>,
        stats: Map<String, Stat>,
        random: Random = Random.Default,
        preferredNiches: List<String> = emptyList(),
        operator: OperatorContext = OperatorContext(),
    ): List<String> {
        val valid = strategies.filter {
            ByeDpiStrategies.isAllowedStrategy(it)
        }
        val scored = valid.map { strategy ->
            val stat = stats[strategy]
            val sample = betaSample(
                (stat?.successes ?: 0.0) + 1.0,
                (stat?.failures ?: 0.0) + 1.0,
                random,
            )
            val nicheIdx =
                preferredNiches.indexOf(nicheOf(strategy))
            val nicheBoost = if (nicheIdx >= 0) {
                0.06 / (nicheIdx + 1)
            } else {
                0.0
            }
            // Just-failed cooldown (v0.7.39): order()
            // ignored failStreak, re-probing the dead
            // champion first.
            val cooldown = if (
                stat != null && stat.failStreak > 0 &&
                System.currentTimeMillis() -
                stat.lastFailureMs in 0..15 * 60_000L
            ) {
                0.25
            } else {
                0.0
            }
            Triple(
                strategy,
                sample + nicheBoost - cooldown,
                operatorTier(strategy, operator, stat),
            )
        }
        // Tier-major, niche round-robin inside each
        // tier: a promoted tier is exhausted (up to
        // the cap) before neutral strategies, and
        // deprioritized OOB only fills leftover slots.
        val tiers = scored.groupBy { it.third }
            .toSortedMap()
            .values
            .map { tier ->
                tier.groupBy { nicheOf(it.first) }
                    .values
                    .map { group ->
                        group.sortedByDescending {
                            it.second
                        }
                    }
                    .sortedByDescending {
                        it.first().second
                    }
            }
        val result = mutableListOf<String>()
        for (byNiche in tiers) {
            var round = 0
            while (result.size < minOf(
                    MAX_PROBES_PER_SEARCH, valid.size,
                )
            ) {
                var added = false
                for (group in byNiche) {
                    if (round < group.size &&
                        result.size < MAX_PROBES_PER_SEARCH
                    ) {
                        result += group[round].first
                        added = true
                    }
                }
                if (!added) break
                round++
            }
        }
        return result
    }

    /** Beta(a,b) sample via two gamma draws. */
    private fun betaSample(
        a: Double, b: Double, random: Random,
    ): Double {
        val x = gammaSample(a, random)
        val y = gammaSample(b, random)
        return if (x + y <= 0.0) 0.5 else x / (x + y)
    }

    /** Marsaglia–Tsang gamma sampler (shape >= 1 here). */
    private fun gammaSample(
        shape: Double, random: Random,
    ): Double {
        if (shape < 1.0) {
            val u = random.nextDouble().coerceAtLeast(1e-12)
            return gammaSample(shape + 1.0, random) *
                Math.pow(u, 1.0 / shape)
        }
        val d = shape - 1.0 / 3.0
        val c = 1.0 / sqrt(9.0 * d)
        while (true) {
            var x = gaussian(random)
            var v = 1.0 + c * x
            if (v <= 0.0) continue
            v = v * v * v
            val u = random.nextDouble().coerceAtLeast(1e-12)
            x *= x
            if (u < 1.0 - 0.0331 * x * x ||
                ln(u) < 0.5 * x * x + d * (1.0 - v + ln(v))
            ) {
                return d * v
            }
        }
    }

    private fun gaussian(random: Random): Double {
        var u: Double
        var v: Double
        var s: Double
        do {
            u = random.nextDouble() * 2.0 - 1.0
            v = random.nextDouble() * 2.0 - 1.0
            s = u * u + v * v
        } while (s >= 1.0 || s == 0.0)
        return u * sqrt(-2.0 * ln(s) / s)
    }

    // --- persistence (JSON in Prefs, per network) ---

    fun encode(stats: Map<String, Stat>): String {
        val array = JSONArray()
        for (stat in stats.values) {
            array.put(
                JSONObject()
                    .put("s", stat.strategy)
                    .put("ok", stat.successes)
                    .put("bad", stat.failures)
                    .put("lok", stat.lastSuccessMs)
                    .put("lbad", stat.lastFailureMs)
                    .put("streak", stat.failStreak),
            )
        }
        return array.toString()
    }

    fun decode(json: String?): MutableMap<String, Stat> {
        val result = mutableMapOf<String, Stat>()
        if (json.isNullOrBlank()) return result
        return try {
            val array = JSONArray(json)
            for (i in 0 until array.length()) {
                val obj = array.optJSONObject(i) ?: continue
                val strategy = obj.optString("s")
                if (!ByeDpiStrategies.isAllowedStrategy(strategy)) {
                    continue
                }
                result[strategy] = Stat(
                    strategy = strategy,
                    successes = obj.optDouble("ok", 0.0)
                        .coerceIn(0.0, 10_000.0),
                    failures = obj.optDouble("bad", 0.0)
                        .coerceIn(0.0, 10_000.0),
                    lastSuccessMs = obj.optLong("lok", 0L),
                    lastFailureMs = obj.optLong("lbad", 0L),
                    failStreak = obj.optInt("streak", 0)
                        .coerceIn(0, 100),
                )
            }
            prune(result)
            result
        } catch (_: Exception) {
            mutableMapOf()
        }
    }
}
