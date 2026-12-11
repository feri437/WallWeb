package app.wallweb.vpn.engine

import androidx.annotation.StringRes
import app.wallweb.vpn.LocationKind
import app.wallweb.vpn.R
import app.wallweb.vpn.WarpMode

/**
 * "Auto best" engine: automatically finds the best connection method for the
 * user (best ping + speed) — Farham's explicit requirement.
 *
 * Candidates are Aether transports. Aether's own endpoint scanning (--scan)
 * runs inside each candidate; the app probes candidates on top by starting
 * the core with the candidate's args and measuring a real HTTPS request
 * through its SOCKS5 (latency + quick throughput sample).
 *
 * Policy (v0.2.2, after Farham's Outside-Iran hang):
 * - Every route has a hard per-route budget and the whole connect has an
 *   overall deadline; nothing probes silently for minutes.
 * - First success wins immediately. (v0.2.1 kept probing other routes for
 *   a better score after a success, stopped the working tunnel, then had
 *   to restart it — slow and could lose the connection entirely.)
 * - Remembered winner for this network (7-day expiry) goes first with a
 *   short budget; if it works, connect immediately.
 * - Outside Iran: nested routes (--gool, then --mim) get a bounded window;
 *   if neither produces a foreign exit, fall back to WARP nearest and say
 *   so plainly instead of hanging on "Finding the best connection…".
 * - Failover: tunnel drop or ping >800 ms for 3 samples -> next candidate.
 * - Manual Settings mode (Auto/WireGuard/MASQUE) always restricts the list.
 */
enum class CandidateKind { MASQUE_H3, MASQUE_H2, WIREGUARD, GOOL_FOREIGN, MIM_FOREIGN, OPENVPN_VPNGATE }

data class Candidate(
    val id: String,
    val kind: CandidateKind,
    @StringRes val plainNameRes: Int,
    /** Aether CLI args for this candidate. */
    val aetherArgs: List<String>,
    /** Optional --exit-loc filter (foreign-exit location). */
    val exitLoc: String? = null,
    /** False until the route's core is embedded (OpenVPN: phase 3). */
    val available: Boolean = true,
    /** Hard budget for this route's probe (first connect incl. registration). */
    val budgetMs: Long = AutoBestPolicy.CANDIDATE_BUDGET_MS,
    /** True for nested foreign-exit routes (must prove a non-IR exit). */
    val foreignExit: Boolean = false,
)

object Candidates {
    val masqueH3 = Candidate(
        "masque_h3", CandidateKind.MASQUE_H3, R.string.method_masque,
        listOf("--masque", "--h3"), budgetMs = 40_000,
    )
    val masqueH2 = Candidate(
        "masque_h2", CandidateKind.MASQUE_H2, R.string.method_masque,
        listOf("--masque", "--h2", "--fragment"), budgetMs = 40_000,
    )
    val wireGuard = Candidate(
        "wg", CandidateKind.WIREGUARD, R.string.method_wg,
        listOf("--wg"), budgetMs = 40_000,
    )
    val goolForeign = Candidate(
        "gool", CandidateKind.GOOL_FOREIGN, R.string.method_foreign,
        listOf("--gool"), exitLoc = "!IR", budgetMs = 60_000, foreignExit = true,
    )
    val mimForeign = Candidate(
        "mim", CandidateKind.MIM_FOREIGN, R.string.method_foreign,
        listOf("--mim"), exitLoc = "!IR", budgetMs = 60_000, foreignExit = true,
    )
    // NOTE: no plain-MASQUE + --exit-loc '!IR' candidate. --exit-loc only
    // filters the finished tunnel (checked before SOCKS5 serves, dropped
    // and retried internally); a plain nearest tunnel from Iran exits in
    // IR, so that candidate can never pass and just burns its whole budget
    // in silence -- a big part of the v0.2.1 Outside-Iran hang. Only the
    // nested routes (--gool/--mim) actually change the exit country.

    /** VPN Gate via OpenVPN3 — candidate route once the core lands (phase 3). */
    val openVpnGate = Candidate(
        "openvpn_vpngate", CandidateKind.OPENVPN_VPNGATE, R.string.method_openvpn,
        emptyList(), available = false,
    )

    val all: List<Candidate> =
        listOf(masqueH3, masqueH2, wireGuard, goolForeign, mimForeign, openVpnGate)

    fun byId(id: String?): Candidate? = all.firstOrNull { it.id == id }

    /** Ordered candidate list for a location + manual mode selection. */
    fun forSelection(location: LocationKind, mode: WarpMode): List<Candidate> {
        if (location == LocationKind.FOREIGN) {
            return when (mode) {
                WarpMode.WIREGUARD -> listOf(goolForeign)
                WarpMode.MASQUE -> listOf(mimForeign)
                WarpMode.AUTO -> listOf(goolForeign, mimForeign)
            }
        }
        return when (mode) {
            WarpMode.WIREGUARD -> listOf(wireGuard)
            WarpMode.MASQUE -> listOf(masqueH3, masqueH2)
            WarpMode.AUTO -> listOf(masqueH3, masqueH2, wireGuard)
        }
    }

    /**
     * Fallback ladder if the selected location's routes all fail.
     * Outside Iran falls back to WARP nearest (same manual mode); other
     * locations already are the nearest routes, so no second ladder.
     */
    fun fallbackFor(location: LocationKind, mode: WarpMode): List<Candidate> =
        if (location == LocationKind.FOREIGN) forSelection(LocationKind.WARP, mode)
        else emptyList()
}

data class ProbeResult(
    val candidate: Candidate,
    val success: Boolean,
    val latencyMs: Long = Long.MAX_VALUE,
    val throughputKbps: Long = 0,
    val exitCountry: String? = null,
    /** True when this winner came from the fallback ladder. */
    val fellBack: Boolean = false,
    /** Wall time from route start to proven tunnel (learning memory). */
    val connectDurationMs: Long = 0,
    /** Short plain reason when this route failed (results sheet). */
    @StringRes val failureReasonRes: Int? = null,
) {
    /** Lower is better: latency dominates, throughput breaks ties. */
    val score: Double
        get() = if (!success) Double.MAX_VALUE
        else latencyMs.toDouble() - (throughputKbps / 1024.0) * 10.0
}

/** Per-network memory + failover policy constants. */
object AutoBestPolicy {
    /** Remembered winner expires after 7 days. */
    const val MEMORY_EXPIRY_MS: Long = 7L * 24 * 60 * 60 * 1000

    /** Failover triggers: tunnel drop, or ping above this for 3 samples. */
    const val FAILOVER_PING_MS: Long = 800
    const val FAILOVER_SAMPLES: Int = 3

    /** A success faster than this is accepted without probing the rest. */
    const val GOOD_ENOUGH_PING_MS: Long = 350

    /** Budget for the remembered winner (quick reconnect path). */
    const val REMEMBERED_BUDGET_MS: Long = 30_000

    /** Default budget per fresh candidate (first connect incl. registration). */
    const val CANDIDATE_BUDGET_MS: Long = 40_000

    /** Overall cap for one connect attempt, fallback ladder included. */
    const val TOTAL_BUDGET_MS: Long = 180_000

    /**
     * Outside-Iran primary window: nested routes must prove a foreign exit
     * within this long, then the WARP-nearest fallback takes over (the
     * remaining total budget is reserved for it).
     */
    const val FOREIGN_PRIMARY_BUDGET_MS: Long = 120_000
}
