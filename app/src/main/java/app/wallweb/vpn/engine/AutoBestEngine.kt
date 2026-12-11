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
 * Policy:
 * - Remembered winner for this network (7-day expiry) goes first with a
 *   short budget; if it works, connect immediately.
 * - Otherwise candidates are tried in order; a success with ping below
 *   [AutoBestPolicy.GOOD_ENOUGH_PING_MS] is accepted at once, otherwise
 *   successes are scored (latency-dominated, throughput tie-break).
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
)

object Candidates {
    val masqueH3 = Candidate(
        "masque_h3", CandidateKind.MASQUE_H3, R.string.method_masque,
        listOf("--masque", "--h3"),
    )
    val masqueH2 = Candidate(
        "masque_h2", CandidateKind.MASQUE_H2, R.string.method_masque,
        listOf("--masque", "--h2", "--fragment"),
    )
    val wireGuard = Candidate(
        "wg", CandidateKind.WIREGUARD, R.string.method_wg,
        listOf("--wg"),
    )
    val goolForeign = Candidate(
        "gool", CandidateKind.GOOL_FOREIGN, R.string.method_foreign,
        listOf("--gool"), exitLoc = "!IR",
    )
    val mimForeign = Candidate(
        "mim", CandidateKind.MIM_FOREIGN, R.string.method_foreign,
        listOf("--mim"), exitLoc = "!IR",
    )
    val masqueForeign = Candidate(
        "masque_foreign", CandidateKind.MASQUE_H3, R.string.method_foreign,
        listOf("--masque", "--h3"), exitLoc = "!IR",
    )

    /** VPN Gate via OpenVPN3 — candidate route once the core lands (phase 3). */
    val openVpnGate = Candidate(
        "openvpn_vpngate", CandidateKind.OPENVPN_VPNGATE, R.string.method_openvpn,
        emptyList(), available = false,
    )

    val all: List<Candidate> =
        listOf(masqueH3, masqueH2, wireGuard, goolForeign, mimForeign, masqueForeign, openVpnGate)

    fun byId(id: String?): Candidate? = all.firstOrNull { it.id == id }

    /** Ordered candidate list for a location + manual mode selection. */
    fun forSelection(location: LocationKind, mode: WarpMode): List<Candidate> {
        if (location == LocationKind.FOREIGN) {
            return when (mode) {
                WarpMode.WIREGUARD -> listOf(goolForeign)
                WarpMode.MASQUE -> listOf(mimForeign, masqueForeign)
                WarpMode.AUTO -> listOf(goolForeign, mimForeign, masqueForeign)
            }
        }
        return when (mode) {
            WarpMode.WIREGUARD -> listOf(wireGuard)
            WarpMode.MASQUE -> listOf(masqueH3, masqueH2)
            WarpMode.AUTO -> listOf(masqueH3, masqueH2, wireGuard)
        }
    }
}

data class ProbeResult(
    val candidate: Candidate,
    val success: Boolean,
    val latencyMs: Long = Long.MAX_VALUE,
    val throughputKbps: Long = 0,
    val exitCountry: String? = null,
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
    const val REMEMBERED_BUDGET_MS: Long = 45_000

    /** Budget per fresh candidate (first connect incl. registration + scan). */
    const val CANDIDATE_BUDGET_MS: Long = 90_000

    /** Overall cap for one connect attempt across candidates. */
    const val TOTAL_BUDGET_MS: Long = 300_000
}
