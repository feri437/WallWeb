package app.wallweb.vpn.engine

import androidx.annotation.StringRes
import app.wallweb.vpn.R

/**
 * "Auto best" engine: automatically finds the best connection method for the
 * user (best ping + speed). First-class feature, designed phase 1, real
 * probing lands with core integration in phase 2.
 *
 * How it will work (phase 2):
 * 1. Candidates = Aether transports/endpoints (MASQUE HTTP/3, MASQUE HTTP/2,
 *    WireGuard, nested/gool foreign exit), later Psiphon/Tor/ByeDPI. Aether's
 *    own endpoint scanning (--scan) runs inside each candidate; the app
 *    probes candidates on top of it.
 * 2. On connect in Auto mode: probe candidates (handshake success, latency,
 *    quick throughput sample), score them, connect with the winner. UI shows
 *    «در حال پیدا کردن بهترین اتصال…» and then names the winner in plain words.
 * 3. Remember the best per network (Wi-Fi SSID / mobile carrier) so repeat
 *    connects start from the known winner and only re-probe on network
 *    change or quality degradation. Automatic failover to next-best if the
 *    tunnel drops or ping spikes.
 * 4. Manual override stays in Settings (Auto / WireGuard / MASQUE). Home
 *    shows current method + ping.
 */
enum class CandidateKind { MASQUE_H3, MASQUE_H2, WIREGUARD, GOOL_FOREIGN, PSIPHON, TOR, BYEDPI }

data class Candidate(
    val id: String,
    val kind: CandidateKind,
    @StringRes val plainNameRes: Int,
    /** Aether CLI args for this candidate (phase 2). Empty for non-Aether. */
    val aetherArgs: List<String> = emptyList(),
    val available: Boolean = true,
)

object Candidates {
    val all: List<Candidate> = listOf(
        Candidate(
            "masque_h3", CandidateKind.MASQUE_H3, R.string.method_masque,
            listOf("--masque", "--h3"),
        ),
        Candidate(
            "masque_h2", CandidateKind.MASQUE_H2, R.string.method_masque,
            listOf("--masque", "--h2", "--fragment"),
        ),
        Candidate(
            "wg", CandidateKind.WIREGUARD, R.string.method_wg,
            listOf("--wg"),
        ),
        Candidate(
            "gool", CandidateKind.GOOL_FOREIGN, R.string.method_foreign,
            listOf("--gool"),
        ),
        Candidate("psiphon", CandidateKind.PSIPHON, R.string.loc_psiphon, available = false),
        Candidate("tor", CandidateKind.TOR, R.string.loc_tor, available = false),
        Candidate("byedpi", CandidateKind.BYEDPI, R.string.method_byedpi, available = false),
    )

    fun available(): List<Candidate> = all.filter { it.available }
}

data class ProbeResult(
    val candidate: Candidate,
    val success: Boolean,
    val latencyMs: Long = Long.MAX_VALUE,
    val throughputKbps: Long = 0,
) {
    /**
     * Lower is better. Latency dominates (users feel ping first);
     * throughput breaks ties. Failed probes sort last.
     */
    val score: Double
        get() = if (!success) Double.MAX_VALUE
        else latencyMs.toDouble() - (throughputKbps / 1024.0) * 10.0
}

interface BestConnectionEngine {
    /** Probe [candidates] and return results best-first. Phase 2: real probes. */
    suspend fun probe(candidates: List<Candidate>): List<ProbeResult>

    /** Pick the winner for [networkKey], using remembered best when fresh. */
    suspend fun pickBest(networkKey: String): ProbeResult?
}

/** Per-network memory of the winning candidate (fast repeat connects). */
object NetworkMemory {
    // Stored via Prefs in phase 2 wiring: key = SSID/carrier, value =
    // candidateId + timestamp + last latency. Entries expire after 7 days
    // or when a connect with the remembered winner fails twice.
    const val EXPIRY_MS: Long = 7L * 24 * 60 * 60 * 1000

    /** Failover triggers: tunnel drop, or ping above this for 3 samples. */
    const val FAILOVER_PING_MS: Long = 800
    const val FAILOVER_SAMPLES: Int = 3
}
