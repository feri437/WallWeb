package app.wallweb.vpn

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow

enum class ConnectionState { DISCONNECTED, CONNECTING, CONNECTED }

/** Plain-words stage shown while connecting. */
enum class ConnectStage {
    FINDING_BEST, CONNECTING, BYEDPI_PROBING, TRYING_ROUTE, FALLBACK,
    AWAITING_CHOICE, TOR_BRIDGES, TOR_STARTING, TOR_BOOTSTRAP, NONE,
}

/** One tested method/route shown to the user with its ping. */
data class RouteProbeUi(
    val candidateId: String,
    val methodNameRes: Int,
    val success: Boolean,
    /** Median in-tunnel HTTPS real delay at [pingMeasuredAtMs]. */
    val pingMs: Long? = null,
    val pingMeasuredAtMs: Long = 0,
    val exitCountry: String? = null,
    /** Exit-IP risk 0..100 (lower cleaner), null unknown. */
    val ipRiskScore: Int? = null,
    val recommended: Boolean = false,
    val winner: Boolean = false,
    val failureReasonRes: Int? = null,
)

/**
 * THE current-ping state (single source of truth): every
 * surface — home button/stats/method line, tested-methods
 * winner row, notification, diagnostics — reads this one
 * value+timestamp. [realDelayMs] is ONLY a median of real
 * HTTPS requests through the live tunnel; TCP-connect RTT
 * is a different metric and is never stored here (it used
 * to be, alternating with cold-HTTPS proof time under the
 * same "ping" label: 1601 ms, then 156 ms, same tunnel).
 * Unmeasured or older than [FRESH_MS] reads as null, so
 * surfaces show — instead of a stale number as current.
 */
data class PingState(
    val realDelayMs: Long? = null,
    val measuredAtMs: Long = 0,
    val samples: Int = 0,
) {
    fun ageMs(nowMs: Long = System.currentTimeMillis()): Long =
        if (measuredAtMs > 0) nowMs - measuredAtMs else Long.MAX_VALUE

    /** The value only while it is a current measurement. */
    fun freshMs(nowMs: Long = System.currentTimeMillis()): Long? =
        realDelayMs?.takeIf {
            it in 1..600_000 && measuredAtMs > 0 &&
                ageMs(nowMs) in -60_000..FRESH_MS
        }

    companion object {
        /** Monitor cadence is 10 s active / 30 s stable /
         *  60-90 s battery+screen-off; past this with no
         *  successful re-measure the number is history. */
        const val FRESH_MS: Long = 150_000

        /** Build from a probe result; sentinel/out-of-range
         *  latency (unmeasured) becomes the empty state. */
        fun of(ms: Long, measuredAtMs: Long, samples: Int = 0): PingState =
            if (ms in 1..600_000 && measuredAtMs > 0) {
                PingState(ms, measuredAtMs, samples)
            } else {
                PingState()
            }
    }
}

/** Single source of truth for connection state, observed by UI + service. */
data class ConnectionInfo(
    /** Plain-words method name resource, null when unknown/disconnected. */
    val methodNameRes: Int? = null,
    /** Current real-delay ping; see [PingState]. */
    val ping: PingState = PingState(),
    val stage: ConnectStage = ConnectStage.NONE,
    /** One-shot error message resource (UI shows + clears). */
    val errorRes: Int? = null,
    val bytesUp: Long = 0,
    val bytesDown: Long = 0,
    /** Live throughput (bytes/sec), updated once a second while connected. */
    val upBps: Long = 0,
    val downBps: Long = 0,
    /** Route currently being tried while connecting (visible progress). */
    val attemptMethodRes: Int? = null,
    val attemptIndex: Int = 0,
    val attemptTotal: Int = 0,
    /** Plain notice that stays visible (e.g. fell back to WARP nearest). */
    val noticeRes: Int? = null,
    /** Optional string-resource argument for [noticeRes] (method name). */
    val noticeArgRes: Int? = null,
    val exitCountry: String? = null,
    /** True when connected in lightweight DNS-only mode (no full tunnel). */
    val dnsOnly: Boolean = false,
    val dnsServiceName: String? = null,
    /** Tor bootstrap percent while connecting via Tor, else null. */
    val torBootstrapPct: Int? = null,
    /** Methods tested during this connect, with pings (winner marked). */
    val probeResults: List<RouteProbeUi> = emptyList(),
    /** True while waiting for the user to pick a tested method. */
    val awaitingChoice: Boolean = false,
    /** Wall time the current session connected (notification chronometer). */
    val connectedSinceMs: Long = 0,
    /** True during auto-reconnect/failover (notification + Home state). */
    val reconnecting: Boolean = false,
    val reconnectAttempt: Int = 0,
    val reconnectTotal: Int = 0,
) {
    /** Fresh current ping or null (unmeasured/stale -> —). */
    val pingMs: Long? get() = ping.freshMs()
}

object VpnState {
    private val _state = MutableStateFlow(ConnectionState.DISCONNECTED)
    val state: StateFlow<ConnectionState> = _state

    private val _info = MutableStateFlow(ConnectionInfo())
    val info: StateFlow<ConnectionInfo> = _info

    // Intent epoch (v0.7.9): bumped on EVERY set(), even to
    // the same value, so a waiter can tell "user connected
    // then stopped during my wait" (back to DISCONNECTED)
    // from "nothing happened". Pending-consent restore
    // captures it before its catalog wait and aborts if it
    // moved — a stale auto-connect must not override the
    // user's newer intent.
    private val intentEpochCounter =
        java.util.concurrent.atomic.AtomicLong(0)
    val intentEpoch: Long get() = intentEpochCounter.get()

    /** THE DNS-only-active definition: Settings button and
     *  Protocols card must agree. CONNECTING is not active
     *  yet (Protocols used to badge it On while Settings
     *  still showed «connecting»). */
    fun dnsOnlyActive(): Boolean = _info.value.dnsOnly &&
        _state.value == ConnectionState.CONNECTED

    // Serialized (service-lifecycle audit): a stop racing
    // a late CONNECTED publish must not interleave the
    // state/info halves of two transitions.
    @Synchronized
    fun set(state: ConnectionState) {
        val previous = _state.value
        intentEpochCounter.incrementAndGet()
        if (state == ConnectionState.DISCONNECTED) {
            // Clear BEFORE publishing the state: a state
            // collector reading info in the same frame
            // must never see the dead session's method/
            // ping/bytes under DISCONNECTED. errorRes is
            // preserved on purpose (one-shot failure).
            updateInfo { it.copy(
                methodNameRes = null, ping = PingState(),
                stage = ConnectStage.NONE, bytesUp = 0, bytesDown = 0,
                upBps = 0, downBps = 0,
                attemptMethodRes = null, attemptIndex = 0, attemptTotal = 0,
                exitCountry = null, dnsOnly = false, dnsServiceName = null,
                awaitingChoice = false, torBootstrapPct = null,
                connectedSinceMs = 0, reconnecting = false,
                reconnectAttempt = 0, reconnectTotal = 0,
                noticeRes = null, noticeArgRes = null, probeResults = emptyList(),
            ) }
        }
        // Error ownership (inter-section sync audit): a
        // fresh attempt (DISCONNECTED -> CONNECTING) and a
        // landed session (-> CONNECTED) clear the previous
        // error here, once, at the transition. Home used
        // to clearError() on every CONNECTING/CONNECTED
        // collect emission, which also wiped errors set
        // DURING connecting (shutdown recheck sets
        // CONNECTING + errorRes on purpose) and on every
        // rotation/tab return. CONNECTED -> CONNECTING
        // (reconnect) and CONNECTING -> CONNECTING
        // (recheck) keep the error the service just set.
        if ((state == ConnectionState.CONNECTING &&
                previous == ConnectionState.DISCONNECTED) ||
            (state == ConnectionState.CONNECTED &&
                previous != ConnectionState.CONNECTED)
        ) {
            updateInfo {
                if (it.errorRes == null) it
                else it.copy(errorRes = null)
            }
        }
        _state.value = state
    }

    fun setInfo(info: ConnectionInfo) {
        _info.value = info
    }

    // Atomic: monitor/stats/connect threads update concurrently;
    // plain read-modify-write lost updates (v0.3.8 audit).
    fun updateInfo(transform: (ConnectionInfo) -> ConnectionInfo) {
        while (true) {
            val current = _info.value
            if (_info.compareAndSet(current, transform(current))) return
        }
    }

    fun clearError() {
        // CAS via updateInfo: plain read-modify-write could clobber a
        // concurrent monitor/stats update (audit).
        updateInfo { if (it.errorRes == null) it else it.copy(errorRes = null) }
    }
}
