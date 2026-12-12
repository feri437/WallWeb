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
    val pingMs: Long? = null,
    val exitCountry: String? = null,
    val recommended: Boolean = false,
    val winner: Boolean = false,
    val failureReasonRes: Int? = null,
)

/** Single source of truth for connection state, observed by UI + service. */
data class ConnectionInfo(
    /** Plain-words method name resource, null when unknown/disconnected. */
    val methodNameRes: Int? = null,
    val pingMs: Long? = null,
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
)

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

    fun set(state: ConnectionState) {
        intentEpochCounter.incrementAndGet()
        _state.value = state
        if (state == ConnectionState.DISCONNECTED) {
            updateInfo { it.copy(
                methodNameRes = null, pingMs = null,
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
