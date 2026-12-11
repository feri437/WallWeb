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
)

object VpnState {
    private val _state = MutableStateFlow(ConnectionState.DISCONNECTED)
    val state: StateFlow<ConnectionState> = _state

    private val _info = MutableStateFlow(ConnectionInfo())
    val info: StateFlow<ConnectionInfo> = _info

    fun set(state: ConnectionState) {
        _state.value = state
        if (state == ConnectionState.DISCONNECTED) {
            _info.value = _info.value.copy(
                methodNameRes = null, pingMs = null,
                stage = ConnectStage.NONE, bytesUp = 0, bytesDown = 0,
                upBps = 0, downBps = 0,
                attemptMethodRes = null, attemptIndex = 0, attemptTotal = 0,
                exitCountry = null, dnsOnly = false, dnsServiceName = null,
                awaitingChoice = false, torBootstrapPct = null,
                noticeRes = null, noticeArgRes = null, probeResults = emptyList(),
            )
        }
    }

    fun setInfo(info: ConnectionInfo) {
        _info.value = info
    }

    fun updateInfo(transform: (ConnectionInfo) -> ConnectionInfo) {
        _info.value = transform(_info.value)
    }

    fun clearError() {
        if (_info.value.errorRes != null) {
            _info.value = _info.value.copy(errorRes = null)
        }
    }
}
