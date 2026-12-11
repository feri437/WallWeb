package app.wallweb.vpn

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow

enum class ConnectionState { DISCONNECTED, CONNECTING, CONNECTED }

/** Single source of truth for connection state, observed by UI + service. */
data class ConnectionInfo(
    /** Plain-words method name resource, null when unknown/disconnected. */
    val methodNameRes: Int? = null,
    val pingMs: Long? = null,
)

object VpnState {
    private val _state = MutableStateFlow(ConnectionState.DISCONNECTED)
    val state: StateFlow<ConnectionState> = _state

    private val _info = MutableStateFlow(ConnectionInfo())
    val info: StateFlow<ConnectionInfo> = _info

    fun set(state: ConnectionState) {
        _state.value = state
        if (state == ConnectionState.DISCONNECTED) _info.value = ConnectionInfo()
    }

    fun setInfo(info: ConnectionInfo) {
        _info.value = info
    }
}
