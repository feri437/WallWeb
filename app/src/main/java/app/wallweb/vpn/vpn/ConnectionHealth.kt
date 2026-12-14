package app.wallweb.vpn.vpn

/**
 * Anti-flapping health FSM (v1.0.21, Mirrly idea,
 * clean-room). The monitor already needs several bad
 * samples before failover; this adds a hold window on
 * top for DEGRADED-only verdicts (bad ping / failed
 * probes while the tunnel itself is alive): the first
 * degraded verdict only arms the window, and failover
 * escalates only if the tunnel is still degraded after
 * it. A momentary dip that recovers inside the window
 * never restarts anything.
 *
 * Real death (core process gone, TUN reader dead,
 * tunnel probe dead) bypasses the hold completely —
 * sudden-disconnect detection stays as fast as before.
 */
class ConnectionHealth(
    private val holdMs: Long = HOLD_MS,
    private val recoverCleanMs: Long = RECOVER_CLEAN_MS,
) {
    enum class State { NORMAL, DEGRADED, RECOVERING }

    var state: State = State.NORMAL
        private set
    private var degradedSinceMs: Long = 0L
    private var cleanSinceMs: Long = 0L

    /** A good probe sample. */
    fun onGood(nowMs: Long) {
        when (state) {
            State.DEGRADED -> {
                state = State.RECOVERING
                cleanSinceMs = nowMs
            }
            State.RECOVERING -> {
                if (nowMs - cleanSinceMs >= recoverCleanMs) {
                    state = State.NORMAL
                    degradedSinceMs = 0L
                    cleanSinceMs = 0L
                }
            }
            State.NORMAL -> Unit
        }
    }

    /**
     * A degraded verdict from the monitor. Returns true
     * when failure has been sustained past the hold
     * window and failover may escalate; false while the
     * dip is still inside its hold window.
     */
    fun onDegraded(nowMs: Long): Boolean {
        return when (state) {
            State.NORMAL, State.RECOVERING -> {
                state = State.DEGRADED
                degradedSinceMs = nowMs
                cleanSinceMs = 0L
                false
            }
            State.DEGRADED ->
                nowMs - degradedSinceMs >= holdMs
        }
    }

    /** Real tunnel death: escalate at once, no hold. */
    fun onDead(): Boolean {
        state = State.DEGRADED
        return true
    }

    /** New session / failover completed: start clean. */
    fun reset() {
        state = State.NORMAL
        degradedSinceMs = 0L
        cleanSinceMs = 0L
    }

    companion object {
        /** One monitor cycle is ~10 s; hold spans ~2. */
        const val HOLD_MS = 18_000L
        const val RECOVER_CLEAN_MS = 20_000L
    }
}
