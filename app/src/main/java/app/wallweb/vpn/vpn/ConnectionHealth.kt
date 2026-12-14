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
            State.NORMAL -> {
                state = State.DEGRADED
                degradedSinceMs = nowMs
                cleanSinceMs = 0L
                false
            }
            State.RECOVERING -> {
                // Brief good sample inside a mostly-bad
                // stretch (audit 125): keep the
                // accumulated degraded time, excluding
                // only the clean interval. Resetting
                // the hold here let an intermittent
                // bad/good/bad pattern postpone
                // failover forever.
                if (degradedSinceMs > 0L &&
                    cleanSinceMs > 0L
                ) {
                    degradedSinceMs +=
                        (nowMs - cleanSinceMs)
                            .coerceAtLeast(0L)
                } else {
                    degradedSinceMs = nowMs
                }
                state = State.DEGRADED
                cleanSinceMs = 0L
                nowMs - degradedSinceMs >= holdMs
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
