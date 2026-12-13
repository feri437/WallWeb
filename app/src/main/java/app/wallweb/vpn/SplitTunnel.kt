package app.wallweb.vpn

import android.content.pm.PackageManager
import android.net.VpnService

/**
 * Per-app split tunneling (Settings).
 *
 * Three modes, persisted in [Prefs]:
 * - [Mode.ALL]: every app rides the TUN (the old behaviour).
 * - [Mode.BYPASS]: picked apps go direct
 *   ([VpnService.Builder.addDisallowedApplication]),
 *   everything else rides the TUN.
 * - [Mode.ONLY]: only picked apps ride the TUN
 *   ([VpnService.Builder.addAllowedApplication]),
 *   everything else goes direct.
 *
 * Bypass and Only keep separate pick lists, so flipping
 * the mode never throws the other list away.
 *
 * Empty pick list = ALL in both modes (fail toward
 * protection, never toward a silent leak): Android has
 * no "allow nobody" TUN — adding no allowed app means
 * every app rides it — and the Settings summary says so
 * plainly until an app is picked.
 *
 * The picker lists launcher apps only (MAIN/LAUNCHER
 * query + <queries> in the manifest): no
 * QUERY_ALL_PACKAGES, so no Play restricted-permission
 * declaration is needed. Apps without a launcher entry
 * cannot be picked; a picked app that is later
 * uninstalled is skipped at apply time (logged) and
 * stays visible in the picker so it can be unpicked.
 *
 * Session snapshot: [captureSession] runs with the
 * service's other session snapshots at connect, so a
 * mid-session Settings change applies on the NEXT
 * connect (the UI toast says so) and every TUN rebuild
 * inside the session — failover, internal reconnect,
 * kill-switch placeholder — keeps the same split.
 */
object SplitTunnel {

    enum class Mode { ALL, BYPASS, ONLY }

    data class Config(
        val mode: Mode,
        val bypassApps: Set<String>,
        val onlyApps: Set<String>,
    ) {
        /** Picks for the active mode (empty in ALL). */
        val pickedApps: Set<String>
            get() = when (mode) {
                Mode.ALL -> emptySet()
                Mode.BYPASS -> bypassApps
                Mode.ONLY -> onlyApps
            }
    }

    @Volatile
    private var sessionConfig: Config? = null

    fun fromPrefs(): Config = Config(
        mode = when (Prefs.splitTunnelMode) {
            "bypass" -> Mode.BYPASS
            "only" -> Mode.ONLY
            else -> Mode.ALL
        },
        bypassApps = Prefs.splitTunnelBypassApps,
        onlyApps = Prefs.splitTunnelOnlyApps,
    )

    /** Snapshot the persisted choice for this session. */
    fun captureSession() {
        sessionConfig = fromPrefs()
    }

    /** Session over: drop the snapshot so a TUN built
     *  before the next capture (kill-switch placeholder
     *  armed ahead of a fresh connect) honours the
     *  current Settings choice, not the last session's. */
    fun clearSession() {
        sessionConfig = null
    }

    /** Session snapshot once captured, else live prefs
     *  (first TUN of a process that never captured —
     *  e.g. a placeholder armed before any connect —
     *  still honours the user's stored choice). */
    fun current(): Config = sessionConfig ?: fromPrefs()

    /**
     * Apply the split to one TUN [builder]. EVERY TUN
     * builder goes through here (main, Tor, DNS-only,
     * kill-switch placeholder, OpenVPN/SSTP/SoftEther
     * winner) so no route can silently ignore it.
     * Probe TUNs are the one exception: they allow only
     * our own package by design and callers keep that.
     *
     * [ownRidesTunnel] is the route's existing own-app
     * policy: main/Tor/DNS-only/placeholder exclude our
     * package so cores and probes never loop into the
     * TUN; the volunteer routes keep our package inside
     * (transport socket is protect()ed) so the HTTPS
     * proof/monitor really rides the tunnel. In ONLY
     * mode that means our package is added to the
     * allowed list on those routes, and left out (=
     * direct, with everything unpicked) on the others.
     *
     * Returns false only when our own exclusion was
     * required and failed — the caller must fail the
     * establish instead of building a looping tunnel
     * (the pre-split behaviour). Picked apps that are
     * gone (uninstalled) are skipped, never fatal.
     */
    fun apply(
        builder: VpnService.Builder,
        ownPackage: String,
        ownRidesTunnel: Boolean,
        route: String,
    ): Boolean {
        val config = current()
        val picked = config.pickedApps - ownPackage
        var applied = 0
        var skipped = 0
        fun add(packageName: String, allowed: Boolean): Boolean =
            try {
                if (allowed) {
                    builder.addAllowedApplication(packageName)
                } else {
                    builder.addDisallowedApplication(packageName)
                }
                true
            } catch (_: PackageManager.NameNotFoundException) {
                false
            }

        val effective = when {
            config.mode == Mode.ALL -> Mode.ALL
            picked.isEmpty() -> Mode.ALL
            else -> config.mode
        }
        when (effective) {
            Mode.ALL, Mode.BYPASS -> {
                if (!ownRidesTunnel && !add(ownPackage, allowed = false)) {
                    DiagLog.log(
                        "split-tunnel own exclusion failed",
                        "route=$route",
                    )
                    return false
                }
                if (effective == Mode.BYPASS) {
                    for (pkg in picked) {
                        if (add(pkg, allowed = false)) {
                            applied++
                        } else {
                            skipped++
                        }
                    }
                }
            }
            Mode.ONLY -> {
                for (pkg in picked) {
                    if (add(pkg, allowed = true)) {
                        applied++
                    } else {
                        skipped++
                    }
                }
                if (applied == 0) {
                    // Every pick is gone: no allowed app
                    // was added, so this TUN would carry
                    // EVERY app while claiming "only
                    // picked". Fall back to ALL honestly
                    // (own-app policy included) and log.
                    DiagLog.log(
                        "split-tunnel only picks all missing, " +
                            "falling back to all apps",
                        "route=$route picked=${picked.size}",
                    )
                    if (!ownRidesTunnel &&
                        !add(ownPackage, allowed = false)
                    ) {
                        return false
                    }
                } else if (ownRidesTunnel) {
                    // Proof/monitor traffic must ride this
                    // TUN (see ownRidesTunnel above); a
                    // failure here only loses the proof,
                    // not the user's split, so it is not
                    // fatal — the proof failure surfaces
                    // through the normal route checks.
                    if (!add(ownPackage, allowed = true)) {
                        DiagLog.log(
                            "split-tunnel own allow failed",
                            "route=$route",
                        )
                    }
                }
            }
        }
        if (config.mode != Mode.ALL) {
            DiagLog.log(
                "split-tunnel applied",
                "route=$route mode=${config.mode} " +
                    "picked=${picked.size} applied=$applied " +
                    "skipped=$skipped ownRides=$ownRidesTunnel",
            )
        }
        return true
    }
}
