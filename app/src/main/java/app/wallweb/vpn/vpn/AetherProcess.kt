package app.wallweb.vpn.vpn

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.util.Log
import app.wallweb.vpn.Config
import app.wallweb.vpn.DiagLog
import app.wallweb.vpn.NetworkIdentity
import app.wallweb.vpn.boundedLines
import app.wallweb.vpn.HttpBody
import app.wallweb.vpn.CrashLog
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext
import java.io.File
import java.net.HttpURLConnection
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.URL
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Runs the Aether core (WARP: MASQUE / WireGuard / nested foreign exit) as a
 * child process, PattNG-style: the binary ships as jniLibs/<abi>/libaether.so
 * and is exec'd from nativeLibraryDir (the only exec-allowed location).
 *
 * Identity files live in filesDir/aether/ and are NEVER wiped (Cloudflare
 * rate-limits re-registration). Readiness = a real HTTPS request through the
 * SOCKS5 listener succeeds (v2.5.0 binds the port before the tunnel is up,
 * so port-open proves nothing).
 */
class AetherProcess(private val context: Context) {

    @Volatile
    private var process: Process? = null

    // v0.7.16: processes we stopped on purpose. The old
    // expected=(process!==proc) check failed because
    // stop() keeps the reference until exit is confirmed,
    // so every user disconnect logged "exited
    // unexpectedly" in the error log.
    // Thread-safe (cores audit PART A): stopAsync's
    // thread, stop() and the log-drain thread all touch
    // this set; a plain WeakHashMap set can corrupt
    // under that race.
    private val intentionalStops: MutableSet<Process> =
        java.util.concurrent.ConcurrentHashMap.newKeySet()

    private val logLock = Any()
    private val recentLog = ArrayDeque<String>()

    // Log-drain generation (all-cores audit): a stopped
    // core's drain thread can still deliver buffered lines
    // after the next core started — polluting the fresh
    // tail, stamping tunnelValidatedAtMs for a core that
    // has not validated, and invalidating the NEW
    // carrier's lastconn cache. Only the current
    // generation may write or act; the tail of a stopped
    // core still lands until the next start bumps it.
    @Volatile
    private var logGeneration = 0

    val isRunning: Boolean
        get() = process?.let { runCatching { it.exitValue() }.isFailure } ?: false

    /** Identity of the current core process, for proof re-checks:
     *  a probe that succeeded against a previous core on the same
     *  SOCKS port must not prove the new candidate (audit). */
    val processToken: Any? get() = process

    /** When the current core logged its data-plane validation
     *  ("tunnel validated (end-to-end data confirmed)"), 0 =
     *  not yet. The line is info-level and the app runs the
     *  core at warning, so this is a bonus signal only — the
     *  primary validated signal is the SOCKS greeting, which
     *  the core only answers after validation (it binds the
     *  listener early but serves it late). Field log
     *  2026-12-13: h2 validated in the tail yet the route
     *  failed at the 75 s budget — validation landed too
     *  late for the proof poll to fit, so awaitReady now
     *  grants a bounded proof grace once validated. */
    @Volatile
    var tunnelValidatedAtMs: Long = 0
        private set

    /** Last log lines from the core, for diagnostics. */
    fun logTail(): List<String> = synchronized(logLock) { recentLog.toList() }

    fun binaryFile(): File = File(context.applicationInfo.nativeLibraryDir, "libaether.so")

    fun identityDir(): File = File(context.filesDir, "aether").apply { mkdirs() }

    /**
     * Start the core with [modeArgs] (e.g. --masque --h3). Returns false if the
     * binary is missing/not executable. Does not wait for tunnel readiness.
     */
    @Synchronized
    fun start(
        modeArgs: List<String>,
        exitLoc: String? = null,
        scanMode: String = "turbo",
    ): Boolean {
        stop()
        if (isRunning) {
            // Old core survived destroy+destroyForcibly: starting a
            // second core on the same SOCKS port would bind-fail or,
            // worse, the old core would answer the new candidate's
            // proof probe. Fail honestly instead.
            DiagLog.log("aether start aborted", "previous core still running")
            return false
        }
        // Fresh log per core (v0.7.7): recentLog was never
        // cleared, so a failed candidate's tail (shown in
        // diagnostics / "all routes failed") mixed lines
        // from every previous core and misled the read.
        logGeneration++
        synchronized(logLock) { recentLog.clear() }
        // SNI rotation evidence from the previous core
        // (captured BEFORE the validated/proven state
        // resets — tunnelValidatedAtMs used to be zeroed
        // first, so prevValidated was always false and a
        // validated-but-unproven SNI rotated away).
        val prevSniProven = sessionProven
        val prevSni = lastMasqueSni
        val prevSniKey = lastNetworkKey
        val prevValidated = tunnelValidatedAtMs > 0
        tunnelValidatedAtMs = 0
        // New core, nothing proven yet (stop() above
        // already snapshotted the previous session
        // under its own proven flag).
        sessionProven = false
        // Shared port with AmneziaWG: reap either orphan.
        if (!app.wallweb.vpn.CorePidFile.reapOrphanAny(
                context, Config.AETHER_SOCKS_PORT,
                listOf(
                    "aether" to "libaether.so",
                    "amneziawg" to "libamneziawg.so",
                ),
            )
        ) {
            DiagLog.log(
                "aether start aborted",
                "SOCKS port held by unknown owner",
            )
            return false
        }
        val binary = binaryFile()
        if (!binary.exists()) {
            Log.e(TAG, "Aether binary missing at ${binary.absolutePath}")
            CrashLog.note(
                "libaether.so missing at ${binary.absolutePath} " +
                    "abis=${android.os.Build.SUPPORTED_ABIS.joinToString(",")}"
            )
            return false
        }
        // MASQUE SNI per operator (Patt channel): pin
        // chatgpt.com on Irancell / unknown networks and
        // grok.com on MCI at every start, from the CURRENT
        // physical network — candidates and diagnostics
        // carry "--masque-sni auto" only as a placeholder.
        // Left as auto, the core's rotation can pick
        // www.cloudflare.com, cut on h2/IPv4. This one
        // rewrite covers the service ladder, the chain
        // hop and both diagnostics probes, and re-picks
        // after a network switch / failover restart.
        val snapshot = NetworkIdentity.snapshot(context)
        // SNI rotation (Narcic idea): autopilot-proven
        // name first, then the per-operator list. An
        // unproven MASQUE start on the same network
        // advances to the next name; a proven one stays.
        // www.cloudflare.com is never a candidate.
        val sniList = (listOfNotNull(
            app.wallweb.vpn.NetworkAutopilot
                .preferredSni(context, snapshot),
        ) + NetworkIdentity.masqueSniList(snapshot.operator))
            .distinct()
        val masqueMode = "--masque" in modeArgs ||
            "--mim" in modeArgs || "--gool" in modeArgs
        if (masqueMode) {
            sniRotationIndex = when {
                snapshot.key != prevSniKey || prevSni == null -> 0
                // Proven/validated name stays: tunnel-ended
                // clears sessionProven, and rotating away
                // from the name that just worked discards
                // it exactly when reconnect speed matters.
                prevSniProven || prevValidated ||
                    prevSni == lastProvenSni ->
                    sniList.indexOf(prevSni).coerceAtLeast(0)
                else -> (sniList.indexOf(prevSni) + 1)
                    .coerceAtLeast(1) % sniList.size
            }
        }
        val masqueSni = sniList[
            sniRotationIndex.coerceIn(0, sniList.lastIndex)
        ]
        // Only a MASQUE start may claim an SNI (1.1):
        // a WireGuard success used to mark an untested
        // MASQUE SNI proven and freeze rotation on it.
        if (masqueMode) lastMasqueSni = masqueSni
        lastStartWasMasque = masqueMode
        val effectiveArgs = withMasqueSni(modeArgs, masqueSni)
        if (effectiveArgs != modeArgs ||
            "--masque-sni" in effectiveArgs
        ) {
            DiagLog.log(
                "masque sni",
                "network=${snapshot.key} label=${snapshot.label} " +
                    "sni=$masqueSni",
            )
        }
        CrashLog.note(
            "starting Aether ${effectiveArgs.joinToString(" ")} exitLoc=$exitLoc " +
                "binary=${binary.length()}B exec=${binary.canExecute()}"
        )
        val dir = identityDir()
        // Endpoint cache: core persists last-good gateway ring in
        // aether-lastconn.toml and --quick-reconnect verifies+reuses it
        // (skipping the scan). One file is shared by all carriers and
        // a carrier mismatch is ignored/overwritten, so masque and
        // wireguard would clobber each other's cache. Keep a per-carrier
        // copy and restore it before start; snapshot on stop.
        val carrier = carrierOf(effectiveArgs)
        lastCarrier = carrier
        lastExitLoc = exitLoc
        lastNetworkKey = snapshot.key
        restoreLastConn(dir, carrier, exitLoc)
        val args = mutableListOf(
            binary.absolutePath,
        )
        args += effectiveArgs
        args += listOf(
            "--bind", "127.0.0.1:${Config.AETHER_SOCKS_PORT}",
            "--config", File(dir, "aether.toml").absolutePath,
            "--scan", scanMode,
            // IPv4 default (ACTIONABLE rank 1): announced
            // Iranian IPv6 collapsed ~98.5% and stayed near
            // zero; --dual wasted scan probes on dead v6
            // gateways. -4 is scan/connect family only —
            // gool's NAT64 hop still uses the tunnel's own
            // assigned IPv6 inside MASQUE.
            "-4",
            "--quick-reconnect",
            // Chosen DNS service (v0.7.13), not hardcoded
            // Cloudflare; Iranian services fall back to
            // Cloudflare inside the tunnel.
            "--dns", chosenDnsArg(),
            // warning, not info (v0.7.13): info logging
            // costs CPU/battery and floods the ring.
            "--log-level", "warning",
        )
        // v1.0.1: do NOT pass --exit-loc to the core.
        // Its settle step re-reads the exit itself and,
        // when that read fails ("exit location could
        // not be read"), tears down a validated tunnel
        // and reconnects in a loop for the whole route
        // budget (US/CA target log: 2-3 min per method,
        // never serving SOCKS). Exit policy is enforced
        // by the app proof instead (warp=on + exit
        // country / allowlist / target / RU-CN reject in
        // tryCandidateOnce + probeLadder), and a
        // wrong-exit gateway is retried fresh by the
        // service. [exitLoc] still keys the gateway
        // cache above, so policies never share rings.
        if (exitLoc != null) {
            DiagLog.log(
                "aether exit policy app-proof",
                "exitLoc=$exitLoc (not passed to core)",
            )
        }
        Log.i(TAG, "starting Aether: ${args.drop(1).joinToString(" ")}")
        return try {
            val builder = ProcessBuilder(args)
                .directory(dir)
                .redirectErrorStream(true)
            builder.environment()["HOME"] = dir.absolutePath
            builder.environment()["TMPDIR"] = context.cacheDir.absolutePath
            // Idle data/battery (v0.7.19 cores pass, core
            // defaults audited in third_party/aether):
            // h2 PING keepalive 15 s -> 45 s (timeout
            // 20 -> 30 s; app monitor probes on top, TCP
            // NAT outlives 45 s), WG persistent keepalive
            // 5 s -> 25 s (the core's own 3 s dataplane
            // health probe already holds NAT/rx; that
            // probe has no env knob — see
            // docs/cores-battery-2026-12-12.md), WG stale
            // 10 s -> 30 s (tolerates lost health-probe
            // replies instead of a reconnect+rescan
            // storm), exit-loc re-check trace 60 s ->
            // 300 s (only when an exit policy is set;
            // app monitor trace catches IR escape at
            // its own cadence meanwhile).
            builder.environment()["AETHER_MASQUE_H2_KEEPALIVE_SECS"] = "45"
            builder.environment()["AETHER_MASQUE_H2_KEEPALIVE_TIMEOUT_SECS"] = "30"
            builder.environment()["AETHER_WG_KEEPALIVE"] = "25"
            builder.environment()["AETHER_WG_STALE_SECS"] = "30"
            builder.environment()["AETHER_EXIT_LOC_SECS"] = "300"
            // Bound tunnel startup after a peer is chosen
            // (core default 30 s): a peer that verifies
            // but never carries data must fail over to a
            // rescan inside the route budget, not after it.
            builder.environment()["AETHER_MASQUE_STARTUP_SECS"] = "20"
            val started = builder.start()
            try { started.outputStream.close() } catch (_: Throwable) {}
            process = started
            app.wallweb.vpn.CorePidFile.record(
                context, "aether", started,
                Config.AETHER_SOCKS_PORT, "libaether.so",
            )
            val generation = logGeneration
            Thread({
                try { drainLog(started, generation) } catch (_: Throwable) {}
            }, "aether-log").apply { isDaemon = true }.start()
            true
        } catch (t: Throwable) {
            // IOException (SELinux/noexec) or Error: show in-app error, no crash.
            Log.e(TAG, "failed to exec Aether", t)
            CrashLog.record("Aether exec ${effectiveArgs.joinToString(" ")}", t)
            false
        }
    }

    private fun chosenDnsArg(): String = try {
        // Session snapshot + in-tunnel rule
        // (v0.7.23): an encrypted-only pick falls
        // back to Cloudflare here instead of silently
        // downgrading to its plain primary IP.
        val svc = app.wallweb.vpn.dns.DnsServices.inTunnel(
            app.wallweb.vpn.dns.DnsServices
                .effectiveSession(
                    app.wallweb.vpn.Prefs.dnsServiceId,
                    app.wallweb.vpn.Prefs.dnsAutoPickedId,
                ),
        )
        "${svc.primary},${svc.secondary}"
    } catch (_: Throwable) {
        "1.1.1.1,1.0.0.1"
    }

    @Volatile
    private var lastCarrier: String? = null
    /** SNI used by the latest start (Autopilot learn). */
    @Volatile var lastMasqueSni: String? = null
        private set
    @Volatile var lastStartWasMasque: Boolean = false
        private set
    /** Position in the MASQUE SNI rotation list. */
    @Volatile private var sniRotationIndex: Int = 0
    /** Last SNI that proved; never cleared by tunnel end. */
    @Volatile private var lastProvenSni: String? = null
    @Volatile private var lastNetworkKey: String = "none"

    /** Exit-loc policy of the current/last core: part of the
     *  gateway cache key (core audit P1). A nearest/IR gateway
     *  cached by a plain connect must not be quick-reconnected
     *  by a Foreign hunt (rejected in-core, budget burned),
     *  and vice versa. */
    @Volatile
    private var lastExitLoc: String? = null

    /** True only after the app itself proved this
     *  session (HTTPS trace through SOCKS: warp=on +
     *  exit accepted for the candidate, incl. target
     *  country). The core writes its chosen peer to
     *  lastconn BEFORE the exit-loc settle, so an
     *  unproven session's peer may exit in the wrong
     *  country or have an unreadable exit — snapshotting
     *  it poisoned the per-exitLoc cache and the next
     *  hunt (e.g. target US) quick-reconnected straight
     *  back to that gateway (v0.7.63 log: cached gateway
     *  dead, exit unreadable, rescan, route dead).
     *  Cleared when the core reports its tunnel ended /
     *  exit policy failed: the replacement gateway is
     *  unproven until the monitor proof re-marks it. */
    @Volatile
    private var sessionProven: Boolean = false

    /** App proof landed for the running core. */
    fun markSessionProven() {
        sessionProven = true
        if (lastStartWasMasque) {
            lastProvenSni = lastMasqueSni
        }
        clearWrongExitForCurrentPeer()
    }

    /** Mark proven only if [token] is still the live
     *  core: a superseded probe's proof must not mark
     *  the successor's unproven gateway cacheable. */
    @Synchronized
    fun markSessionProvenIfProcess(token: Any?) {
        if (token != null && process === token) {
            sessionProven = true
            if (lastStartWasMasque) {
                lastProvenSni = lastMasqueSni
            }
            clearWrongExitForCurrentPeer()
        }
    }

    // Wrong-exit gateway negative cache (v1.0.12
    // engine): the core has no CLI/env exclusion list,
    // and its turbo scan probes the verified-gateway
    // list concurrently with first-answer wins — the
    // fastest gateway (usually the nearest, wrong-exit
    // one for a Foreign/target hunt) tends to win the
    // rescan too, so a hunt could burn every slice
    // re-proving the same wrong exit. Remember peers
    // whose exit the app PROVED wrong for this exact
    // carrier+exitLoc policy (an NL exit is wrong for
    // a DE target but right for the Foreign allowlist,
    // so the policy is part of the key, same as the
    // lastconn cache): restored rings are stripped of
    // them, and a hunt attempt whose core picks one
    // again aborts at peer-pick time (the core writes
    // its peer to lastconn before validation) instead
    // of after validation + proof. In-memory only,
    // short TTL (anycast exits move), and a later
    // proof of the same peer under the same policy
    // clears its entry (markSessionProven above).
    private val wrongExitGateways =
        java.util.concurrent.ConcurrentHashMap<
            String,
            java.util.concurrent.ConcurrentHashMap<String, Long>,
        >()

    private fun wrongExitKey(
        carrier: String, exitLoc: String?,
    ): String = "$carrier|${exitLoc ?: "any"}"

    /** Peer IP of a lastconn text, or null. The carrier
     *  tag must match [carrier]: a leftover live file
     *  from another carrier names a peer this core
     *  never picked. */
    private fun lastConnPeerIp(
        text: String, carrier: String,
    ): String? {
        if (lastConnCarrierOf(text) != carrier) return null
        val peer = Regex("peer\\s*=\\s*\"([^\"]*)\"")
            .find(text)?.groupValues?.get(1) ?: return null
        return peerIpOf(peer)
    }

    private fun lastConnCarrierOf(text: String): String? =
        Regex("carrier\\s*=\\s*\"([^\"]*)\"")
            .find(text)?.groupValues?.get(1)

    private fun peerIpOf(peer: String): String? =
        peer.substringBeforeLast(':')
            .trim('[', ']').takeIf { it.isNotBlank() }

    private fun livePeerIp(carrier: String): String? = try {
        val live = liveLastConnFile(identityDir(), carrier)
        if (!live.exists()) null
        else lastConnPeerIp(live.readText(), carrier)
    } catch (_: Throwable) {
        null
    }

    /** Live (unexpired) negative peers for one policy;
     *  expired entries are pruned on read. */
    private fun wrongExitPeers(
        carrier: String, exitLoc: String?,
    ): Set<String> {
        val map = wrongExitGateways[
            wrongExitKey(carrier, exitLoc),
        ] ?: return emptySet()
        val now = System.currentTimeMillis()
        map.entries.removeAll { it.value <= now }
        return map.keys.toSet()
    }

    /** The running core's peer proved the wrong exit
     *  for its policy: remember it so the hunt's next
     *  gateway roll (and the next connect's ring) skips
     *  it. Only for the exact live core [token]. */
    @Synchronized
    fun rememberWrongExitGatewayIfProcess(token: Any?) {
        if (token == null || process !== token) return
        val carrier = lastCarrier ?: return
        if (carrier == "none") return
        val ip = livePeerIp(carrier) ?: return
        val map = wrongExitGateways.getOrPut(
            wrongExitKey(carrier, lastExitLoc),
        ) { java.util.concurrent.ConcurrentHashMap() }
        val now = System.currentTimeMillis()
        map.entries.removeAll { it.value <= now }
        if (!map.containsKey(ip) && map.size >= WRONG_EXIT_MAX) {
            // Cap: drop the entry expiring soonest.
            map.entries.minByOrNull { it.value }?.let {
                map.remove(it.key)
            }
        }
        map[ip] = now + WRONG_EXIT_TTL_MS
        DiagLog.log(
            "aether wrong-exit gateway remembered",
            "carrier=$carrier exitLoc=${lastExitLoc ?: "any"} " +
                "count=${map.size}",
        )
    }

    // Throttle for the hunt abort poll: awaitReady
    // loops every ~50 ms while scanning, the live
    // lastconn file only needs a 250 ms cadence. The
    // cache is keyed by process+policy so a successor
    // core never inherits a stale abort verdict.
    @Volatile
    private var wrongExitCheckAtMs = 0L
    @Volatile
    private var wrongExitCheckKey: String? = null
    @Volatile
    private var wrongExitCheckToken: Any? = null
    @Volatile
    private var wrongExitCheckResult = false

    /** True when the running core has picked a gateway
     *  already proved wrong-exit for its policy. Cheap
     *  (no file IO) when nothing is remembered. */
    fun currentPeerIsWrongExit(): Boolean {
        val carrier = lastCarrier ?: return false
        if (carrier == "none") return false
        val peers = wrongExitPeers(carrier, lastExitLoc)
        if (peers.isEmpty()) return false
        val token = process ?: return false
        val key = wrongExitKey(carrier, lastExitLoc)
        val now = System.currentTimeMillis()
        if (wrongExitCheckToken === token &&
            wrongExitCheckKey == key &&
            now - wrongExitCheckAtMs < WRONG_EXIT_POLL_MS
        ) {
            return wrongExitCheckResult
        }
        val result = livePeerIp(carrier)
            ?.let { it in peers } ?: false
        wrongExitCheckAtMs = now
        wrongExitCheckKey = key
        wrongExitCheckToken = token
        wrongExitCheckResult = result
        return result
    }

    /** Quarantine scope: carrier + exit policy +
     *  network, same scoping as the lastconn cache
     *  file (a gateway dead on MCI may be fine on
     *  Wi-Fi; an IR exit is wrong only for Foreign). */
    private fun quarantineScope(
        carrier: String, exitLoc: String?,
    ): String = "$carrier|${exitLoc ?: "any"}|" +
        Integer.toHexString(lastNetworkKey.hashCode())

    /** A peer that just proved right under this policy
     *  is no longer negative for it (exit moved, or
     *  the gateway recovered): clear both the
     *  wrong-exit entry and any failure quarantine. */
    private fun clearWrongExitForCurrentPeer() {
        val carrier = lastCarrier ?: return
        if (carrier == "none") return
        val ip = livePeerIp(carrier) ?: return
        wrongExitGateways[wrongExitKey(carrier, lastExitLoc)]
            ?.remove(ip)
        try {
            app.wallweb.vpn.Prefs.clearGatewayQuarantine(
                quarantineScope(carrier, lastExitLoc), ip,
            )
        } catch (_: Throwable) {
        }
    }

    /** [text] with negative peers removed from peer+
     *  recent, or null when every ring peer is negative
     *  (caller treats it as a cache miss: full scan).
     *  Negative = proved wrong-exit for this policy
     *  (in-memory) OR failure-quarantined under this
     *  carrier+policy+network (persisted, Prefs): the
     *  next connect must not quick-reconnect to the
     *  gateway that just failed first. Healthy rings
     *  pass through untouched, so a proven cached
     *  connect stays fast. */
    private fun stripWrongExitPeers(
        text: String, carrier: String, exitLoc: String?,
    ): String? {
        val quarantined = try {
            app.wallweb.vpn.Prefs.quarantinedGateways(
                quarantineScope(carrier, exitLoc),
            )
        } catch (_: Throwable) {
            emptySet()
        }
        val bad = wrongExitPeers(carrier, exitLoc) + quarantined
        if (bad.isEmpty()) return text
        val peer = Regex("peer\\s*=\\s*\"([^\"]*)\"")
            .find(text)?.groupValues?.get(1)
        val recentMatch = Regex(
            "recent\\s*=\\s*\\[([^\\]]*)\\]",
        ).find(text)
        val recent = recentMatch?.let {
            Regex("\"([^\"]+)\"")
                .findAll(it.groupValues[1])
                .map { m -> m.groupValues[1] }.toList()
        } ?: emptyList()
        val kept = (listOfNotNull(peer) + recent)
            .distinct()
            .filter {
                val ip = peerIpOf(it)
                ip == null || ip !in bad
            }
        if (kept.isEmpty()) {
            DiagLog.log(
                "aether gateway ring all negative",
                "carrier=$carrier " +
                    "exitLoc=${exitLoc ?: "any"} " +
                    "quarantined=${quarantined.size} " +
                    "(full scan)",
            )
            return null
        }
        if (kept.size ==
            (listOfNotNull(peer) + recent).distinct().size
        ) {
            return text
        }
        var out = text.replace(
            Regex("peer\\s*=\\s*\"[^\"]*\""),
            "peer = \"${kept.first()}\"",
        )
        val keptRecent = kept.joinToString(", ") { "\"$it\"" }
        out = if (recentMatch != null) {
            out.replace(
                Regex("recent\\s*=\\s*\\[[^\\]]*\\]"),
                "recent = [$keptRecent]",
            )
        } else {
            out.trimEnd() + "\nrecent = [$keptRecent]\n"
        }
        DiagLog.log(
            "aether gateway ring stripped wrong-exit",
            "carrier=$carrier exitLoc=${exitLoc ?: "any"} " +
                "kept=${kept.size} " +
                "quarantined=${quarantined.size}",
        )
        return out
    }

    private fun lastConnCacheFile(
        dir: File, carrier: String, exitLoc: String?,
    ): File = File(
        dir,
        // Keyed by network/operator too: a gateway
        // proven on MCI must not burn the MASQUE
        // budget in sequential verifies after a
        // data-SIM switch to SamanTel (or Wi-Fi).
        "lastconn-cache-$carrier-" +
            Integer.toHexString(lastNetworkKey.hashCode()) +
            "-" +
            (exitLoc?.let { Integer.toHexString(it.hashCode()) }
                ?: "any") + ".toml",
    )

    /**
     * Pin the per-operator MASQUE [sni] into [modeArgs].
     * Replaces the "auto" placeholder (and any
     * cloudflare.com value — cut on h2/IPv4, never a
     * valid pick), appends the flag to a MASQUE/mim/gool
     * arg set that lacks it, and leaves an explicit
     * non-Cloudflare pin and non-MASQUE routes
     * (WireGuard, gool-classic) untouched.
     */
    internal fun withMasqueSni(
        modeArgs: List<String>, sni: String,
    ): List<String> {
        val masque = "--masque" in modeArgs ||
            "--mim" in modeArgs || "--gool" in modeArgs
        val idx = modeArgs.indexOf("--masque-sni")
        if (idx < 0) {
            return if (masque) {
                modeArgs + listOf("--masque-sni", sni)
            } else {
                modeArgs
            }
        }
        val current = modeArgs.getOrNull(idx + 1)
        if (current != null && current != "auto" &&
            !current.endsWith("cloudflare.com")
        ) {
            return modeArgs
        }
        return modeArgs.toMutableList().apply {
            if (idx + 1 < size) set(idx + 1, sni)
            else add(sni)
        }
    }

    // Core lastconn files (vendored source): MASQUE/gool/mim identity
    // is aether-masque.toml -> aether-masque-lastconn.toml; WireGuard
    // identity is aether.toml -> aether-lastconn.toml. mim/gool-classic
    // keep no lastconn. Carrier tag inside the file separates h2/h3.
    private fun carrierOf(modeArgs: List<String>): String = when {
        "--mim" in modeArgs || "--gool-classic" in modeArgs -> "none"
        "--wg" in modeArgs -> "wireguard"
        "--h2" in modeArgs -> "masque-h2"
        else -> "masque-h3"
    }

    private fun liveLastConnFile(dir: File, carrier: String): File =
        if (carrier == "wireguard") File(dir, "aether-lastconn.toml")
        else File(dir, "aether-masque-lastconn.toml")

    private fun lastConnCarrier(file: File): String? = try {
        if (!file.exists()) null
        else Regex("carrier\\s*=\\s*\"([^\"]*)\"")
            .find(file.readText())?.groupValues?.get(1)
    } catch (_: Throwable) {
        null
    }

    private fun restoreLastConn(
        dir: File, carrier: String, exitLoc: String?,
    ) {
        if (carrier == "none") return
        try {
            val live = liveLastConnFile(dir, carrier)
            var cache = lastConnCacheFile(dir, carrier, exitLoc)
            if (!cache.exists() && exitLoc == null) {
                // Pre-v0.7.12 carrier-only cache: policy
                // unknown, only safe for a nearest connect.
                val legacy = File(dir, "lastconn-cache-$carrier.toml")
                if (legacy.exists()) cache = legacy
            }
            // Stale-ring TTL: gateway reachability on a
            // filtered mobile network turns over in hours;
            // a ring last proved >24 h ago is more likely
            // to burn the budget in sequential 5 s core
            // verifies (up to 8 peers = 40 s, the v0.7.45
            // h2 hang) than to skip a scan. Age is honest
            // now that snapshot only writes for a session
            // the app itself proved (sessionProven).
            val cacheAgeMs = if (cache.exists()) {
                System.currentTimeMillis() - cache.lastModified()
            } else {
                Long.MAX_VALUE
            }
            // Wrong-exit negative cache: a ring whose
            // every peer proved the wrong exit for this
            // policy recently is a miss, not a hit —
            // quick-reconnecting it only re-proves the
            // wrong exit. The cache file itself stays:
            // after the negative TTL the exit may have
            // moved and the ring is honest again.
            val stripped = if (
                cache.exists() && cacheAgeMs <= LASTCONN_TTL_MS
            ) {
                stripWrongExitPeers(
                    cache.readText(), carrier, exitLoc,
                )
            } else {
                null
            }
            if (stripped != null) {
                // Trim the ring to the newest peers before
                // handing it to the core: it verifies the
                // ring SEQUENTIALLY at 5 s per dead peer,
                // so an 8-peer ring of dead gateways is a
                // 40 s hang before the scan even starts.
                // Newest + one fallback bounds that to 10 s.
                val trimmed =
                    trimLastConnRing(stripped, LASTCONN_RING_MAX)
                live.writeText(trimmed)
                CrashLog.note("restored cached $carrier gateway, quick-reconnect")
                DiagLog.log(
                    "aether gateway cache hit",
                    "carrier=$carrier exitLoc=${exitLoc ?: "any"} " +
                        "ageMin=${cacheAgeMs / 60_000} " +
                        "ring=${lastConnRingSize(trimmed)}",
                )
            } else {
                if (cache.exists() &&
                    cacheAgeMs > LASTCONN_TTL_MS
                ) {
                    DiagLog.log(
                        "aether gateway cache expired",
                        "carrier=$carrier ageH=${cacheAgeMs / 3_600_000}",
                    )
                    cache.delete()
                }
                // No gateway proven under THIS exit-loc
                // policy: drop the live file too, or the
                // core quick-reconnects to the previous
                // policy's gateway (e.g. IR exit on a
                // Foreign hunt) and burns the budget
                // re-rejecting it.
                if (lastConnCarrier(live) == carrier) live.delete()
                DiagLog.log(
                    "aether gateway cache miss",
                    "carrier=$carrier exitLoc=${exitLoc ?: "any"} (full scan)",
                )
            }
        } catch (t: Throwable) {
            Log.w(TAG, "lastconn restore failed", t)
        }
    }

    /** Keep only the first [max] peers of the recent ring. */
    private fun trimLastConnRing(text: String, max: Int): String {
        val match = Regex(
            "recent\\s*=\\s*\\[([^\\]]*)\\]",
        ).find(text) ?: return text
        val peers = Regex("\"([^\"]+)\"")
            .findAll(match.groupValues[1])
            .map { it.groupValues[1] }.toList()
        if (peers.size <= max) return text
        val kept = peers.take(max)
            .joinToString(", ") { "\"$it\"" }
        return text.replaceRange(
            match.range, "recent = [$kept]",
        )
    }

    private fun lastConnRingSize(text: String): Int {
        val match = Regex(
            "recent\\s*=\\s*\\[([^\\]]*)\\]",
        ).find(text) ?: return 1
        return Regex("\"[^\"]+\"")
            .findAll(match.groupValues[1]).count()
            .coerceAtLeast(1)
    }

    private fun snapshotLastConn() {
        val carrier = lastCarrier ?: return
        if (carrier == "none") return
        // Never cache an unproven peer (see
        // sessionProven): the core saves its pick before
        // exit-loc settle, so a failed hunt would
        // otherwise store a wrong-country / unreadable-
        // exit gateway under this exitLoc policy.
        if (!sessionProven) return
        try {
            val dir = identityDir()
            val live = liveLastConnFile(dir, carrier)
            if (lastConnCarrier(live) != carrier) return
            val text = live.readText()
            // Proven session (gate above): writing back
            // is honest even when the file is unchanged
            // since restore (cached gateway just proved
            // again — its age SHOULD refresh) or the peer
            // is the one an earlier invalidation dropped
            // (exit unreadable once, then the same
            // gateway settled and proved). The old
            // unchanged/invalidated blocks only mattered
            // for unproven sessions, which no longer
            // snapshot at all.
            File(
                dir,
                lastConnCacheFile(dir, carrier, lastExitLoc).name,
            ).writeText(trimLastConnRing(text, LASTCONN_RING_MAX))
        } catch (t: Throwable) {
            Log.w(TAG, "lastconn snapshot failed", t)
        }
    }

    /** Capture the current process now, stop it on a daemon thread.
     *  Safe against an immediate reconnect starting a new core. */
    @Synchronized
    fun stopAsync() {
        snapshotLastConn()
        val current = process ?: return
        // Keep the reference until exit is confirmed: dropping it
        // first made isRunning lie (false while the old core still
        // held the SOCKS port) and let a new candidate be "proven"
        // by the old core (audit).
        Thread({ stopProcess(current) }, "aether-stop")
            .apply { isDaemon = true }.start()
    }

    @Synchronized
    fun stop() {
        snapshotLastConn()
        val current = process ?: return
        stopProcess(current)
    }

    /** Stop ONLY the exact core [token] (instant-switch
     *  audit): a deferred cleanup from a superseded
     *  generation must never kill the successor core a
     *  switch already started on this singleton. */
    @Synchronized
    fun stopIfProcess(token: Any?) {
        val current = process ?: return
        if (token == null || current !== token) return
        snapshotLastConn()
        stopProcess(current)
    }

    /** Invalidate the gateway cache only while [token]
     *  is still the live core: a stale h3 cleanup used
     *  to delete the successor carrier's cache. */
    @Synchronized
    fun invalidateLastConnCacheIfProcess(token: Any?) {
        if (token == null || process !== token) return
        invalidateLastConnCache()
    }

    // Synchronized with start()/stop() (cores audit
    // PART A): stopAsync's thread raced a fresh start's
    // stop()/exec on the same process reference.
    @Synchronized
    private fun stopProcess(current: Process) {
        intentionalStops += current
        try {
            current.destroy()
            // Wait for actual exit so the next core can bind the SOCKS
            // port (audit M3: no waitFor -> bind failure counted as a
            // route failure).
            if (!current.waitFor(800, java.util.concurrent.TimeUnit.MILLISECONDS)) {
                current.destroyForcibly()
                current.waitFor(800, java.util.concurrent.TimeUnit.MILLISECONDS)
            }
        } catch (t: Throwable) {
            Log.w(TAG, "error stopping Aether", t)
        }
        // Only drop the reference once exit is confirmed; if the
        // core is somehow still alive, isRunning stays truthful and
        // the next start() retries the stop instead of double-binding.
        if (process === current &&
            runCatching { current.exitValue() }.isSuccess
        ) {
            process = null
        }
    }

    /** Drop cached last-connection gateways (after a failed scan, the
     *  cached gateway is likely the one that just failed).
     *  The failed peer is also failure-quarantined
     *  (persisted, carrier+policy+network scoped,
     *  [QUARANTINE_TTL_MS]): deleting the cache file
     *  alone let the next connect's scan re-pick the
     *  same dead gateway first, and an app restart
     *  forgot the failure entirely. Quarantine only
     *  strips it from the restored quick-reconnect
     *  ring — the core scan has no exclusion list and
     *  may still pick it, proof decides, and a proof
     *  clears the entry. */
    fun invalidateLastConnCache() {
        sessionProven = false
        try {
            // Only the current carrier's cache: invalidating h3 must
            // not delete the WireGuard gateway cache (v0.3.8 audit).
            val carrier = lastCarrier
            var quarantined = false
            if (carrier != null && carrier != "none") {
                val failedPeer = livePeerIp(carrier)
                if (failedPeer != null) {
                    try {
                        app.wallweb.vpn.Prefs.quarantineGateway(
                            quarantineScope(carrier, lastExitLoc),
                            failedPeer, QUARANTINE_TTL_MS,
                        )
                        quarantined = true
                    } catch (_: Throwable) {
                    }
                }
                lastConnCacheFile(
                    identityDir(), carrier, lastExitLoc,
                ).delete()
                liveLastConnFile(identityDir(), carrier).delete()
            }
            DiagLog.log(
                "aether lastconn cache invalidated",
                "quarantined=$quarantined " +
                    "ttlMin=${QUARANTINE_TTL_MS / 60_000}",
            )
        } catch (_: Throwable) {
        }
    }

    private fun drainLog(proc: Process, generation: Int) {
        try {
            // Bounded lines (cores audit PART A): a core
            // printing one endless line must not OOM the
            // app through readLine.
            boundedLines(proc.inputStream) { line ->
                if (generation != logGeneration) {
                    return@boundedLines
                }
                // No logcat mirror (core audit): ring buffer
                // + DiagLog only; core stdout can carry
                // gateway/endpoint detail any adb reader sees.
                synchronized(logLock) {
                    recentLog.addLast(line)
                    while (recentLog.size > MAX_LOG_LINES) recentLog.removeFirst()
                }
                if (line.contains("tunnel validated")) {
                    tunnelValidatedAtMs =
                        System.currentTimeMillis()
                }
                // Progress visibility at --log-level warning:
                // the core's info lines (verifying cached
                // gateway...) are suppressed, so a dead-ring
                // verify looked like a silent hang for 39 s
                // (v0.7.45). Surface its warnings in DiagLog
                // (peer addresses stripped) and invalidate
                // the gateway cache ourselves when the
                // remembered ring is dead OR the exit-loc
                // settle failed (unreadable / rejected /
                // changed): that gateway must not be
                // quick-reconnected under this exitLoc
                // policy again (v0.7.63 target-US log). The
                // service only invalidated on the h3 paths,
                // so a plain h2 failure restored the same
                // dead/wrong ring on the next connect.
                // Deleting the live file mid-session is
                // safe: the running core already loaded the
                // ring, and its next save (new peer, before
                // settle) recreates it — snapshot then
                // still requires app proof. A tunnel-ended
                // line also clears sessionProven: whatever
                // gateway the core reconnects to is
                // unproven until app proof re-marks it.
                val exitLocFailed =
                    line.contains(
                        "exit location could not be read",
                    ) || (line.contains("exit location") &&
                        (line.contains("rejected") ||
                            line.contains("changed to")))
                val cachedDead =
                    line.contains("no longer answers") ||
                        line.contains("no remembered gateway")
                if (line.contains("tunnel ended") ||
                    line.contains("tunnel closed; reconnecting")
                ) {
                    sessionProven = false
                }
                if (line.contains("[-]") || cachedDead ||
                    exitLocFailed
                ) {
                    DiagLog.log(
                        "aether core warn",
                        line.replace(
                            Regex("\\d+\\.\\d+\\.\\d+\\.\\d+(:\\d+)?"),
                            "<peer>",
                        ).take(160),
                    )
                    if (cachedDead || exitLocFailed) {
                        invalidateLastConnCache()
                    }
                }
            }
        } catch (_: Throwable) {
            // stream closed on process exit
        }
        val code = runCatching { proc.exitValue() }.getOrNull()
        // Identity check + clear under the start/stop
        // monitor (all-cores audit): unsynchronized, a
        // stale drain could null the reference a fresh
        // start had just assigned, making isRunning lie
        // and stop() miss the live core.
        val expected = synchronized(this) {
            val wasCurrent = process === proc
            if (code != null && wasCurrent) process = null
            !wasCurrent || intentionalStops.remove(proc)
        }
        // Normal restart/stop is not an error (v0.7.14):
        // only an exit of the CURRENT process is noted.
        Log.i(TAG, "Aether exited (code=$code expected=$expected)")
        if (!expected) {
            CrashLog.note(
                "Aether exited unexpectedly code=$code " +
                    "tail=${logTail().takeLast(3)}",
            )
        }
    }

    companion object {
        private const val TAG = "AetherProcess"
        private const val MAX_LOG_LINES = 200
        /** Cached gateway ring older than this is dropped. */
        private const val LASTCONN_TTL_MS = 24L * 60 * 60_000
        /** Peers handed to the core's sequential verify. */
        private const val LASTCONN_RING_MAX = 2
        /** Wrong-exit negative entry lifetime. */
        private const val WRONG_EXIT_TTL_MS = 30L * 60_000
        /** Negative peers kept per carrier+policy. */
        private const val WRONG_EXIT_MAX = 16
        /** Hunt abort poll cadence (live-file reads). */
        private const val WRONG_EXIT_POLL_MS = 250L
        /** Failed-gateway quarantine lifetime: long
         *  enough that the next manual connect searches
         *  fresh, short enough that a recovered
         *  gateway returns the same session. */
        private const val QUARANTINE_TTL_MS = 30L * 60_000
    }
}

/** Result of probing the tunnel through the local SOCKS5. */
data class TunnelProbe(
    val success: Boolean,
    /**
     * Median in-tunnel HTTPS real delay (see TunnelProber).
     * [Long.MAX_VALUE] = proven but ping UNMEASURED — never
     * display it; surfaces show — until a measure lands.
     */
    val latencyMs: Long = Long.MAX_VALUE,
    val throughputKbps: Long = 0,
    val exitCountry: String? = null,
    val warpOn: Boolean = false,
    /** Exit IP from the trace (diagnostics/proof), if present. */
    val exitIp: String? = null,
    /** When [latencyMs] was measured; 0 = unmeasured. */
    val measuredAtMs: Long = 0,
    /** HTTPS samples behind the median; 0 = unmeasured. */
    val samples: Int = 0,
    /** SOCKS served / core validated before proof
     *  failed (awaitReady sets it; v1.0.2 hunt gate). */
    val validated: Boolean = false,
    /** awaitReady aborted at peer-pick time: the core
     *  re-picked a gateway already proved wrong-exit
     *  for this policy (negative cache). A fresh
     *  gateway roll is worthwhile, same as validated. */
    val abortedWrongExit: Boolean = false,
) {
    val pingMeasured: Boolean
        get() = latencyMs in 1..600_000 && measuredAtMs > 0
}

/**
 * Probes the tunnel with real HTTPS requests: cloudflare
 * trace (proof + exit country + warp flag), then the ping.
 *
 * PING DEFINITION (one metric, everywhere): the median of
 * [SAMPLES] timed HTTPS trace requests through the tunnel,
 * each timed on its own. It is never:
 * - a TCP-connect RTT (that read 46-156 ms on tunnels whose
 *   real HTTPS delay was 575-1601 ms, and alternating the
 *   two under one "ping" label is why the number looked
 *   fake), nor
 * - the cold proof trace (first request through a fresh
 *   tunnel + endpoint-fallback wait inflated it to 1601 ms
 *   on a 156 ms tunnel), nor
 * - best-of-N (a lucky minimum, not the delay apps feel).
 * Our own process is excluded from the VPN on SOCKS routes,
 * so these requests only succeed if the tunnel itself works.
 */
object TunnelProber {

    /** HTTPS samples per ping measure (median). */
    const val SAMPLES: Int = 3

    /** Proof grace once the core validated its tunnel:
     *  long enough for a cold first-stream TLS handshake
     *  plus endpoint fallback. It only extends a route
     *  budget (late validation), never shrinks it. */
    const val VALIDATED_PROOF_MS: Long = 12_000

    /** Validation grace may extend a route budget by at
     *  most this much (late validation still gets its
     *  proof window, never an unbounded one). */
    const val VALIDATED_GRACE_CAP_MS: Long = 15_000

    /** One median real-delay measure. */
    data class RealDelay(
        val ms: Long,
        val measuredAtMs: Long,
        val samples: Int,
        /** Short download sample kbps after proof
         *  (null = unmeasured; 0 = ~zero bytes moved). */
        val throughputKbps: Long? = null,
        val throughputAtMs: Long = 0,
        /** Proven exit from a trace sample (1.1: the
         *  median path reads loc/ip too, so real-delay
         *  regrouping is not dead code). */
        val exitCountry: String? = null,
        val exitIp: String? = null,
    )

    /** Download-sample caps: small + short (data/battery). */
    const val SAMPLE_BYTES: Int = 65_536
    const val SAMPLE_MAX_MS: Long = 3_500

    private val TRACE_ENDPOINTS = listOf(
        "https://1.1.1.1/cdn-cgi/trace",
        "https://1.0.0.1/cdn-cgi/trace",
        "https://www.cloudflare.com/cdn-cgi/trace",
        "https://one.one.one.one/cdn-cgi/trace",
    )

    // Independent proof oracle (v0.7.62): every route
    // proved only via Cloudflare trace, so a filtered/
    // slow CF trace through a working exit rejected the
    // tunnel (and blacklisted configs). ipwho/country.is
    // give exit IP + country through the same SOCKS/TUN;
    // they cannot prove warp=on, so WARP routes keep
    // trace-only proof.
    private val FALLBACK_PROOF_ENDPOINTS = listOf(
        "https://ipwho.is/",
        "https://api.country.is/",
    )

    private fun socksProxy(port: Int = Config.AETHER_SOCKS_PORT): Proxy =
        Proxy(Proxy.Type.SOCKS, InetSocketAddress("127.0.0.1", port))

    /** Median of [values] (mean of the middle two when even). */
    fun medianMs(values: List<Long>): Long? {
        if (values.isEmpty()) return null
        val sorted = values.sorted()
        val mid = sorted.size / 2
        return if (sorted.size % 2 == 1) {
            sorted[mid]
        } else {
            (sorted[mid - 1] + sorted[mid]) / 2
        }
    }

    /**
     * The live VPN [Network], or null. Direct-route proof
     * (OpenVPN/SSTP/SoftEther/VPNBook) must bind to this
     * network explicitly instead of trusting default
     * routing for our own UID: field logs showed CONNECTED
     * tunnels whose proof exited IR with tunOut=0 on all
     * four routes — the placeholder TUN disallows our
     * package, the probe TUN only allows it, and between
     * the handover, the VPN-owner default-network choice
     * and HttpURLConnection socket pooling a plain
     * URL.openConnection() can ride the underlying network
     * (or a pooled pre-TUN socket) while the tunnel itself
     * is up. Network.openConnection() pins the socket to
     * the VPN interface, so the proof can only succeed
     * through the tunnel. Brief poll: establish() can
     * return before the network is visible in
     * allNetworks on some OEM builds. Blocking — IO.
     */
    fun vpnNetwork(context: Context): Network? {
        val cm = context.getSystemService(
            ConnectivityManager::class.java,
        ) ?: return null
        val deadline = System.currentTimeMillis() + 1_500
        while (true) {
            val found = try {
                cm.allNetworks.firstOrNull { network ->
                    cm.getNetworkCapabilities(network)
                        ?.hasTransport(
                            NetworkCapabilities.TRANSPORT_VPN,
                        ) == true
                }
            } catch (_: Throwable) {
                null
            }
            if (found != null) {
                val iface = try {
                    cm.getLinkProperties(found)
                        ?.interfaceName
                } catch (_: Throwable) {
                    null
                }
                DiagLog.log(
                    "direct proof vpn network",
                    "net=$found iface=$iface",
                )
                return found
            }
            if (System.currentTimeMillis() >= deadline) {
                DiagLog.log(
                    "direct proof no vpn network",
                    "allNetworks has no TRANSPORT_VPN",
                )
                return null
            }
            try {
                Thread.sleep(100)
            } catch (_: InterruptedException) {
                Thread.currentThread().interrupt()
                return null
            }
        }
    }

    /**
     * One HTTPS trace attempt against ONE endpoint, timed on
     * its own: returns (elapsedMs, body) on HTTP 200, else
     * null. Timing per attempt is the honesty fix — a failed
     * first endpoint's wait must not inflate the number the
     * successful endpoint reports.
     */
    private fun traceAttempt(
        endpoint: String,
        proxy: Proxy?,
        deadlineMs: Long,
        network: Network? = null,
    ): Pair<Long, String>? {
        val remaining = deadlineMs - System.currentTimeMillis()
        if (remaining < 200) return null
        val started = System.currentTimeMillis()
        var conn: HttpURLConnection? = null
        return try {
            val opened = when {
                // Direct proof: socket pinned to the VPN
                // network (see vpnNetwork). Never fall
                // back to a plain connection here — that
                // is the exit=IR / tunOut=0 failure.
                network != null ->
                    network.openConnection(URL(endpoint))
                proxy != null ->
                    URL(endpoint).openConnection(proxy)
                else -> URL(endpoint).openConnection()
            } as HttpURLConnection
            conn = opened
            opened.connectTimeout = remaining.toInt()
            opened.readTimeout = remaining.toInt()
            opened.setRequestProperty(
                "User-Agent", "WallWeb-Android",
            )
            if (network != null) {
                // No pooled-socket reuse and no response
                // cache on the direct proof path: a pooled
                // socket opened before the TUN existed
                // bypasses the tunnel entirely and reports
                // the direct IR exit as if it were proof.
                opened.useCaches = false
                opened.setRequestProperty(
                    "Connection", "close",
                )
            }
            val (code, body) = HttpBody.withDeadline(
                opened, deadlineMs,
            ) {
                opened.connect()
                val c = opened.responseCode
                c to HttpBody.readText(
                    opened, deadlineMs, 65_536,
                )
            }
            if (code == 200 && body != null) {
                (System.currentTimeMillis() - started) to body
            } else {
                null
            }
        } catch (_: Throwable) {
            null
        } finally {
            if (network != null) {
                try { conn?.disconnect() } catch (_: Throwable) {}
            }
        }
    }

    /**
     * Proof trace with endpoint fallback (a filtered 1.1.1.1
     * must not fail a working tunnel). The first endpoint
     * gets at most 60% of the budget so fallback time
     * remains. Returns the trace body; its duration is
     * proof, never ping. IP-literal endpoints need no DNS
     * (the local filtered resolver broke hostname proof).
     * Sequential form; [proofTraceRace] is the parallel
     * connect/monitor form.
     */
    /** A trace body counts as egress proof only with a
     *  real exit country + IP (T1+IP for Tor), and, on
     *  WARP routes, warp=on/plus. An intercepting 200
     *  without those fields is not proof — and must not
     *  end the endpoint fallback either (v0.7.58 log:
     *  h2/WG exit unread, route dead on one bad read
     *  while the tunnel itself had validated). */
    private fun traceIsProof(
        body: String, torExit: Boolean, requireWarp: Boolean,
    ): Boolean {
        val fields = parseTrace(body)
        if (fields["ip"].isNullOrBlank()) return false
        if (requireWarp && fields["warp"] != "on" &&
            fields["warp"] != "plus"
        ) return false
        if (torExit &&
            fields["loc"]?.uppercase() == "T1"
        ) return true
        return validExitCountry(fields["loc"])
    }

    private fun proofTrace(
        proxy: Proxy?,
        deadlineMs: Long,
        startedMs: Long,
        budgetMs: Long,
        torExit: Boolean = false,
        requireWarp: Boolean = false,
        race: Boolean = false,
        configProof: Boolean = false,
    ): String? {
        if (race) return proofTraceRace(
            proxy, deadlineMs, torExit, requireWarp,
        )
        if (configProof) {
            // Config proof budgets are 2.5-6 s, not the
            // 12 s route window the shares below were
            // tuned for: 45% of a 2.5 s probe chopped the
            // first trace at ~0.85 s (after the fallback
            // reserve), before TLS+WS+inner-TLS could
            // finish on any >200 ms-RTT server — the
            // v0.7.63 all-proof-fail log. IP-literal
            // endpoints only (hostname traces need DNS
            // through the very config under test, and
            // the fallback oracle needs it too): the
            // first endpoint gets 75% of the budget, the
            // second the rest, and a fast failure still
            // leaves the remainder to the next attempt.
            val endpoints = TRACE_ENDPOINTS.take(2)
            for ((index, endpoint) in endpoints.withIndex()) {
                val remaining =
                    deadlineMs - System.currentTimeMillis()
                if (remaining < 300) break
                val attemptDeadline = if (index == 0) {
                    minOf(
                        deadlineMs,
                        startedMs + budgetMs * 3 / 4,
                    )
                } else {
                    deadlineMs
                }
                if (attemptDeadline -
                    System.currentTimeMillis() < 300
                ) {
                    continue
                }
                val hit = traceAttempt(
                    endpoint, proxy, attemptDeadline,
                )
                if (hit != null &&
                    traceIsProof(
                        hit.second, torExit, requireWarp,
                    )
                ) return hit.second
            }
            return null
        }
        // Cumulative shares, not fair thirds: 1.1.1.1 is
        // the reliable IP-literal endpoint and a cold
        // tunnel (Tor circuit attach, h2 first stream)
        // routinely needs >1/3 of the proof budget for
        // its first TLS handshake — thirds chopped that
        // attempt, then chopped the fallback the same
        // way, and a working tunnel failed proof
        // (v0.7.45 Tor: bootstrap 100%, proof fail on
        // both transports). A fast-failing endpoint
        // still leaves the rest of the budget to the
        // next one; only a hanging endpoint is capped.
        val shares = if (torExit) {
            longArrayOf(60, 80, 92, 100)
        } else {
            longArrayOf(45, 70, 88, 100)
        }
        for ((index, endpoint) in TRACE_ENDPOINTS.withIndex()) {
            val remaining = deadlineMs - System.currentTimeMillis()
            if (remaining < 300) break
            val attemptDeadline = minOf(
                deadlineMs,
                startedMs + budgetMs * shares[index] / 100,
            )
            if (attemptDeadline - System.currentTimeMillis() < 300) {
                continue
            }
            val hit = traceAttempt(endpoint, proxy, attemptDeadline)
            if (hit != null &&
                traceIsProof(hit.second, torExit, requireWarp)
            ) return hit.second
        }
        return null
    }

    /**
     * Proof race (v0.7.58 log): the sequential shares
     * made one validated h3 tunnel spend its whole 12 s
     * proof window on endpoint 1 hanging, then endpoint
     * 2, with no second round — core validated, IR exit
     * accepted by --exit-loc, app proof failed anyway.
     * Race all endpoints at once through the SOCKS;
     * first body that is real proof (see [traceIsProof])
     * wins. Losers are bounded by the same deadline via
     * their connect/read timeouts + HttpBody watchdog,
     * so no thread outlives the round. Only for the
     * connect/monitor proof, never the ping samples.
     */
    private fun proofTraceRace(
        proxy: Proxy?,
        deadlineMs: Long,
        torExit: Boolean,
        requireWarp: Boolean,
    ): String? {
        if (deadlineMs - System.currentTimeMillis() < 300) {
            return null
        }
        // "" = that endpoint finished without proof
        // (LinkedBlockingQueue rejects null elements).
        val results =
            java.util.concurrent.LinkedBlockingQueue<String>()
        for (endpoint in TRACE_ENDPOINTS) {
            Thread({
                val hit = traceAttempt(
                    endpoint, proxy, deadlineMs,
                )
                results.put(
                    hit?.second?.takeIf {
                        traceIsProof(it, torExit, requireWarp)
                    } ?: "",
                )
            }, "proof-race").apply { isDaemon = true }.start()
        }
        var finished = 0
        while (finished < TRACE_ENDPOINTS.size) {
            val left = deadlineMs - System.currentTimeMillis()
            if (left <= 0) return null
            val body = results.poll(
                left, java.util.concurrent.TimeUnit.MILLISECONDS,
            ) ?: return null
            finished++
            if (body.isNotEmpty()) return body
        }
        return null
    }

    private fun parseTrace(body: String): Map<String, String> =
        body.lineSequence()
            .mapNotNull { line ->
                val idx = line.indexOf('=')
                if (idx > 0) {
                    line.substring(0, idx) to line.substring(idx + 1)
                } else {
                    null
                }
            }
            .toMap()

    /**
     * Median real delay through SOCKS [port]: [samples]
     * timed HTTPS traces, each capped by its fair share of
     * what remains before [deadlineMs]. At least 2 samples
     * must land — a single sample is not a median and is
     * reported unmeasured (null), never displayed as ping.
     * Blocking — IO dispatcher.
     */
    fun measureRealDelayMs(
        port: Int = Config.AETHER_SOCKS_PORT,
        deadlineMs: Long = System.currentTimeMillis() + 9_000,
        samples: Int = SAMPLES,
        sampleThroughput: Boolean = false,
    ): RealDelay? {
        // Reserve the download-sample window up front so
        // slow traces cannot eat it: proof+ping first,
        // then throughput inside the same total deadline.
        val totalMs = deadlineMs - System.currentTimeMillis()
        val traceDeadlineMs = if (
            sampleThroughput && totalMs > 6_000
        ) {
            deadlineMs - SAMPLE_MAX_MS
        } else {
            deadlineMs
        }
        val delay = measureMedian(
            samples, traceDeadlineMs,
        ) { capMs -> timedTraceSampleMs(port, capMs) }
            ?: return null
        if (!sampleThroughput ||
            deadlineMs - System.currentTimeMillis() < 1_200
        ) {
            return delay
        }
        val kbps = measureDownloadKbps(port, deadlineMs)
        return if (kbps == null) {
            delay
        } else {
            delay.copy(
                throughputKbps = kbps,
                throughputAtMs = System.currentTimeMillis(),
            )
        }
    }

    /**
     * Short real-download sample through SOCKS [port]:
     * up to [SAMPLE_BYTES] from Cloudflare's speed
     * endpoint, hard-capped at [SAMPLE_MAX_MS] and
     * [deadlineMs]. Partial bytes count (a throttled
     * tunnel that moves 8 KiB in the window measured
     * ~19 kbps, honestly). Returns kbps including
     * connect/TLS setup (user-felt short download), 0
     * when HTTP 200 arrived but ~no bytes followed, and
     * null when the sample endpoint itself was
     * unreachable/non-200 — that says nothing about the
     * config and must not punish it. Blocking — IO.
     */
    fun measureDownloadKbps(
        port: Int = Config.AETHER_SOCKS_PORT,
        deadlineMs: Long =
            System.currentTimeMillis() + SAMPLE_MAX_MS,
    ): Long? {
        val started = System.currentTimeMillis()
        val capMs = minOf(
            deadlineMs, started + SAMPLE_MAX_MS,
        )
        if (capMs - started < 300) return null
        return try {
            val conn = URL(
                "https://speed.cloudflare.com/__down" +
                    "?bytes=$SAMPLE_BYTES",
            ).openConnection(socksProxy(port))
                as HttpURLConnection
            conn.connectTimeout = (capMs - started).toInt()
            conn.readTimeout = (capMs - started).toInt()
            conn.setRequestProperty(
                "User-Agent", "WallWeb-Android",
            )
            HttpBody.withDeadline(conn, capMs) {
                conn.connect()
                if (conn.responseCode != 200) {
                    return@withDeadline null
                }
                // Deadline watchdog cuts a trickle at
                // capMs; partial bytes still measure it.
                val total = minOf(
                    HttpBody.read(
                        conn, capMs, SAMPLE_BYTES,
                    ).bytes.size.toLong(),
                    SAMPLE_BYTES.toLong(),
                )
                val elapsedMs = (
                    System.currentTimeMillis() - started
                    ).coerceAtLeast(1)
                if (total == 0L) {
                    // Headers arrived, body never moved:
                    // connected-but-zero, measured 0.
                    0L
                } else {
                    // bits/ms == kbps; cap absurd rates
                    // from a tiny elapsed on fast links.
                    minOf(
                        (total * 8) / elapsedMs, 200_000L,
                    )
                }
            }
        } catch (_: Throwable) {
            null
        }
    }

    /** Median real delay direct (app rides the TUN). IO. */
    fun measureRealDelayDirectMs(
        deadlineMs: Long = System.currentTimeMillis() + 9_000,
        samples: Int = SAMPLES,
        network: Network? = null,
    ): RealDelay? = measureMedian(samples, deadlineMs) { capMs ->
        timedTraceDirectSampleMs(capMs, network)
    }

    private fun measureMedian(
        samples: Int,
        deadlineMs: Long,
        sample: (capMs: Int) -> Triple<Long, String?, String?>?,
    ): RealDelay? {
        val wanted = samples.coerceAtLeast(2)
        val values = mutableListOf<Long>()
        var exitCountry: String? = null
        var exitIp: String? = null
        repeat(wanted) { index ->
            val remaining = deadlineMs - System.currentTimeMillis()
            if (remaining < 300) return@repeat
            // Fair share per remaining sample, floor 1.5 s so
            // a slow-but-real tunnel can still answer; the
            // deadline still bounds the whole measure.
            val cap = maxOf(
                remaining / (wanted - index),
                minOf(1_500L, remaining),
            ).toInt()
            sample(cap)?.takeIf { it.first in 1..600_000 }
                ?.let {
                    values += it.first
                    if (exitCountry == null &&
                        validExitCountry(it.second)
                    ) {
                        exitCountry =
                            it.second?.uppercase()
                        exitIp = it.third
                    }
                }
        }
        if (values.size < 2) return null
        val median = medianMs(values) ?: return null
        return RealDelay(
            ms = median,
            measuredAtMs = System.currentTimeMillis(),
            samples = values.size,
            exitCountry = exitCountry,
            exitIp = exitIp,
        )
    }

    /**
     * Single timed HTTPS trace through SOCKS [port] — one
     * sample of the real-delay measure, timed per endpoint
     * attempt. Null on failure. Blocking — IO.
     */
    fun timedTraceMs(port: Int, timeoutMs: Int = 8_000): Long? =
        timedTraceSampleMs(port, timeoutMs)?.first

    fun timedTraceSampleMs(
        port: Int,
        timeoutMs: Int = 8_000,
    ): Triple<Long, String?, String?>? {
        val started = System.currentTimeMillis()
        val deadlineMs = started + timeoutMs
        // First endpoint gets the whole sample cap; the
        // second runs only when the first fails FAST
        // (filtered/reset, budget left). The old fair
        // split chopped each attempt at half the cap,
        // so a slow-but-working tunnel (sample cap
        // ~2.8 s in a batch) failed both halves and
        // read as real-ping-dead.
        for ((index, endpoint) in
            TRACE_ENDPOINTS.take(2).withIndex()) {
            if (index > 0 &&
                deadlineMs - System.currentTimeMillis() < 800
            ) {
                break
            }
            val hit = traceAttempt(
                endpoint, socksProxy(port), deadlineMs,
            )
            if (hit != null) {
                val fields = parseTrace(hit.second)
                return Triple(
                    hit.first, fields["loc"], fields["ip"],
                )
            }
        }
        return null
    }

    /** Single timed HTTPS trace direct, pinned to the VPN
     *  [network] when given (through the TUN). */
    fun timedTraceDirectMs(
        timeoutMs: Int = 8_000,
        network: Network? = null,
    ): Long? =
        timedTraceDirectSampleMs(timeoutMs, network)?.first

    fun timedTraceDirectSampleMs(
        timeoutMs: Int = 8_000,
        network: Network? = null,
    ): Triple<Long, String?, String?>? {
        val started = System.currentTimeMillis()
        val deadlineMs = started + timeoutMs
        for ((index, endpoint) in
            TRACE_ENDPOINTS.take(2).withIndex()) {
            if (index > 0 &&
                deadlineMs - System.currentTimeMillis() < 800
            ) {
                break
            }
            val hit = traceAttempt(
                endpoint, null, deadlineMs, network,
            )
            if (hit != null) {
                val fields = parseTrace(hit.second)
                return Triple(
                    hit.first, fields["loc"], fields["ip"],
                )
            }
        }
        return null
    }

    /** Real exit country only: XX/T1/ZZ/EU/A1/A2 are
     *  placeholders, never foreign-exit proof (v0.7.35). */
    fun validExitCountry(loc: String?): Boolean {
        val c = loc?.trim()?.uppercase() ?: return false
        return c.matches(Regex("[A-Z]{2}")) &&
            c !in setOf("XX", "T1", "ZZ", "EU", "A1", "A2")
    }

    /**
     * Second-oracle proof: exit IP + country from
     * ipwho.is / country.is through [proxy] (SOCKS) or
     * pinned to the VPN [network] (direct routes).
     * Returns loc/ip fields like a trace, warp unknown.
     * Blocking — IO.
     */
    private fun fallbackProof(
        proxy: Proxy?,
        deadlineMs: Long,
        network: Network? = null,
    ): Map<String, String>? {
        for ((index, endpoint) in
            FALLBACK_PROOF_ENDPOINTS.withIndex()) {
            val remaining = deadlineMs -
                System.currentTimeMillis()
            if (remaining < 600) return null
            val attemptDeadline = if (index == 0) {
                minOf(
                    deadlineMs,
                    System.currentTimeMillis() +
                        remaining * 3 / 5,
                )
            } else {
                deadlineMs
            }
            val hit = traceAttempt(
                endpoint, proxy, attemptDeadline, network,
            ) ?: continue
            val body = hit.second
            val ip = Regex(
                "\"ip\"\\s*:\\s*\"([^\"]+)\"",
            ).find(body)?.groupValues?.get(1)
            val loc = Regex(
                "\"(?:country_code|country)\"\\s*:\\s*\"([A-Za-z]{2})\"",
            ).find(body)?.groupValues?.get(1)?.uppercase()
            if (!ip.isNullOrBlank() && validExitCountry(loc)) {
                DiagLog.log(
                    "proof fallback oracle ok",
                    "endpoint=$endpoint loc=$loc",
                )
                return mapOf("loc" to loc!!, "ip" to ip)
            }
        }
        return null
    }

    /**
     * Proof + ping through SOCKS [port]. [timeoutMs] is the
     * TOTAL budget (proof + median measure). [fastAccept]
     * returns on proof alone with ping unmeasured — the
     * readiness poll; the caller measures right after
     * (awaitReady) or the monitor fills it in. Blocking — IO.
     */
    fun probeOnce(
        timeoutMs: Int = 12_000,
        port: Int = Config.AETHER_SOCKS_PORT,
        samples: Int = SAMPLES,
        fastAccept: Boolean = false,
        allowTorExit: Boolean = false,
        requireWarp: Boolean = false,
        raceProof: Boolean = false,
        // Short-budget config proof (see proofTrace):
        // no fallback-oracle reserve — reserving 25%
        // of a 2.5 s probe for a DNS-dependent oracle
        // starved the IP-literal trace that actually
        // proves. The oracle still runs when the trace
        // fails FAST with budget left.
        configProof: Boolean = false,
    ): TunnelProbe {
        val started = System.currentTimeMillis()
        val deadlineMs = started + timeoutMs
        // Non-WARP routes reserve the last quarter of
        // the budget for the second proof oracle.
        val traceDeadlineMs = if (requireWarp || configProof) {
            deadlineMs
        } else {
            started + timeoutMs * 3L / 4
        }
        val body = proofTrace(
            socksProxy(port), traceDeadlineMs, started,
            (traceDeadlineMs - started).coerceAtLeast(300),
            torExit = allowTorExit,
            requireWarp = requireWarp, race = raceProof,
            configProof = configProof,
        )
        val fields = if (body != null) {
            parseTrace(body)
        } else if (!requireWarp) {
            fallbackProof(socksProxy(port), deadlineMs)
                ?: return TunnelProbe(success = false)
        } else {
            return TunnelProbe(success = false)
        }
        // Strict proof (v0.7.32): a captive/intercepting
        // 200 without loc+ip is not egress proof.
        // Tor exception (v0.7.45 field log): Cloudflare
        // reports loc=T1 for recognised Tor exits, so
        // the strict check rejected EVERY working Tor
        // circuit whose exit CF knew — bootstrap 100%
        // on webtunnel AND obfs4, proof failed both.
        // T1+ip through the Tor SOCKS is egress proof;
        // the country stays null (never display T1, the
        // caller looks the real exit up separately).
        // Only with allowTorExit: for every other route
        // T1 remains a placeholder, not foreign proof.
        val torProof = allowTorExit &&
            fields["loc"]?.uppercase() == "T1" &&
            !fields["ip"].isNullOrBlank()
        if (!torProof &&
            (!validExitCountry(fields["loc"]) ||
                fields["ip"].isNullOrBlank())
        ) return TunnelProbe(success = false)
        val delay = if (fastAccept) {
            null
        } else {
            measureRealDelayMs(port, deadlineMs, samples)
        }
        return TunnelProbe(
            success = true,
            latencyMs = delay?.ms ?: Long.MAX_VALUE,
            exitCountry = if (torProof) null else fields["loc"],
            warpOn = fields["warp"] == "on" ||
                fields["warp"] == "plus",
            exitIp = fields["ip"],
            measuredAtMs = delay?.measuredAtMs ?: 0,
            samples = delay?.samples ?: 0,
        )
    }

    /**
     * Proof + ping direct (no SOCKS): OpenVPN/SSTP/
     * SoftEther/VPNBook routes that own their TUN. The
     * proof socket is pinned to the live VPN [Network]
     * (resolved from [context]) with a fresh, unpooled
     * connection — a plain direct request from our own
     * UID is NOT proof: the kill-switch placeholder
     * disallows our package, the probe TUN allows only
     * it, and default-network/pooling choices sent the
     * proof around the tunnel (exit=IR, tunOut=0 on
     * CONNECTED tunnels, all four routes). With a
     * [context] and no VPN network visible this fails
     * honestly instead of probing direct. Requires real
     * trace fields — a captive/intercepting 200 without
     * loc/ip is not proof of egress. Blocking — IO.
     */
    fun probeDirect(
        timeoutMs: Int = 12_000,
        deadlineMs: Long = Long.MAX_VALUE,
        samples: Int = SAMPLES,
        context: Context? = null,
        // Connect path only: cap the post-proof median
        // so ping never holds CONNECTED (monitor calls
        // leave this null — there the median IS the
        // measurement and fills an unmeasured ping).
        pingCapMs: Long? = null,
    ): TunnelProbe {
        val started = System.currentTimeMillis()
        val traceDeadlineMs = minOf(
            deadlineMs, started + timeoutMs,
        )
        if (traceDeadlineMs - started < 300) {
            return TunnelProbe(success = false)
        }
        val network = if (context != null) {
            vpnNetwork(context)
                ?: return TunnelProbe(success = false)
        } else {
            null
        }
        if (traceDeadlineMs - System.currentTimeMillis() < 300) {
            return TunnelProbe(success = false)
        }
        var fields: Map<String, String>? = null
        // Last quarter reserved for the second oracle.
        val traceOnlyDeadlineMs =
            started + timeoutMs * 3L / 4
        for ((index, endpoint) in TRACE_ENDPOINTS.withIndex()) {
            val attemptDeadline = if (index == 0) {
                minOf(
                    traceOnlyDeadlineMs,
                    started + timeoutMs * 3L / 5,
                )
            } else {
                traceOnlyDeadlineMs
            }
            val hit = traceAttempt(
                endpoint, null, attemptDeadline, network,
            ) ?: continue
            val parsed = parseTrace(hit.second)
            if (validExitCountry(parsed["loc"]) &&
                !parsed["ip"].isNullOrBlank()
            ) {
                fields = parsed
                break
            }
        }
        val trace = fields
            ?: fallbackProof(null, traceDeadlineMs, network)
            ?: return TunnelProbe(success = false)
        // Proof already landed: the median gets only
        // [pingCapMs] on the connect path, never the
        // whole remaining proof budget (a 1 s proof in
        // a 6 s window used to median for ~5 s before
        // CONNECTED). Unmeasured ping stays — and the
        // monitor's first cycle fills it.
        val measureDeadlineMs = if (pingCapMs != null) {
            minOf(
                traceDeadlineMs,
                System.currentTimeMillis() + pingCapMs,
            )
        } else {
            traceDeadlineMs
        }
        val delay = if (
            measureDeadlineMs - System.currentTimeMillis() >= 500
        ) {
            measureRealDelayDirectMs(
                measureDeadlineMs, samples, network,
            )
        } else {
            null
        }
        return TunnelProbe(
            success = true,
            latencyMs = delay?.ms ?: Long.MAX_VALUE,
            exitCountry = trace["loc"],
            warpOn = trace["warp"] == "on" ||
                trace["warp"] == "plus",
            exitIp = trace["ip"],
            measuredAtMs = delay?.measuredAtMs ?: 0,
            samples = delay?.samples ?: 0,
        )
    }

    /** Quick throughput sample (~256 KB). Blocking — call on IO dispatcher. */
    fun probeThroughputKbps(timeoutMs: Int = 20_000): Long {
        val started = System.currentTimeMillis()
        val deadlineMs = started + timeoutMs
        return try {
            val conn = URL("https://speed.cloudflare.com/__down?bytes=262144")
                .openConnection(socksProxy()) as HttpURLConnection
            conn.connectTimeout = timeoutMs
            conn.readTimeout = timeoutMs
            conn.setRequestProperty("User-Agent", "WallWeb-Android")
            // Watchdog at the deadline (v0.7.6): a
            // trickling download is disconnected at the
            // sample window; partial bytes still count
            // toward the rate.
            val total = HttpBody.withDeadline(
                conn, deadlineMs,
            ) {
                conn.connect()
                if (conn.responseCode != 200) return 0
                HttpBody.read(
                    conn, deadlineMs, 262_144 + 65_536,
                ).bytes.size.toLong()
            }
            val elapsedMs = (System.currentTimeMillis() - started).coerceAtLeast(1)
            if (total == 0L) 0 else (total * 8) / elapsedMs // bits/ms == kbps
        } catch (t: Throwable) {
            0
        }
    }

    /**
     * SOCKS5 greeting against the local listener: true only
     * when the core is actually SERVING (answers 05 00).
     * Aether binds the listener before the tunnel exists but
     * serves it only after data-plane validation, so a
     * greeting answer is the core's own "tunnel validated"
     * signal at any log level. Blocking — IO.
     */
    fun socksGreetingOk(
        port: Int = Config.AETHER_SOCKS_PORT,
        timeoutMs: Int = 300,
    ): Boolean = try {
        java.net.Socket().use { socket ->
            socket.connect(
                InetSocketAddress("127.0.0.1", port),
                timeoutMs,
            )
            socket.soTimeout = timeoutMs
            socket.outputStream.write(byteArrayOf(0x05, 0x01, 0x00))
            socket.outputStream.flush()
            val reply = ByteArray(2)
            var read = 0
            while (read < 2) {
                val n = socket.inputStream.read(
                    reply, read, 2 - read,
                )
                if (n < 0) break
                read += n
            }
            read == 2 && reply[0] == 0x05.toByte() &&
                reply[1] == 0x00.toByte()
        }
    } catch (_: Throwable) {
        false
    }

    /**
     * Wait until the tunnel answers through SOCKS5 or
     * [budgetMs] runs out, then measure the real ping
     * (median HTTPS) capped at [pingCapMs] so Connected
     * is not held hostage by the measure. Too little
     * time left = ping unmeasured (—), never the cold
     * proof duration dressed up as ping; the monitor's
     * first cycle fills it. [stillAlive] lets the caller
     * abort early if the core process died.
     *
     * [socksGatedByValidation] (Aether cores): the SOCKS
     * listener is bound early but served only after the
     * core validates its data plane. Until the greeting
     * answers (or [validatedSignal] fires) there is nothing
     * for an HTTPS proof to prove, so poll the greeting
     * instead of burning 6 s HTTPS attempts against a
     * not-yet-serving listener. Once validated, the proof
     * gets a bounded window of its own: 12 s from
     * validation, even if that runs past [budgetMs] (grace
     * capped at budget + 15 s) — field log 2026-12-13, h2
     * validated in the tail at ~75 s and the route still
     * failed because no proof poll fit in what remained.
     * By default validation NEVER shrinks the deadline:
     * an exit-loc hunt's first validated tunnel can still
     * be rejected by the core's settle (exit unreadable /
     * wrong country), which then reconnects and rescans
     * inside the same core process — truncating the route
     * at validated+25 s killed that rescan mid-flight
     * (v0.7.63 target-US log: validated ~15 s, route
     * failed at exactly 40 s of a 45 s budget).
     *
     * [validatedProofWindowMs] (MASQUE connect path):
     * the caller instead owns the restart — a validated
     * tunnel whose exit stays unread for this short
     * window (~6 s, two proof-race rounds) fails fast
     * with validated=true and the service restarts on a
     * fresh gateway / next carrier, rather than waiting
     * out the whole route budget on the core's internal
     * rescan. Only pass it where such a restart exists.
     */
    suspend fun awaitReady(
        budgetMs: Long,
        stillAlive: () -> Boolean,
        cancelled: AtomicBoolean,
        socksGatedByValidation: Boolean = false,
        validatedSignal: () -> Boolean = { false },
        requireWarp: Boolean = false,
        pingCapMs: Long = 800,
        validatedProofWindowMs: Long? = null,
        // Wrong-exit negative cache: checked each poll
        // iteration; true aborts the attempt at
        // peer-pick time instead of after validation +
        // proof of a gateway already proved wrong.
        abortSignal: () -> Boolean = { false },
    ): TunnelProbe = withContext(Dispatchers.IO) {
        val startedAt = System.currentTimeMillis()
        var deadline = startedAt + budgetMs
        val hardCap = deadline + if (socksGatedByValidation) {
            VALIDATED_GRACE_CAP_MS
        } else {
            0L
        }
        var validatedAtMs = 0L
        var last = TunnelProbe(success = false)
        while (!cancelled.get()) {
            val remaining = deadline - System.currentTimeMillis()
            if (remaining <= 0) break
            if (!stillAlive()) break
            if (abortSignal()) {
                return@withContext last.copy(
                    success = false,
                    validated = validatedAtMs > 0 ||
                        last.validated,
                    abortedWrongExit = true,
                )
            }
            if (socksGatedByValidation && validatedAtMs == 0L) {
                if (validatedSignal() || socksGreetingOk()) {
                    validatedAtMs = System.currentTimeMillis()
                    deadline = if (
                        validatedProofWindowMs != null
                    ) {
                        // MASQUE exit-unread fast fail:
                        // proof must land inside the
                        // short window or the caller
                        // restarts fresh (see doc). The
                        // window may still extend past
                        // the route budget on late
                        // validation, capped by hardCap.
                        minOf(
                            hardCap,
                            validatedAtMs +
                                validatedProofWindowMs,
                        )
                    } else {
                        // Never SHRINK the deadline
                        // (v0.7.63 target-US log): the old
                        // min(budget, validated+25 s) cap
                        // failed the route at validated
                        // 15 s + 25 s = 40 s while the
                        // core was still reconnecting/
                        // rescanning after an unreadable
                        // exit. Validation only EXTENDS:
                        // late validation gets its 12 s
                        // proof grace past budget
                        // (hardCap), early validation
                        // keeps the full remaining route
                        // budget for proof rounds + core
                        // gateway rotation.
                        maxOf(
                            deadline,
                            minOf(
                                hardCap,
                                validatedAtMs +
                                    VALIDATED_PROOF_MS,
                            ),
                        )
                    }
                    DiagLog.log(
                        "tunnel validated, proof window",
                        "afterMs=${validatedAtMs - startedAt} " +
                            "proofBudgetMs=" +
                            "${deadline - validatedAtMs}",
                    )
                } else if (remaining > VALIDATED_PROOF_MS + 3_000) {
                    // Core still scanning/validating: a
                    // greeting poll is local and free; an
                    // HTTPS proof now can only time out
                    // against the unserved listener. The
                    // last stretch falls back to HTTPS
                    // polling in case a core variant serves
                    // without answering greetings our way.
                    delay(minOf(50L, remaining))
                    continue
                }
            }
            // Never let one probe overshoot the deadline.
            // Proof rounds race all endpoints (proofTrace
            // race), so a round cap is a real bound, not
            // three sequential shares: 5 s validated
            // (two full rounds fit the 12 s window; one
            // hanging endpoint no longer eats it — the
            // v0.7.58 h3 validated-but-proof-failed log),
            // 3 s inside the short MASQUE window (two
            // rounds fit ~6 s), 6 s while unvalidated.
            val nowMs = System.currentTimeMillis()
            last = probeOnce(
                timeoutMs = minOf(
                    when {
                        validatedAtMs > 0 &&
                            validatedProofWindowMs != null ->
                            3_000L
                        validatedAtMs > 0 -> 5_000L
                        else -> 6_000L
                    },
                    deadline - nowMs,
                ).toInt().coerceAtLeast(500),
                fastAccept = true,
                requireWarp = requireWarp,
                raceProof = true,
            )
            if (last.success) {
                // ~800 ms measure cap on the connect
                // path: proof already landed, Connected
                // must not wait on the median; an
                // unmeasured ping is filled by the
                // monitor's first cycle instead. (Ask
                // mode passes a wider cap — there the
                // ping is the user's pick data.)
                val measureDeadline = minOf(
                    hardCap,
                    System.currentTimeMillis() + pingCapMs,
                )
                val delay = if (
                    measureDeadline -
                    System.currentTimeMillis() >= 500 &&
                    stillAlive() && !cancelled.get()
                ) {
                    measureRealDelayMs(
                        deadlineMs = measureDeadline,
                    )
                } else {
                    null
                }
                return@withContext if (delay != null) {
                    last.copy(
                        latencyMs = delay.ms,
                        measuredAtMs = delay.measuredAtMs,
                        samples = delay.samples,
                    )
                } else {
                    last
                }
            }
            if (validatedAtMs > 0 && !last.validated) {
                last = last.copy(validated = true)
            }
            val left = deadline - System.currentTimeMillis()
            if (left <= 0) break
            // Readiness poll 100 ms: each poll is a full
            // HTTPS trace attempt, so tighter polling
            // burns handshakes for no faster win while
            // the core scans; 100 ms keeps readiness
            // latency low after validation.
            delay(minOf(100L, left))
        }
        last
    }
}
