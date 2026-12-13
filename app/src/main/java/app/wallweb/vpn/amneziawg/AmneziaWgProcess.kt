package app.wallweb.vpn.amneziawg

import android.content.Context
import android.util.Log
import app.wallweb.vpn.Config
import app.wallweb.vpn.CorePidFile
import app.wallweb.vpn.CrashLog
import app.wallweb.vpn.DiagLog
import app.wallweb.vpn.boundedLines
import java.io.File
import java.security.SecureRandom

/**
 * Runs the AmneziaWG core (libamneziawg.so, amneziawg-go +
 * netstack + SOCKS5) as a child process, same pattern as
 * AetherProcess. It deliberately listens on the SAME SOCKS5
 * port as Aether (1819): the two cores never run at once,
 * so TUN/Tun2Socks, proof probes, monitor and in-place
 * failover need no port switching when the winner changes
 * between Aether and AmneziaWG.
 *
 * Identity lives in filesDir/amneziawg/ and is NEVER wiped
 * (Cloudflare rate-limits re-registration): one WARP device
 * per install, registered on first use.
 */
class AmneziaWgProcess(private val context: Context) {

    @Volatile
    private var process: Process? = null

    // v0.7.16: processes we stopped on purpose. The old
    // expected=(process!==proc) check failed because
    // stop() keeps the reference until exit is confirmed,
    // so every user disconnect logged "exited
    // unexpectedly" in the error log.
    // Thread-safe (cores audit PART A): stopAsync's thread,
    // stop() and the log-drain thread all touch this set;
    // a plain WeakHashMap set can corrupt under that race.
    private val intentionalStops: MutableSet<Process> =
        java.util.concurrent.ConcurrentHashMap.newKeySet()

    private val logLock = Any()
    private val recentLog = ArrayDeque<String>()

    // Log-drain generation (all-cores audit, same as
    // AetherProcess): a stopped core's buffered lines
    // must not land in the next core's tail — a stale
    // "proven" line would make provenEndpoint() report
    // the OLD endpoint as the new core's proven one.
    @Volatile
    private var logGeneration = 0

    val isRunning: Boolean
        get() = process?.let {
            runCatching { it.exitValue() }.isFailure
        } ?: false

    /** Identity of the current core process (proof re-checks,
     *  same audit rule as AetherProcess.processToken). */
    val processToken: Any? get() = process

    fun logTail(): List<String> =
        synchronized(logLock) { recentLog.toList() }

    fun binaryFile(): File = File(
        context.applicationInfo.nativeLibraryDir, "libamneziawg.so",
    )

    fun identityDir(): File =
        File(context.filesDir, "amneziawg").apply { mkdirs() }

    /** Second WARP device identity (WARP-in-WARP inner
     *  hop): its own directory, same never-wipe rule. */
    fun identityDir2(): File =
        File(context.filesDir, "amneziawg2").apply { mkdirs() }

    /**
     * Ensure a registered device exists, registering on first
     * use within [budgetMs]. Blocking — IO thread. Returns
     * the device or null (registration unreachable/refused).
     */
    fun ensureDevice(budgetMs: Long): WarpDevice? =
        // Global lock (cores audit PART A): the service and
        // diagnostics each own an AmneziaWgProcess instance;
        // per-instance locking let both register at once
        // and mint two devices.
        synchronized(DEVICE_LOCK) {
            ensureDeviceLocked(identityDir(), budgetMs)
        }

    /** Second device for WARP-in-WARP (inner hop). */
    fun ensureSecondDevice(budgetMs: Long): WarpDevice? =
        synchronized(DEVICE_LOCK) {
            ensureDeviceLocked(identityDir2(), budgetMs)
        }

    private fun ensureDeviceLocked(
        dir: File,
        budgetMs: Long,
    ): WarpDevice? {
        val file = File(dir, "device.json")
        val pendingFile = File(dir, "device-pending.json")
        // In-memory registration cache: once a device is
        // loaded/registered in this process, later routes
        // (failover, scan, warp-in-warp) reuse it with no
        // file or network work at all.
        DEVICE_CACHE[dir.absolutePath]?.let { return it }
        if (file.exists()) {
            WarpDevice.fromJson(
                runCatching { file.readText() }.getOrDefault(""),
            )?.let {
                // Device wins; a stale pending file must not
                // resurrect a second identity later.
                runCatching { pendingFile.delete() }
                DEVICE_CACHE[dir.absolutePath] = it
                return it
            }
        }
        // Completed pending device (device.json persist
        // failed last time, or process died between PATCH
        // and persist): promote with no network call and
        // no new registration.
        if (pendingFile.exists()) {
            WarpDevice.fromJson(
                runCatching { pendingFile.readText() }
                    .getOrDefault(""),
            )?.let { device ->
                if (persistDevice(file, device)) {
                    runCatching { pendingFile.delete() }
                }
                DEVICE_CACHE[dir.absolutePath] = device
                return device
            }
        }
        if (file.exists()) {
            // Corrupt identity: keep it for forensics under
            // a unique name (a fixed .corrupt name made
            // renameTo fail when one already existed, and
            // the corrupt file then blocked every persist).
            DiagLog.log("amneziawg device file corrupt, re-registering")
            val corrupt = File(
                dir,
                "device.json.corrupt-" +
                    System.currentTimeMillis(),
            )
            if (!runCatching { file.renameTo(corrupt) }
                    .getOrDefault(false)
            ) {
                runCatching { file.delete() }
            }
        }
        // Negative cache (v0.7.58 log): a just-failed
        // registration must not repeat immediately for the
        // next candidate — amneziawg burned 4x 5 s POST
        // timeouts and warp_scan then repeated the whole
        // sequence. Suppress until the failure cooldown
        // (45 s pre-send, longer for ambiguous/refused/
        // rate-limited) expires or the network changes.
        // Positive device/pending checks above already
        // returned, so this only blocks network work.
        val cooldownLeftMs = synchronized(FAILURE_LOCK) {
            (FAILURE_CACHE[dir.absolutePath] ?: 0L) -
                System.currentTimeMillis()
        }
        if (cooldownLeftMs > 0) {
            DiagLog.log(
                "amneziawg warp registration suppressed",
                "recent failure, cooldownLeftMs=" +
                    cooldownLeftMs,
            )
            return null
        }
        val deadline = System.currentTimeMillis() + budgetMs
        val result = WarpRegistration.register(
            deadline, pendingFile,
        )
        val device = result.device ?: run {
            if (result.cooldownMs > 0) {
                synchronized(FAILURE_LOCK) {
                    FAILURE_CACHE[dir.absolutePath] =
                        System.currentTimeMillis() +
                            result.cooldownMs
                }
            }
            return null
        }
        synchronized(FAILURE_LOCK) {
            FAILURE_CACHE.remove(dir.absolutePath)
        }
        if (persistDevice(file, device)) {
            runCatching { pendingFile.delete() }
        }
        // Persist failure is no longer fatal to identity:
        // the completed pending file promotes next time
        // instead of re-registering.
        DEVICE_CACHE[dir.absolutePath] = device
        return device
    }

    /** Atomic device.json write; true only when the
     *  rename actually landed (the old code ignored
     *  renameTo's result and re-registered next start). */
    private fun persistDevice(
        file: File, device: WarpDevice,
    ): Boolean = try {
        val tmp = File(file.parentFile, "device.json.tmp")
        tmp.writeText(device.toJson())
        if (tmp.renameTo(file)) {
            true
        } else {
            // Destination may exist (corrupt leftover):
            // direct write, then verify by reading back.
            file.writeText(device.toJson())
            tmp.delete()
            WarpDevice.fromJson(file.readText()) != null
        }
    } catch (t: Throwable) {
        Log.w(TAG, "device persist failed", t)
        false
    }

    /**
     * Obfuscation params, randomized once per install in the
     * proven WARP range (ByeByeRKN LIGHT preset: Jc 3..6,
     * Jmin 40..64, Jmax = Jmin+20..60; S1/S2=0, H=1..4 are
     * pinned in the core). Per-install numbers mean no fixed
     * junk pattern for DPI to learn. The core (amneziawg-go
     * v3.1) adds the 3.1 client-side params itself: content
     * padding + randomized timers; server-side 3.1 params
     * cannot run against stock WARP — see
     * docs/amneziawg-3.1-2026-12-12.md.
     */
    fun obfuscationParams(): Triple<Int, Int, Int> {
        val file = File(identityDir(), "params.txt")
        try {
            val parts = file.readText().trim().split(",")
                .map { it.toInt() }
            if (parts.size == 3 && parts[0] in 3..6 &&
                parts[1] in 40..64 &&
                parts[2] in (parts[1] + 20)..(parts[1] + 60)
            ) {
                return Triple(parts[0], parts[1], parts[2])
            }
        } catch (_: Throwable) {
        }
        val random = SecureRandom()
        val jc = 3 + random.nextInt(4)
        val jmin = 40 + random.nextInt(25)
        val jmax = jmin + 20 + random.nextInt(41)
        runCatching { file.writeText("$jc,$jmin,$jmax") }
        return Triple(jc, jmin, jmax)
    }

    /**
     * Endpoint list for one start: last proven endpoint
     * first (fast path), then well-known WARP endpoints,
     * then sampled prefix/port combinations. Every address
     * in these /24s answers as a WARP endpoint (measured by
     * ByeByeRKN); 162.159.193.x is Zero Trust and excluded.
     * Sampling spreads users over addresses/ports instead of
     * hammering the few public-generator defaults.
     */
    fun endpointList(): List<String> =
        endpointList(MAX_ENDPOINTS, null)

    /**
     * Bounded-scan endpoint list (2026-12-12): up to
     * [MAX_SCAN_ENDPOINTS] candidates — per-network best
     * first, then last proven, well-known, then sampled
     * prefix/port pairs. The core handshake-ranks them
     * (scan=1); data cost is one initiation each.
     */
    fun scanEndpointList(networkKey: String?): List<String> =
        endpointList(
            MAX_SCAN_ENDPOINTS,
            networkKey?.let {
                app.wallweb.vpn.Prefs.warpScanBest(it)
            },
        )

    private fun endpointList(
        max: Int,
        preferred: String?,
    ): List<String> {
        val out = LinkedHashSet<String>()
        preferred?.takeIf { isEndpointShape(it) }
            ?.let { out += it }
        lastGoodEndpoint()?.let { out += it }
        out += WELL_KNOWN
        val random = SecureRandom()
        val prefixes = PREFIXES.shuffled(random)
        var i = 0
        while (out.size < max && i < 128) {
            val prefix = prefixes[i % prefixes.size]
            val host = 1 + random.nextInt(254)
            val port = PORTS[random.nextInt(PORTS.size)]
            out += "$prefix$host:$port"
            i++
        }
        return out.toList()
    }

    private fun lastGoodEndpoint(): String? = try {
        // Shape-checked (cores audit PART A): a corrupt
        // last-endpoint file used to poison every core
        // config (Go parse rejects the whole file), so
        // AmneziaWG failed forever with no self-heal.
        File(identityDir(), "last-endpoint.txt").readText()
            .trim().takeIf { isEndpointShape(it) }
    } catch (_: Throwable) {
        null
    }

    private fun isEndpointShape(value: String): Boolean {
        val hostPort = if (value.startsWith("[")) {
            val close = value.indexOf(']')
            if (close < 0 || close + 1 >= value.length ||
                value[close + 1] != ':'
            ) {
                return false
            }
            value.substring(1, close) to
                value.substring(close + 2)
        } else {
            val idx = value.lastIndexOf(':')
            if (idx <= 0) return false
            value.substring(0, idx) to value.substring(idx + 1)
        }
        val port = hostPort.second.toIntOrNull() ?: return false
        if (port !in 1..65535) return false
        return WarpDevice.isIpv4(hostPort.first) ||
            ":" in hostPort.first
    }

    /** Remember the endpoint the core proved (parsed from its
     *  log by the caller after a successful proof). */
    fun rememberEndpoint(endpoint: String) {
        runCatching {
            File(identityDir(), "last-endpoint.txt")
                .writeText(endpoint)
        }
    }

    /** Endpoint from the core's "proven" log line, if any. */
    fun provenEndpoint(): String? {
        val line = logTail().lastOrNull {
            it.contains(" proven warp=on ") &&
                !it.contains("hop=inner")
        } ?: return null
        return Regex("""endpoint (\S+) proven""")
            .find(line)?.groupValues?.get(1)
    }

    /**
     * Start the core for [device] (AmneziaWG-over-WARP).
     * With [scan], the bounded endpoint scan ranks up to
     * 24 endpoints by handshake RTT first (per-network
     * best from [networkKey] leads the list).
     */
    @Synchronized
    fun start(
        device: WarpDevice,
        scan: Boolean = false,
        networkKey: String? = null,
    ): Boolean {
        val endpoints = if (scan) {
            scanEndpointList(networkKey)
        } else {
            endpointList()
        }
        return startCore(
            label = if (scan) "warp-scan" else "amneziawg",
        ) { jc, jmin, jmax, dns ->
            buildString {
                appendLine("# WallWeb AmneziaWG core config")
                appendLine("private_key=${device.privateKeyB64}")
                appendLine(
                    "peer_public_key=${device.peerPublicKeyB64}",
                )
                appendLine("address_v4=${device.addressV4}")
                if (device.addressV6.isNotBlank()) {
                    appendLine("address_v6=${device.addressV6}")
                }
                endpoints.forEach { appendLine("endpoint=$it") }
                appendLine("jc=$jc")
                appendLine("jmin=$jmin")
                appendLine("jmax=$jmax")
                appendLine("mtu=1280")
                appendLine("socks_port=${Config.AETHER_SOCKS_PORT}")
                appendLine("dns=$dns")
                if (scan) appendLine("scan=1")
                appendLine("first_budget_ms=6000")
                appendLine("budget_ms=4000")
            }
        }
    }

    /**
     * Start plain WireGuard to a VPNBook server with the
     * user's imported 7-day config. [endpointIps] are the
     * resolved server IPs crossed with the UDP port ladder
     * by the caller; proof mode "any" + expected country
     * (exit must be the server's country, warp=off).
     */
    @Synchronized
    fun startVpnBookWg(
        config: app.wallweb.vpn.vpnbook.VpnBookWgConfig,
        endpoints: List<String>,
    ): Boolean = startCore(label = "vpnbook-wg") {
            jc, jmin, jmax, dns ->
        buildString {
            appendLine("# WallWeb VPNBook WireGuard config")
            appendLine("private_key=${config.privateKeyB64}")
            appendLine("peer_public_key=${config.peerPublicKeyB64}")
            config.presharedKeyB64?.let {
                appendLine("preshared_key=$it")
            }
            appendLine("address_v4=${config.addressV4}")
            if (config.addressV6.isNotBlank()) {
                appendLine("address_v6=${config.addressV6}")
            }
            endpoints.forEach { appendLine("endpoint=$it") }
            appendLine("jc=$jc")
            appendLine("jmin=$jmin")
            appendLine("jmax=$jmax")
            appendLine("mtu=1280")
            appendLine("socks_port=${Config.AETHER_SOCKS_PORT}")
            appendLine("dns=$dns")
            appendLine("prove_mode=any")
            appendLine("expected_loc=${config.countryCode}")
            appendLine("first_budget_ms=6000")
            appendLine("budget_ms=4000")
        }
    }

    /**
     * Start WARP-in-WARP: [outer] device carries the
     * [inner] device's UDP; SOCKS5 sits on the inner
     * tunnel. Outer endpoints are scan-ranked; inner
     * endpoints rotate. Exit country is proven by the
     * caller — foreign is possible, never guaranteed.
     */
    @Synchronized
    fun startWarpInWarp(
        outer: WarpDevice,
        inner: WarpDevice,
        networkKey: String?,
        scan: Boolean = true,
    ): Boolean {
        // Screen-off (rank 7): no 24-endpoint outer
        // scan; proven/well-known endpoints only.
        val outerEndpoints = if (scan) {
            scanEndpointList(networkKey)
        } else {
            endpointList()
        }
        val innerEndpoints = endpointList()
            .filter { it !in outerEndpoints }
            .take(8)
            .ifEmpty { endpointList().take(8) }
        return startCore(label = "warp-in-warp") {
                jc, jmin, jmax, dns ->
            buildString {
                appendLine("# WallWeb WARP-in-WARP core config")
                appendLine("private_key=${outer.privateKeyB64}")
                appendLine(
                    "peer_public_key=${outer.peerPublicKeyB64}",
                )
                appendLine("address_v4=${outer.addressV4}")
                if (outer.addressV6.isNotBlank()) {
                    appendLine("address_v6=${outer.addressV6}")
                }
                outerEndpoints.forEach {
                    appendLine("endpoint=$it")
                }
                appendLine("jc=$jc")
                appendLine("jmin=$jmin")
                appendLine("jmax=$jmax")
                appendLine("mtu=1280")
                appendLine("socks_port=${Config.AETHER_SOCKS_PORT}")
                appendLine("dns=$dns")
                if (scan) appendLine("scan=1")
                appendLine("first_budget_ms=8000")
                appendLine("budget_ms=6000")
                appendLine(
                    "inner_private_key=${inner.privateKeyB64}",
                )
                appendLine(
                    "inner_peer_public_key=" +
                        inner.peerPublicKeyB64,
                )
                appendLine("inner_address_v4=${inner.addressV4}")
                if (inner.addressV6.isNotBlank()) {
                    appendLine(
                        "inner_address_v6=${inner.addressV6}",
                    )
                }
                innerEndpoints.forEach {
                    appendLine("inner_endpoint=$it")
                }
            }
        }
    }

    /**
     * Shared core launcher. Returns false if the binary
     * is missing or a predecessor still holds the SOCKS
     * port. Does not wait for tunnel readiness — the core
     * rotates endpoints and self-proves; the service's
     * HTTPS proof through SOCKS5 is the final gate.
     */
    @Synchronized
    private fun startCore(
        label: String,
        configText: (Int, Int, Int, String) -> String,
    ): Boolean {
        stop()
        if (isRunning) {
            DiagLog.log(
                "amneziawg start aborted",
                "previous core still running",
            )
            return false
        }
        logGeneration++
        synchronized(logLock) { recentLog.clear() }
        // Shared port with Aether: reap either core's orphan.
        if (!CorePidFile.reapOrphanAny(
                context, Config.AETHER_SOCKS_PORT,
                listOf(
                    "amneziawg" to "libamneziawg.so",
                    "aether" to "libaether.so",
                ),
            )
        ) {
            DiagLog.log(
                "amneziawg start aborted",
                "SOCKS port held by unknown owner",
            )
            return false
        }
        val binary = binaryFile()
        if (!binary.exists()) {
            CrashLog.note(
                "libamneziawg.so missing at ${binary.absolutePath} " +
                    "abis=" + android.os.Build.SUPPORTED_ABIS
                    .joinToString(","),
            )
            return false
        }
        val (jc, jmin, jmax) = obfuscationParams()
        val dns = chosenDns()
        val text = configText(jc, jmin, jmax, dns)
        val dir = identityDir()
        val configFile = File(dir, "core.conf")
        try {
            configFile.writeText(text)
        } catch (t: Throwable) {
            CrashLog.record("amneziawg config write", t)
            return false
        }
        CrashLog.note(
            "starting AmneziaWG mode=$label jc=$jc " +
                "jmin=$jmin jmax=$jmax " +
                "binary=${binary.length()}B",
        )
        return try {
            val builder = ProcessBuilder(
                binary.absolutePath,
                "--config", configFile.absolutePath,
            ).directory(dir).redirectErrorStream(true)
            builder.environment()["HOME"] = dir.absolutePath
            builder.environment()["TMPDIR"] =
                context.cacheDir.absolutePath
            val started = builder.start()
            try { started.outputStream.close() } catch (_: Throwable) {}
            process = started
            CorePidFile.record(
                context, "amneziawg", started,
                Config.AETHER_SOCKS_PORT, "libamneziawg.so",
            )
            val generation = logGeneration
            Thread({
                try { drainLog(started, generation) } catch (_: Throwable) {}
            }, "amneziawg-log").apply { isDaemon = true }.start()
            true
        } catch (t: Throwable) {
            Log.e(TAG, "failed to exec AmneziaWG", t)
            CrashLog.record("AmneziaWG exec", t)
            false
        }
    }

    /** Chosen DNS service for in-tunnel domain resolution,
     *  same rule as AetherProcess (Iranian services fall
     *  back to Cloudflare inside the tunnel). */
    private fun chosenDns(): String = try {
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

    @Synchronized
    fun stopAsync() {
        val current = process ?: return
        Thread({ stopProcess(current) }, "amneziawg-stop")
            .apply { isDaemon = true }.start()
    }

    @Synchronized
    fun stop() {
        val current = process ?: return
        stopProcess(current)
    }

    /** Stop ONLY the exact core [token] (instant-switch
     *  audit, AetherProcess.stopIfProcess parity). */
    @Synchronized
    fun stopIfProcess(token: Any?) {
        val current = process ?: return
        if (token == null || current !== token) return
        stopProcess(current)
    }

    // Synchronized with start()/stop() (cores audit
    // PART A): stopAsync's thread raced a fresh start —
    // it could delete the new core's core.conf between
    // write and exec, or destroy/wait concurrently.
    @Synchronized
    private fun stopProcess(current: Process) {
        intentionalStops += current
        // core.conf carries the device private key:
        // delete it when the core stops (v0.7.23), it
        // is rewritten on every start. Only when this
        // process still owns it — a newer core's config
        // is not ours to delete.
        if (process === current) {
            try {
                java.io.File(identityDir(), "core.conf").delete()
            } catch (_: Throwable) {
            }
        }
        try {
            current.destroy()
            if (!current.waitFor(
                    800, java.util.concurrent.TimeUnit.MILLISECONDS,
                )
            ) {
                current.destroyForcibly()
                current.waitFor(
                    800, java.util.concurrent.TimeUnit.MILLISECONDS,
                )
            }
        } catch (t: Throwable) {
            Log.w(TAG, "error stopping AmneziaWG", t)
        }
        if (process === current &&
            runCatching { current.exitValue() }.isSuccess
        ) {
            process = null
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
                synchronized(logLock) {
                    recentLog.addLast(line)
                    while (recentLog.size > MAX_LOG_LINES) {
                        recentLog.removeFirst()
                    }
                }
            }
        } catch (_: Throwable) {
        }
        val code = runCatching { proc.exitValue() }.getOrNull()
        // Identity check + clear under the start/stop
        // monitor (all-cores audit): a stale drain must
        // not null a fresh core's reference.
        val expected = synchronized(this) {
            val wasCurrent = process === proc
            if (code != null && wasCurrent) process = null
            !wasCurrent || intentionalStops.remove(proc)
        }
        Log.i(TAG, "AmneziaWG exited (code=$code expected=$expected)")
        if (!expected) {
            CrashLog.note(
                "AmneziaWG exited unexpectedly code=$code " +
                    "tail=${logTail().takeLast(3)}",
            )
        }
    }

    companion object {
        private val DEVICE_LOCK = Any()

        /** dir path -> registered device (see
         *  ensureDeviceLocked). Guarded by DEVICE_LOCK. */
        private val DEVICE_CACHE =
            mutableMapOf<String, WarpDevice>()

        /** dir path -> registration-cooldown-until ms
         *  (see ensureDeviceLocked). Separate lock so a
         *  network-change note never blocks behind a
         *  registration holding DEVICE_LOCK. */
        private val FAILURE_LOCK = Any()
        private val FAILURE_CACHE =
            mutableMapOf<String, Long>()

        @Volatile
        private var lastNetworkKey: String? = null

        /**
         * Network changed: failure cooldowns and
         * dead-endpoint marks from the old network must
         * not block registration on the new one. Called
         * by the service next to ResolverRacer's note.
         */
        fun noteNetworkKey(key: String) {
            if (key.isEmpty() || key == "none") return
            synchronized(FAILURE_LOCK) {
                val previous = lastNetworkKey
                if (previous != null && previous != key) {
                    FAILURE_CACHE.clear()
                }
                lastNetworkKey = key
            }
            WarpRegistration.noteNetworkKey(key)
        }

        private const val TAG = "AmneziaWgProcess"
        private const val MAX_LOG_LINES = 200
        private const val MAX_ENDPOINTS = 12

        /** Bounded scan cap (matches the Go core cap):
         *  24 handshake initiations, kilobytes of data. */
        const val MAX_SCAN_ENDPOINTS = 24

        private val WELL_KNOWN = listOf(
            // 4500 first: the endpoint proven on the
            // phone (SamanTel) after 2408/500 timed out.
            "188.114.97.1:4500",
            "162.159.192.1:2408",
            "162.159.195.1:500",
            "162.159.192.5:1701",
            "[2606:4700:d0::a29f:c001]:2408",
        )
        private val PREFIXES = listOf(
            "162.159.192.", "162.159.195.",
            "188.114.96.", "188.114.97.",
            "188.114.98.", "188.114.99.",
            "8.6.112.", "8.34.70.", "8.34.146.",
            "8.35.211.", "8.39.125.", "8.39.204.",
            "8.39.214.", "8.47.69.",
        )
        private val PORTS = listOf(
            2408, 500, 1701, 4500, 854, 859, 864, 878, 880,
            890, 891, 894, 903, 908, 928, 934, 939, 942, 943,
            945, 946, 955, 968, 987, 988, 1002, 1010, 1014,
            1018, 1070, 1074, 1180, 1387, 1843, 2371, 2506,
            3138, 3476, 3581, 3854, 4177, 4198, 4233, 5279,
            5956, 7103, 7152, 7156, 7281, 7559, 8319, 8742,
            8854, 8886,
        )
    }
}
