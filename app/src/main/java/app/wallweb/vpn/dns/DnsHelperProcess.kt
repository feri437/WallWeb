package app.wallweb.vpn.dns

import android.content.Context
import android.util.Log
import app.wallweb.vpn.CorePidFile
import app.wallweb.vpn.DiagLog
import app.wallweb.vpn.boundedLines
import java.io.File
import java.net.InetSocketAddress
import java.net.Socket
import java.security.SecureRandom

/**
 * Encrypted-DNS helper process (libdnshelper.so, Go +
 * quic-go; source in native/dnshelper): DNS-over-QUIC and
 * DNSCrypt v2 incl. Anonymized DNSCrypt relays. It runs as
 * a child process like the other cores — same UID, so the
 * DNS-only TUN's addDisallowedApplication exclusion covers
 * its sockets and they never loop into the TUN.
 *
 * One process serves every upstream group (bootstrap, DoQ,
 * DNSCrypt, anonymized); the app picks a group per query.
 * There is no plain-DNS upstream in the helper: a group
 * either answers encrypted or fails, and callers fail
 * closed (SERVFAIL) instead of leaking the query.
 *
 * Wire protocol (loopback TCP, one query per connection):
 * request  u16 len | token[16] | group u8 | timeoutMs u16 | DNS
 * response u16 len | status u8 | transport u8 | DNS
 * The token is random per launch so other apps cannot use
 * the helper as a DNS oracle.
 */
object DnsHelperProcess {

    private const val TAG = "DnsHelper"
    const val BINARY = "libdnshelper.so"

    // Transport codes reported by the helper.
    const val TRANSPORT_DOQ = 1
    const val TRANSPORT_DNSCRYPT = 2
    const val TRANSPORT_ANON = 3

    @Volatile
    private var appContext: Context? = null

    @Volatile
    private var process: Process? = null

    @Volatile
    private var port: Int = -1

    @Volatile
    private var token: ByteArray? = null

    fun init(context: Context) {
        appContext = context.applicationContext
    }

    fun available(): Boolean {
        val ctx = appContext ?: return false
        return File(
            ctx.applicationInfo.nativeLibraryDir, BINARY,
        ).exists()
    }

    val isRunning: Boolean
        get() = process?.isAlive == true && port > 0

    /**
     * Start the helper if needed. Blocking (process spawn +
     * READY line, ~100 ms) — IO dispatcher. False when the
     * binary is missing for this ABI or startup failed;
     * encrypted services must then fail honestly, never
     * fall back to plain DNS.
     */
    @Synchronized
    fun ensureStarted(): Boolean {
        if (isRunning) return true
        // Reap a dead predecessor (idle self-exit /
        // crash) instead of dropping its reference
        // unwaited (PART B zombie hygiene).
        process?.let { dead ->
            if (!dead.isAlive) {
                try { dead.waitFor() } catch (_: Throwable) {}
                if (process === dead) {
                    process = null
                    port = -1
                    token = null
                }
            }
        }
        val ctx = appContext ?: return false
        val binary = File(
            ctx.applicationInfo.nativeLibraryDir, BINARY,
        )
        if (!binary.exists()) {
            DiagLog.log("dns helper missing", "lib=$BINARY")
            return false
        }
        // Reap a recorded orphan from a crashed session
        // (dynamic port + random token make it harmless,
        // but it should not accumulate).
        try {
            val recorded = File(ctx.filesDir, "core-dnshelper.pid")
                .readText().trim().split(" ")
            recorded.getOrNull(2)?.toIntOrNull()?.let { oldPort ->
                CorePidFile.reapOrphan(
                    ctx, "dnshelper", oldPort, BINARY,
                )
            }
        } catch (_: Throwable) {
        }
        val newToken = ByteArray(16).also {
            SecureRandom().nextBytes(it)
        }
        // Token goes over stdin, never argv (PART B:
        // /proc cmdline is same-UID readable; stdin EOF
        // also tells the helper the app died).
        val args = mutableListOf(binary.absolutePath)
        for ((groupId, specs) in EncryptedDns.groups) {
            args += "-group"
            args += "$groupId=" + specs.joinToString(";")
        }
        val started = try {
            ProcessBuilder(args)
                .redirectErrorStream(false)
                .start()
        } catch (t: Throwable) {
            Log.w(TAG, "dns helper start failed", t)
            DiagLog.log("dns helper start failed", "${t.message}")
            return false
        }
        try {
            started.outputStream.apply {
                write(
                    (newToken.joinToString("") {
                        "%02x".format(it)
                    } + "\n").toByteArray(Charsets.US_ASCII),
                )
                flush()
            }
        } catch (t: Throwable) {
            DiagLog.log("dns helper token write failed", "${t.message}")
            try { started.destroyForcibly() } catch (_: Throwable) {}
            try {
                started.waitFor(
                    1, java.util.concurrent.TimeUnit.SECONDS,
                )
            } catch (_: Throwable) {}
            return false
        }
        // Drain stderr so a chatty helper never blocks on a
        // full pipe; keep the tail for diagnostics.
        Thread({
            // v0.7.16: throttle helper stderr — a dead
            // upstream (dnscrypt 9.9.9.9 timeout in phone
            // log) repeated per query. Same line at most
            // once per 5 min, with suppressed count.
            var lastLine = ""
            var lastAt = 0L
            var suppressed = 0
            try {
                // Bounded lines (all-cores audit): cap
                // before allocation, not after take(200).
                boundedLines(started.errorStream) {
                    val line = it.take(200)
                    val now = System.currentTimeMillis()
                    if (line == lastLine && now - lastAt < 300_000) {
                        suppressed++
                    } else {
                        DiagLog.log(
                            "dnshelper",
                            line + if (suppressed > 0) {
                                " (suppressed $suppressed repeats)"
                            } else "",
                        )
                        lastLine = line
                        lastAt = now
                        suppressed = 0
                    }
                }
            } catch (_: Throwable) {
            }
        }, "dnshelper-stderr").apply { isDaemon = true; start() }
        // READY <port> on stdout, bounded wait.
        val readyPort = try {
            val lineRef = java.util.concurrent.atomic.AtomicReference<String?>(null)
            val deadline = System.currentTimeMillis() + 3_000
            val readThread = Thread {
                try {
                    // Bounded lines (all-cores audit):
                    // first line is READY <port>; drain
                    // stdout for the helper's whole life
                    // (PART B) so later output cannot
                    // fill the pipe and wedge it, and an
                    // endless line cannot OOM us.
                    boundedLines(started.inputStream) { extra ->
                        if (!lineRef.compareAndSet(null, extra)) {
                            DiagLog.log(
                                "dnshelper-stdout",
                                extra.take(200),
                            )
                        }
                    }
                } catch (_: Throwable) {
                }
            }.apply { isDaemon = true; start() }
            // Poll for READY instead of joining the
            // drain thread (all-cores audit): the drain
            // runs for the helper's whole life, so join
            // always burned the full 3 s budget even
            // when READY arrived instantly.
            while (lineRef.get() == null && readThread.isAlive &&
                System.currentTimeMillis() < deadline
            ) {
                Thread.sleep(10)
            }
            lineRef.get()?.removePrefix("READY ")?.trim()?.toIntOrNull()
        } catch (_: Throwable) {
            null
        }
        if (readyPort == null || !started.isAlive) {
            DiagLog.log("dns helper no READY")
            try { started.outputStream.close() } catch (_: Throwable) {}
            try { started.destroyForcibly() } catch (_: Throwable) {}
            try {
                started.waitFor(
                    1, java.util.concurrent.TimeUnit.SECONDS,
                )
            } catch (_: Throwable) {}
            return false
        }
        process = started
        port = readyPort
        token = newToken
        CorePidFile.record(ctx, "dnshelper", started, readyPort, BINARY)
        DiagLog.log("dns helper started", "port=$readyPort")
        return true
    }

    @Synchronized
    fun stop() {
        val ctx = appContext
        val current = process
        // Close stdin first: the helper exits on EOF;
        // destroy is the fallback. Wait and reap
        // (PART B): the old fire-and-forget destroy
        // dropped the reference + pidfile while the
        // helper might still live, so helpers could
        // accumulate and the orphan record was gone.
        try { current?.outputStream?.close() } catch (_: Throwable) {}
        try { current?.destroy() } catch (_: Throwable) {}
        val exited = try {
            current?.waitFor(
                1, java.util.concurrent.TimeUnit.SECONDS,
            ) ?: true
        } catch (_: Throwable) {
            false
        }
        if (!exited) {
            try { current?.destroyForcibly() } catch (_: Throwable) {}
            try {
                current?.waitFor(
                    1, java.util.concurrent.TimeUnit.SECONDS,
                )
            } catch (_: Throwable) {}
        }
        if (current == null || !current.isAlive) {
            if (process === current) process = null
            port = -1
            token = null
            if (ctx != null) CorePidFile.clear(ctx, "dnshelper")
        } else {
            DiagLog.log(
                "dns helper stop: still alive",
                "keeping reference + pidfile for reap",
            )
        }
    }

    /**
     * One encrypted query through [group]. Returns the raw
     * DNS response + transport code, or null on any failure
     * (helper down, group failed, timeout). Callers MUST
     * validate with [DnsResponseCheck] before use.
     * Blocking — IO dispatcher.
     */
    fun query(
        group: Int, msg: ByteArray, timeoutMs: Int,
    ): Pair<ByteArray, Int>? {
        if (!ensureStarted()) return null
        // Port+token as one snapshot (PART B): reading
        // them separately could pair a restarted
        // helper's port with the old token (auth fail)
        // or a stopped helper's -1 port.
        val (currentPort, currentToken) = synchronized(this) {
            port to token
        }
        if (currentPort <= 0 || currentToken == null) return null
        if (msg.isEmpty() || msg.size > 4096) return null
        // u16 frame field + soTimeout arithmetic:
        // an unbounded timeoutMs truncated/overflowed.
        val boundedTimeoutMs = timeoutMs.coerceIn(100, 30_000)
        return try {
            Socket().use { socket ->
                socket.connect(
                    InetSocketAddress("127.0.0.1", currentPort),
                    1_000,
                )
                socket.soTimeout = boundedTimeoutMs + 1_000
                val frameLen = 16 + 1 + 2 + msg.size
                val frame = ByteArray(2 + frameLen)
                frame[0] = (frameLen shr 8).toByte()
                frame[1] = frameLen.toByte()
                currentToken.copyInto(frame, 2)
                frame[18] = group.toByte()
                frame[19] = (boundedTimeoutMs shr 8).toByte()
                frame[20] = boundedTimeoutMs.toByte()
                msg.copyInto(frame, 21)
                socket.getOutputStream().apply {
                    write(frame)
                    flush()
                }
                val input = socket.getInputStream()
                val lenBuf = ByteArray(2)
                if (!readFully(input, lenBuf)) return null
                val respLen = ((lenBuf[0].toInt() and 0xFF) shl 8) or
                    (lenBuf[1].toInt() and 0xFF)
                if (respLen < 2 || respLen > 65_537) return null
                val resp = ByteArray(respLen)
                if (!readFully(input, resp)) return null
                if (resp[0].toInt() != 0) return null
                val dns = resp.copyOfRange(2, resp.size)
                if (dns.size < 12) return null
                dns to (resp[1].toInt() and 0xFF)
            }
        } catch (t: Throwable) {
            Log.d(TAG, "dns helper query failed: ${t.message}")
            null
        }
    }

    private fun readFully(
        input: java.io.InputStream, buffer: ByteArray,
    ): Boolean {
        var offset = 0
        while (offset < buffer.size) {
            val read = input.read(
                buffer, offset, buffer.size - offset,
            )
            if (read < 0) return false
            offset += read
        }
        return true
    }
}

/**
 * Encrypted upstream groups handed to the helper.
 *
 * DNSCrypt stamps are from the official minisign-signed
 * resolver/relay lists (download.dnscrypt.info, signed
 * 2026-12-07, signature verified when these were picked):
 * Quad9 (filtering, DNSSEC, no-log) and AdGuard default
 * (filtering, DNSSEC, no-log) plus dnscrypt.ca
 * (non-filtering, DNSSEC, no-log). Relays: CryptoStorm
 * Berlin/Netherlands and cryptids — different operators
 * from the resolvers they front, as anonymized DNSCrypt
 * requires. AdGuard is deliberately absent from the
 * anonymized group: live checks (2026-12-12) showed its
 * certificate fetch never answers through relays.
 *
 * DoQ endpoints: Quad9 dns.quad9.net:853 (official DoQ
 * launch 2026-03-31) and AdGuard dns.adguard-dns.com:853
 * (official quic:// endpoint), dialed by IP with the name
 * in SNI/certificate verification.
 */
object EncryptedDns {
    const val GROUP_BOOTSTRAP = 0
    const val GROUP_DOQ = 1
    const val GROUP_DNSCRYPT = 2
    const val GROUP_ANON = 3

    private const val STAMP_QUAD9 =
        "sdns://AQMAAAAAAAAADDkuOS45Ljk6ODQ0MyBnyEe4yHWM0SAkVUO-dWdG3zTfHYTAC4xHA2jfgh2GPhkyLmRuc2NyeXB0LWNlcnQucXVhZDkubmV0"
    private const val STAMP_ADGUARD =
        "sdns://AQMAAAAAAAAAETk0LjE0MC4xNC4xNDo1NDQzINErR_JS3PLCu_iZEIbq95zkSV2LFsigxDIuUso_OQhzIjIuZG5zY3J5cHQuZGVmYXVsdC5uczEuYWRndWFyZC5jb20"
    private const val STAMP_DNSCRYPT_CA =
        "sdns://AQcAAAAAAAAAEzE4NS4xMTEuMTg4LjQ2Ojg0NDMgC-tbTwd-08e_JtBJmgsvjAG9i10itE-LBNCwjTflezQiMi5kbnNjcnlwdC1jZXJ0LmRuc2NyeXB0LmNhLTEtaXB2NA"
    private const val RELAY_CS_BERLIN =
        "sdns://gREzNy4xMjAuMjE3Ljc1OjQ0Mw"
    private const val RELAY_CS_NL =
        "sdns://gRExODUuMTA3LjgwLjg0OjQ0Mw"
    private const val RELAY_CRYPTIDS =
        "sdns://gRE3NS4xMTkuMTQ0LjA6ODQ0Mw"

    private const val DOQ_QUAD9 = "doq:9.9.9.9:853:dns.quad9.net"
    private const val DOQ_ADGUARD =
        "doq:94.140.14.14:853:dns.adguard-dns.com"

    val groups: Map<Int, List<String>> = mapOf(
        GROUP_BOOTSTRAP to listOf(
            DOQ_QUAD9, DOQ_ADGUARD,
            "dnscrypt:$STAMP_QUAD9",
            "dnscrypt:$STAMP_ADGUARD",
        ),
        GROUP_DOQ to listOf(DOQ_QUAD9, DOQ_ADGUARD),
        GROUP_DNSCRYPT to listOf(
            "dnscrypt:$STAMP_QUAD9",
            "dnscrypt:$STAMP_ADGUARD",
            "dnscrypt:$STAMP_DNSCRYPT_CA",
        ),
        GROUP_ANON to listOf(
            "dnscrypt:$STAMP_QUAD9+relay:$RELAY_CS_BERLIN",
            "dnscrypt:$STAMP_QUAD9+relay:$RELAY_CS_NL",
            "dnscrypt:$STAMP_DNSCRYPT_CA+relay:$RELAY_CRYPTIDS",
        ),
    )
}
