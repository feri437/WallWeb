package app.wallweb.vpn.sstp

import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.util.Log
import app.wallweb.vpn.DiagLog
import app.wallweb.vpn.Prefs
import app.wallweb.vpn.SplitTunnel
import app.wallweb.vpn.vpngate.VpnGateServer
import java.io.BufferedInputStream
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.InputStream
import java.io.OutputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.nio.ByteBuffer
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.cert.X509Certificate
import java.util.UUID
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.TimeUnit
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLParameters
import javax.net.ssl.SSLSocket
import javax.net.ssl.TrustManager
import javax.net.ssl.X509TrustManager

/**
 * MS-SSTP client route to VPN Gate (SoftEther) volunteer servers.
 *
 * Why SSTP: genuine TLS on TCP/443 with an HTTPS-like duplex POST — no
 * OpenVPN/UDP fingerprint for DPI to match, foreign exit from the same
 * already-approved VPN Gate volunteers. The feed carries no SSTP port
 * field; SoftEther serves SSTP on its HTTPS listener, default 443, so
 * that is what we dial (server IP from the feed, no SNI on
 * the wire; the opengw hostname is used only locally for
 * cert SAN/pin checks and inside TLS as the HTTP Host).
 *
 * Implementation: compact in-app client (TLS + SSTP control + PPP
 * LCP/MS-CHAPv2/IPCP + TUN pump). Protocol behaviour and the
 * MS-CHAPv2/MD4/HLAK/crypto-binding derivations are adapted from
 * Open SSTP Client by KOBAYASHI Ittoku (MIT — see
 * assets/licenses/sstp/Open-SSTP-Client-MIT.txt).
 *
 * Certificate policy: volunteers normally present the shared
 * VPN Gate Let's Encrypt cert (CN=opengw.net, SAN *.opengw.net;
 * verified live 2026-12-12), but individual volunteers may present
 * something else, so we do not hard-require that chain. We accept
 * the presented cert (expiry still checked), bind
 * the PPP authentication to it via SSTP crypto binding (that is what
 * it is for), and pin its SHA-256 fingerprint per host on first use;
 * a changed fingerprint fails that server (failover tries the next).
 * Clearing connection memory in Settings clears the pins.
 *
 * Like the OpenVPN route, this route owns its TUN and the app itself
 * is NOT excluded (the TLS socket is protect()ed), so direct HTTPS
 * proof/monitor traffic really rides the tunnel. Smart Iran routing
 * does not apply (no per-flow hook).
 */
class SstpRoute(
    private val service: VpnService,
    /** DNS used when IPCP offers none (selected DNS service). */
    private val fallbackDns: () -> List<String>,
    /** Kill-switch hook (PART C audit): winner-session TUN
     *  died on its own; service arms blocking placeholder
     *  immediately. Probe sessions never fire it. */
    private val onTunDown: () -> Unit = {},
) {
    @Volatile var isConnected: Boolean = false
        private set
    @Volatile var authFailed: Boolean = false
        private set
    @Volatile var lastEvent: String = ""
        private set
    @Volatile var server: VpnGateServer? = null
        private set
    @Volatile var disconnectedSinceMs: Long = 0
        private set

    val bytesUp = AtomicLong(0)
    val bytesDown = AtomicLong(0)

    private val running = AtomicBoolean(false)
    /** Serializes connect() attempts on this singleton route.
     *  The service normally tries servers sequentially, but a
     *  second connect loop (user re-tap / switch / monitor
     *  recovery) can overlap a blocked attempt: coroutine
     *  cancellation does not interrupt socket IO, and the old
     *  connect() stop()ed and overwrote the shared
     *  socket/TUN/generation of the attempt in flight, so
     *  BOTH loops burned every server in seconds (phone log
     *  v0.7.45: 6 servers / 3 s). One attempt at a time now;
     *  a queued caller aborts the in-flight attempt first so
     *  it releases the lock fast instead of running to its
     *  deadline. stop() deliberately does NOT take this lock:
     *  it is the abort path. */
    private val connectLock = ReentrantLock()
    private val writeLock = Any()
    private val tunWriteLock = ReentrantLock()
    @Volatile private var socket: Socket? = null
    @Volatile private var tlsOut: OutputStream? = null
    @Volatile private var tunFd: ParcelFileDescriptor? = null
    @Volatile private var readerThread: Thread? = null
    @Volatile private var pumpThread: Thread? = null
    @Volatile private var generation = 0
    private val stateLock = Any()
    val sessionToken: Int get() = generation
    @Volatile private var sessionProbeOnly: Boolean = true
    @Volatile var oversizeDropped: Long = 0
        private set

    val isRunning: Boolean get() = running.get()

    data class Stats(val tunBytesIn: Long, val tunBytesOut: Long)
    fun stats(): Stats = Stats(bytesUp.get(), bytesDown.get())

    /**
     * Connect to [server] (blocking, IO dispatcher). True when PPP is
     * up, TUN established and pumps running. On false everything is
     * already torn down; caller may try the next server.
     */
    fun connect(
        server: VpnGateServer, timeoutMs: Long,
        port: Int = SSTP_PORT, probeOnly: Boolean = false,
        stillWanted: () -> Boolean = { true },
    ): Boolean {
        if (!stillWanted()) return false
        val queuedAt = System.currentTimeMillis()
        if (!connectLock.tryLock()) {
            // Superseded while queueing: never abort the
            // successor attempt that holds the lock.
            if (!stillWanted()) return false
            DiagLog.log(
                "sstp connect queued",
                "host=${server.hostName} another attempt " +
                    "in flight; aborting it",
            )
            // Abort the in-flight attempt (closes its socket,
            // its handshake IO fails at once) so the lock is
            // released in well under a second normally. The
            // per-server budget starts only after the lock is
            // held, so queueing never eats this attempt.
            stop()
            val acquired = try {
                connectLock.tryLock(12, TimeUnit.SECONDS)
            } catch (e: InterruptedException) {
                Thread.currentThread().interrupt()
                false
            }
            if (!acquired) {
                DiagLog.log(
                    "sstp attempt failed",
                    "host=${server.hostName} ip=${server.ip} " +
                        "port=$port reason=CONNECT_BUSY " +
                        "stage=QUEUE elapsedMs=" +
                        "${System.currentTimeMillis() - queuedAt} " +
                        "budgetMs=$timeoutMs",
                )
                return false
            }
            DiagLog.log(
                "sstp connect dequeued",
                "host=${server.hostName} waitedMs=" +
                    "${System.currentTimeMillis() - queuedAt}",
            )
        }
        try {
            return connectLocked(
                server, timeoutMs, port, probeOnly,
                stillWanted,
            )
        } finally {
            connectLock.unlock()
        }
    }

    private fun connectLocked(
        server: VpnGateServer, timeoutMs: Long,
        port: Int, probeOnly: Boolean,
        stillWanted: () -> Boolean = { true },
    ): Boolean {
        // Superseded before start: touch nothing.
        if (!stillWanted()) return false
        stop()
        val gen = synchronized(stateLock) { ++generation }
        sessionProbeOnly = probeOnly
        this.server = server
        authFailed = false
        isConnected = false
        disconnectedSinceMs = 0
        bytesUp.set(0)
        bytesDown.set(0)
        val startedAt = System.currentTimeMillis()
        val deadline = startedAt + timeoutMs
        fun remaining(): Long = deadline - System.currentTimeMillis()
        // Every exit path logs host+reason+stage+elapsed
        // (v0.7.45 log showed only "trying" lines: handshake,
        // auth, cert and TUN failures returned silently and
        // the service never logged lastEvent, so an all-host
        // failure was undiagnosable from the phone log).
        var stage = "VALIDATE"
        fun fail(reason: String): Boolean {
            if (gen == generation) lastEvent = reason
            DiagLog.log(
                "sstp attempt failed",
                "host=${server.hostName} ip=${server.ip} " +
                    "port=$port reason=$reason stage=$stage " +
                    "elapsedMs=" +
                    "${System.currentTimeMillis() - startedAt} " +
                    "budgetMs=$timeoutMs",
            )
            stopIfCurrent(gen)
            return false
        }
        try {
            // Hostname sanitize (v0.7.13): feed data goes
            // into the HTTP Host header — CRLF/space
            // would be header injection.
            val cleanHost = server.hostName.trim()
                .lowercase()
            if (!cleanHost.matches(
                    Regex("[a-z0-9][a-z0-9.-]*[a-z0-9]"),
                ) || cleanHost.contains("..")
            ) {
                return fail("BAD_HOSTNAME")
            }
            val hostFqdn = if (cleanHost.contains('.')) cleanHost
                else "$cleanHost.opengw.net"
            DiagLog.log(
                "sstp connecting",
                "host=${server.hostName} ip=${server.ip} country=${server.countryShort} port=$port",
            )
            // Dial only a public IP literal (v0.7.11 audit):
            // a feed row with a sinkhole/private IP or a
            // hostname (filtered system DNS) never dials.
            if (!app.wallweb.vpn.dns.ResolverRacer
                    .isPublicIpv4(server.ip)
            ) {
                return fail("BAD_SERVER_IP")
            }
            // --- TCP + TLS (protected before connect so it never loops) ---
            stage = "TCP"
            if (remaining() < 1_500) return fail("BUDGET_TOO_SMALL")
            val raw = Socket()
            socket = raw
            // protect() marks the transport socket to
            // bypass the VPN. While the kill-switch
            // placeholder is the active TUN it disallows
            // our package and protect() returns false on
            // Xiaomi (v0.7.46 log) — the socket is then
            // UNMARKED. That is safe only until our own
            // TUN replaces the placeholder: the probe TUN
            // allows only our package (winner: all apps),
            // so an unmarked transport socket's packets
            // route into the TUN and loop through the
            // tunnel (CONNECTED, tunIn>0, tunOut=0, server
            // ends the call). Remember the result and
            // re-protect after establish() below, when
            // the placeholder is deactivated.
            val transportProtected = service.protect(raw)
            if (!transportProtected) {
                DiagLog.log(
                    "sstp protect false at dial, re-protect after TUN",
                    "host=${server.hostName}",
                )
            }
            raw.tcpNoDelay = true
            // Stage cap, never past the per-server deadline:
            // the old coerceIn(1_000, 5_000) dialled for a
            // full second even with the budget already gone.
            raw.connect(
                InetSocketAddress(server.ip, port),
                minOf(4_000L, remaining()).coerceAtLeast(250)
                    .toInt(),
            )
            stage = "TLS"
            DiagLog.log(
                "sstp tcp ok",
                "host=${server.hostName} port=$port elapsedMs=" +
                    "${System.currentTimeMillis() - startedAt}",
            )
            var peerCert: X509Certificate? = null
            var peerChain: Array<out X509Certificate>? = null
            val trustManager = object : X509TrustManager {
                override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?) {}
                override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?) {
                    peerCert = chain?.firstOrNull()
                    peerChain = chain
                }
                override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
            }
            val ctx = SSLContext.getInstance("TLS")
            ctx.init(null, arrayOf<TrustManager>(trustManager), SecureRandom())
            val tls = ctx.socketFactory.createSocket(raw, hostFqdn, port, true) as SSLSocket
            socket = tls
            // No SNI on the wire (v0.7.45 root cause): the
            // opengw hostname was the only cleartext
            // identifier in the ClientHello, and every host
            // died instantly at TLS in BOTH SSTP and
            // SoftEther while plain TCP reachability passed
            // -- the signature of SNI filtering. The
            // volunteer IP is dialled directly and
            // SoftEther presents its single server cert
            // regardless of SNI, so nothing is lost:
            // authentication still comes from the cert pin
            // + system-chain/SAN check below, which uses
            // hostFqdn locally, never on the wire. TLS 1.2
            // only: SSTP/SoftEther listeners are legacy
            // OpenSSL; a TLS 1.3 ClientHello only adds
            // middlebox novelty here.
            tls.enabledProtocols = arrayOf("TLSv1.2")
            tls.sslParameters = SSLParameters().apply {
                serverNames = emptyList()
                endpointIdentificationAlgorithm = null
            }
            tls.soTimeout = minOf(5_000L, remaining())
                .coerceAtLeast(250).toInt()
            tls.startHandshake()
            stage = "CERT"
            val cert = peerCert
                ?: (tls.session.peerCertificates.firstOrNull() as? X509Certificate)
                ?: throw IllegalStateException("no peer certificate")
            // Pin expiry (v0.7.13): an expired cert is
            // rejected even when its pin matches.
            try {
                cert.checkValidity()
            } catch (e: Exception) {
                // Dates + device clock: a wrong phone clock
                // rejects every volunteer cert at once.
                DiagLog.log(
                    "sstp cert expired/invalid",
                    "host=${server.hostName} $e " +
                        "notBefore=${cert.notBefore} " +
                        "notAfter=${cert.notAfter} " +
                        "deviceNow=${java.util.Date()}",
                )
                return fail("CERT_EXPIRED")
            }
            val fingerprint = MessageDigest.getInstance("SHA-256")
                .digest(cert.encoded).joinToString("") { "%02x".format(it) }
            val pinned = Prefs.sstpCertPin(server.hostName)
            // v0.7.31: system-chain + *.opengw.net SAN is real
            // authentication and may re-pin; TOFU pins expire
            // after 90 days (LE rotation) instead of bricking
            // the host forever.
            val chainValid = app.wallweb.vpn.vpngate
                .VpnGateCert.chainValidOpengw(peerChain, hostFqdn)
            val certDecision = app.wallweb.vpn.vpngate
                .VpnGateCert.decide(pinned, fingerprint, chainValid)
            if (certDecision == app.wallweb.vpn.vpngate
                    .VpnGateCert.Decision.REJECT_CHANGED
            ) {
                DiagLog.log(
                    "sstp cert pin mismatch",
                    "host=${server.hostName} " +
                        "seen=${fingerprint.take(16)}… " +
                        "pinned=${pinned?.substringBefore('|')?.take(16)}… " +
                        "chainValid=$chainValid",
                )
                return fail("CERT_CHANGED")
            }
            DiagLog.log(
                "sstp tls ok",
                "host=${server.hostName} " +
                    "cert=${fingerprint.take(16)}… " +
                    "chainValid=$chainValid " +
                    "proto=${tls.session.protocol} " +
                    "cipher=${tls.session.cipherSuite} " +
                    "subject=${cert.subjectX500Principal.name.take(60)}",
            )
            stage = "HTTP"
            tls.soTimeout = minOf(4_000L, remaining())
                .coerceAtLeast(250).toInt()
            val input = BufferedInputStream(tls.inputStream, 32_768)
            val output = tls.outputStream
            tlsOut = output

            // --- HTTP duplex POST (MS-SSTP 3.2.4.1) ---
            val httpRequest = (
                "SSTP_DUPLEX_POST /sra_{BA195980-CD49-458b-9E23-C84EE0ADCD75}/ HTTP/1.1\r\n" +
                    "Content-Length: 18446744073709551615\r\n" +
                    "Host: $hostFqdn\r\n" +
                    "SSTPCORRELATIONID: {${UUID.randomUUID()}}\r\n" +
                    "\r\n"
                ).toByteArray(Charsets.US_ASCII)
            synchronized(writeLock) { output.write(httpRequest); output.flush() }
            val httpResponse = readHttpHeader(input, deadline)
            // Status LINE only (PART C audit): contains(" 200")
            // matched a 200 anywhere in the headers of an
            // error response.
            val statusLine = httpResponse.lineSequence()
                .firstOrNull().orEmpty()
            if (httpResponse.isEmpty()) {
                // EOF before any header byte: this port is
                // not an SSTP listener (or the peer dropped
                // us), not an HTTP rejection.
                return fail("HTTP_EOF")
            }
            if (!Regex("^HTTP/1\\.[01] 200( |$)").containsMatchIn(statusLine)) {
                DiagLog.log(
                    "sstp http rejected",
                    "host=${server.hostName} port=$port " +
                        "status=$statusLine",
                )
                return fail("HTTP_REJECTED")
            }
            stage = "PPP"
            tls.soTimeout = minOf(2_000L, remaining())
                .coerceAtLeast(250).toInt()
            // --- SSTP + PPP handshake (single thread until IPCP open) ---
            val session = Session(server, cert, input, output, deadline, tls, gen)
            if (!session.handshake()) {
                if (gen == generation) {
                    authFailed = session.authFailed
                }
                stage = "PPP_${session.phase}"
                return fail(session.failure ?: "HANDSHAKE_FAILED")
            }
            if (gen != generation) {
                // Stop-during-connect (v0.7.11 audit): close
                // OUR socket; stopIfCurrent no-ops on a stale
                // generation and leaked the live PPP session.
                try { tls.close() } catch (_: Throwable) {}
                try { raw.close() } catch (_: Throwable) {}
                return fail("SUPERSEDED")
            }
            // Pin on first SUCCESSFUL auth+IPCP (v0.7.11):
            // pinning at TLS time let one hijacked first
            // connect permanently pin the attacker's cert.
            if (certDecision == app.wallweb.vpn.vpngate
                    .VpnGateCert.Decision.ACCEPT_REPIN
            ) {
                Prefs.pinSstpCert(server.hostName, fingerprint)
            }

            // IPCP lease must be a private/CGNAT address
            // (PART C audit): a volunteer assigning a public
            // IP (e.g. the chosen DNS resolver) as our TUN
            // address hijacks/breaks that destination.
            if (!isPrivateLeaseIp(session.localIp)) {
                return fail("BAD_LEASE_IP")
            }
            stage = "TUN"
            // --- TUN ---
            // Chosen DNS first; volunteer IPCP DNS is a
            // labelled fallback only (v0.7.13).
            val volunteerDns = session.dnsServers.filter {
                app.wallweb.vpn.dns.ResolverRacer.isPublicIpv4(it)
            }
            val chosenDns = try {
                fallbackDns()
            } catch (_: Throwable) {
                emptyList()
            }.filter {
                app.wallweb.vpn.dns.ResolverRacer.isPublicIpv4(it)
            }
            val dns = chosenDns.ifEmpty { volunteerDns }
                .ifEmpty { listOf("1.1.1.1", "8.8.8.8") }
            if (chosenDns.isEmpty() && volunteerDns.isNotEmpty()) {
                DiagLog.log(
                    "sstp volunteer DNS in use",
                    "dns=$volunteerDns",
                )
            }
            val builder = service.Builder()
                .setSession("WallWeb VPN")
                // Honour peer MRU in the TUN MTU itself so
                // TCP MSS follows it; pump-dropping oversize
                // alone is a PMTU blackhole (PART C audit).
                .setMtu(minOf(TUN_MTU, session.peerMru))
                .addAddress(InetAddress.getByAddress(session.localIp), 32)
                .addRoute("0.0.0.0", 0)
                // IPv6 into the TUN and dropped (no v6 in PPP here):
                // prevents v6 leak outside the VPN; apps fall back.
                .addAddress("fd00::2", 128)
                .addRoute("::", 0)
                .setBlocking(true)
            var dnsAdded = 0
            dns.take(2).forEach {
                runCatching { builder.addDnsServer(it) }
                    .onSuccess { dnsAdded++ }
            }
            if (dnsAdded == 0) {
                // No DNS on the TUN = undefined resolver
                // path (leak), never "connected".
                return fail("TUN_FAILED_NO_DNS")
            }
            if (probeOnly && !app.wallweb.vpn.Prefs.effectiveKillSwitch) {
                // Kill switch OFF only: our package rides
                // the unproven volunteer during probe.
                // Kill switch ON falls through to the
                // split below so other apps never leak
                // direct while the placeholder is replaced.
                try {
                    builder.addAllowedApplication(
                        service.packageName,
                    )
                } catch (e: Exception) {
                    DiagLog.log(
                        "sstp probe allowed-app failed",
                        e.toString(),
                    )
                    return fail("TUN_FAILED_ALLOWED_APP")
                }
            } else if (!SplitTunnel.apply(
                    builder, service.packageName,
                    ownRidesTunnel = true, route = "sstp",
                )
            ) {
                // Winner TUN: session split, own package
                // rides it for proof/monitor (transport
                // socket is protect()ed).
                return fail("TUN_FAILED_SPLIT_TUNNEL")
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) builder.setMetered(false)
            if (!stillWanted() || gen != generation) {
                return fail("SUPERSEDED")
            }
            val fd = builder.establish()
            if (fd == null) {
                // establish() null = no VPN permission /
                // another VPN owns the TUN / builder
                // rejected; service-side state, not the
                // volunteer. Logged distinctly so a TUN
                // problem is never read as dead servers.
                return fail("TUN_ESTABLISH_NULL")
            }
            if (gen != generation) {
                // Stopped/replaced while establish() blocked: close
                // our own fd and never publish tunFd/running/
                // isConnected over the new session (audit P0).
                try { fd.close() } catch (_: Throwable) {}
                return fail("SUPERSEDED")
            }
            tunFd = fd
            DiagLog.log(
                "sstp tun established",
                "host=${server.hostName} ip=${session.localIp.joinToString(".") { (it.toInt() and 0xFF).toString() }} dns=$dns",
            )
            if (!transportProtected) {
                // Placeholder deactivated by establish():
                // mark the transport socket now, before
                // pumps/proof send anything. Still false =
                // transport would loop into our TUN; fail
                // locally (host is not sunk for this).
                val reprotected = service.protect(raw)
                DiagLog.log(
                    "sstp transport re-protect",
                    "host=${server.hostName} ok=$reprotected",
                )
                if (!reprotected) {
                    return fail("PROTECT_FAILED")
                }
            }
            running.set(true)
            isConnected = true
            lastEvent = "CONNECTED"
            // Dead-peer detection (core audit P2): a 20 s
            // read timeout + SSTP Echo-Request; three
            // silent rounds (90 s, despite echoes and the
            // service monitor's probes) = dead session.
            // Was soTimeout=0: a silently dead NAT/server
            // left the reader blocked forever.
            // 30 s echo cadence (v0.7.19, was 20 s):
            // three silent rounds = dead at ~90 s.
            tls.soTimeout = 30_000
            readerThread = Thread({ readerLoop(session, fd, tls, gen) }, "wallweb-sstp-read")
                .apply { isDaemon = true; start() }
            pumpThread = Thread({ pumpLoop(session, fd, tls, gen) }, "wallweb-sstp-pump")
                .apply { isDaemon = true; start() }
            if (gen != generation) {
                // Stop landed between the establish gen-check
                // and publishing running/isConnected (core
                // audit P2): stop() closed fields that were
                // not set yet, pumps exit on gen mismatch,
                // and stale onPumpDeath deliberately does
                // not clear flags — isConnected/isRunning
                // would lie true on a dead session. Clear
                // only when no newer session has published
                // (generation == gen+1 means just the stop).
                if (generation == gen + 1) {
                    isConnected = false
                    running.set(false)
                    lastEvent = "DISCONNECTED"
                    disconnectedSinceMs =
                        System.currentTimeMillis()
                }
                if (tunFd === fd) tunFd = null
                if (socket === tls) {
                    socket = null
                    tlsOut = null
                }
                try { tls.close() } catch (_: Throwable) {}
                try { fd.close() } catch (_: Throwable) {}
                return fail("SUPERSEDED")
            }
            DiagLog.log(
                "sstp attempt ok",
                "host=${server.hostName} port=$port elapsedMs=" +
                    "${System.currentTimeMillis() - startedAt} " +
                    "budgetMs=$timeoutMs",
            )
            return true
        } catch (t: Throwable) {
            // Classify by stage so the log separates TCP
            // refusal, TLS death (DPI/RST), HTTP/PPP silence
            // and TUN failure instead of one opaque ERROR.
            val reason = when (t) {
                is java.net.SocketTimeoutException ->
                    "TIMEOUT_$stage"
                is java.net.ConnectException -> "TCP_REFUSED"
                is javax.net.ssl.SSLException -> "TLS_FAILED"
                is java.net.SocketException ->
                    if (gen != generation) "SUPERSEDED"
                    else "SOCKET_CLOSED_$stage"
                else -> "ERROR_$stage"
            }
            DiagLog.log(
                "sstp connect exception",
                "host=${server.hostName} stage=$stage " +
                    "error=${t.javaClass.simpleName}: ${t.message}",
            )
            Log.w(TAG, "sstp connect failed", t)
            return fail(reason)
        }
    }

    /** Stop only if [gen] is still the current session: a stale
     *  connect thread failing late must not tear down the new
     *  session that replaced it (audit). */
    private fun stopIfCurrent(gen: Int) {
        stopInternal(gen)
    }

    /** Bounded barrier on the reader's TUN write
     *  (v0.7.7): after running/generation flip, wait for a
     *  write already past its check so closing the fd
     *  cannot let the next session reuse the number under
     *  a stale writer. A writer blocked in the syscall
     *  holds the old description, so tryLock suffices. */
    private fun tunWriteBarrier() {
        try {
            if (tunWriteLock.tryLock(300, TimeUnit.MILLISECONDS)) {
                tunWriteLock.unlock()
            }
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
        }
    }

    fun stopIfCurrentToken(token: Int) {
        stopInternal(token)
    }

    fun stop() {
        stopInternal(null)
    }

    private fun stopInternal(expectedGen: Int?) {
        // Token check + generation bump + field capture
        // atomically (all-cores audit): check-then-stop
        // let a new session start in the gap and be
        // captured/killed by this stop.
        var out: OutputStream? = null
        var sock: Socket? = null
        var fd: ParcelFileDescriptor? = null
        synchronized(stateLock) {
            if (expectedGen != null &&
                expectedGen != generation
            ) {
                return
            }
            generation++
            out = tlsOut
            tlsOut = null
            sock = socket
            socket = null
            fd = tunFd
            tunFd = null
            readerThread = null
            pumpThread = null
        }
        val wasConnected = isConnected
        isConnected = false
        running.set(false)
        tunWriteBarrier()
        if (wasConnected) disconnectedSinceMs = System.currentTimeMillis()
        // Close the socket FIRST: a graceful-disconnect write to a
        // filtered/dead peer can block indefinitely (soTimeout does
        // not bound SSLSocket writes), hanging stop() and every
        // caller waiting on it. Closing also unblocks the reader
        // and any pump thread stuck in a write (audit).
        try { sock?.close() } catch (_: Throwable) {}
        try { fd?.close() } catch (_: Throwable) {}
        // Best-effort disconnect after close: fails fast on the
        // closed socket instead of blocking; the server sees the
        // TLS close either way.
        try {
            out?.let {
                synchronized(writeLock) {
                    it.write(controlPacket(MSG_CALL_DISCONNECT, ByteArray(0), 0))
                    it.flush()
                }
            }
        } catch (_: Throwable) {}
    }

    /**
     * A pump/reader thread died on its own (server ended the call,
     * TLS broke, TUN read failed): tear the whole session down so
     * no TUN/socket is left blackholing traffic while isRunning
     * already reads false. Identity-checked: a stale thread from a
     * previous session must not close the new session's socket/TUN
     * (audit — the old finally closed socket unconditionally).
     */
    private fun onPumpDeath(
        fd: ParcelFileDescriptor,
        sock: Socket,
        gen: Int,
    ) {
        // Flags only for the current session, but ALWAYS close our
        // own fd/socket (identity-checked field cleanup): a stale
        // pump returning early leaked its TUN/socket (audit).
        val wasCurrent = gen == generation
        if (wasCurrent) {
            isConnected = false
            running.set(false)
            disconnectedSinceMs = System.currentTimeMillis()
            lastEvent = "DISCONNECTED"
        }
        if (socket === sock) {
            socket = null
            tlsOut = null
        }
        try { sock.close() } catch (_: Throwable) {}
        if (tunFd === fd) {
            tunFd = null
        }
        tunWriteBarrier()
        try { fd.close() } catch (_: Throwable) {}
        // Sudden death of a winner session: arm the
        // kill-switch placeholder now, not at the next
        // monitor cycle (PART C audit). Both pumps call
        // here; service placeholder arm is idempotent.
        if (wasCurrent && !sessionProbeOnly) {
            try { onTunDown() } catch (_: Throwable) {}
        }
    }

    // ------------------------------------------------------------ pumps

    private fun readerLoop(
        session: Session,
        fd: ParcelFileDescriptor,
        sock: Socket,
        gen: Int,
    ) {
        val tunOut = FileOutputStream(fd.fileDescriptor)
        var silentRounds = 0
        try {
            while (running.get() && gen == generation) {
                val packet = try {
                    session.readSstpPacket()
                } catch (e: java.net.SocketTimeoutException) {
                    if (session.partialPacket) {
                        DiagLog.log(
                            "sstp framing lost",
                            "timeout mid-packet",
                        )
                        break
                    }
                    silentRounds++
                    if (silentRounds >= 3) {
                        DiagLog.log(
                            "sstp dead peer",
                            "no packet for 90s despite echoes",
                        )
                        break
                    }
                    try {
                        session.sendControl(MSG_ECHO_REQUEST)
                    } catch (_: Throwable) {
                        break
                    }
                    continue
                } ?: break
                silentRounds = 0
                when {
                    packet.control -> {
                        when (packet.messageType) {
                            MSG_ECHO_REQUEST -> session.sendControl(MSG_ECHO_RESPONSE)
                            MSG_CALL_DISCONNECT, MSG_CALL_ABORT -> {
                                DiagLog.log("sstp server ended call", "type=${packet.messageType}")
                                break
                            }
                            else -> DiagLog.log("sstp control", "type=${packet.messageType}")
                        }
                    }
                    packet.pppProtocol == PPP_IP -> {
                        val rawIp = packet.payload
                        // Inbound validation (PART C audit):
                        // total-length trim, dst must be our
                        // lease/broadcast, src must not be
                        // our own address (spoof) — mirrors
                        // SoftEther handleFrame.
                        val ip = if (rawIp.size >= 20 &&
                            (rawIp[0].toInt() ushr 4) == 4
                        ) {
                            val total = u16(rawIp, 2)
                            if (total in 20..rawIp.size) {
                                rawIp.copyOf(total)
                            } else null
                        } else null
                        if (ip != null &&
                            !ip.copyOfRange(12, 16)
                                .contentEquals(session.localIp) &&
                            (ip.copyOfRange(16, 20)
                                .contentEquals(session.localIp) ||
                                ip.copyOfRange(16, 20).all {
                                    it == (-1).toByte()
                                })
                        ) {
                            // Re-check inside the write lock
                            // (v0.7.7): stop()/onPumpDeath flip
                            // running/generation, then barrier
                            // on this lock before closing the
                            // fd — a stale reader packet must
                            // not land in the next session's
                            // TUN via fd reuse.
                            tunWriteLock.withLock {
                                if (running.get() &&
                                    gen == generation
                                ) {
                                    tunOut.write(ip)
                                    bytesDown.addAndGet(
                                        ip.size.toLong(),
                                    )
                                }
                            }
                        }
                    }
                    packet.pppProtocol == PPP_LCP -> session.handleLcp(packet.payload, postConnect = true)
                    packet.pppProtocol == PPP_IPCP -> session.handleIpcp(packet.payload, postConnect = true)
                    else -> { /* IPv6/other: drop */ }
                }
            }
        } catch (t: Throwable) {
            if (running.get() && gen == generation) {
                DiagLog.log("sstp reader ended", t.toString())
            }
        } finally {
            // Reader death = session death: close TUN + socket too,
            // not just the flags (audit).
            onPumpDeath(fd, sock, gen)
        }
    }

    private fun pumpLoop(
        session: Session,
        fd: ParcelFileDescriptor,
        sock: Socket,
        gen: Int,
    ) {
        val tunIn = FileInputStream(fd.fileDescriptor)
        val buffer = ByteArray(TUN_MTU + 64)
        try {
            while (running.get() && gen == generation) {
                val read = tunIn.read(buffer)
                if (read <= 0) break
                if ((buffer[0].toInt() ushr 4) == 6) {
                    // IPv6 fast-reject (v0.7.13): RST /
                    // ICMPv6 unreachable into the TUN so
                    // apps fall back to IPv4 at once
                    // instead of hanging on silent drop.
                    val reply = ipv6Reject(
                        buffer.copyOf(read),
                    )
                    if (reply != null) {
                        tunWriteLock.withLock {
                            if (running.get() &&
                                gen == generation
                            ) {
                                try {
                                    FileOutputStream(
                                        fd.fileDescriptor,
                                    ).write(reply)
                                } catch (_: Throwable) {}
                            }
                        }
                    }
                    continue
                }
                if ((buffer[0].toInt() ushr 4) != 4) continue
                // Oversize: drop + count, never die
                // (v0.7.13). Honour peer MRU from LCP Nak.
                val limit = minOf(TUN_MTU, session.peerMru)
                if (read > limit) {
                    oversizeDropped++
                    if (oversizeDropped % 100L == 1L) {
                        DiagLog.log(
                            "sstp oversize dropped",
                            "count=$oversizeDropped limit=$limit",
                        )
                    }
                    continue
                }
                session.sendPpp(PPP_IP, buffer.copyOf(read))
                bytesUp.addAndGet(read.toLong())
            }
        } catch (t: Throwable) {
            if (running.get() && gen == generation) {
                DiagLog.log("sstp pump ended", t.toString())
            }
        } finally {
            onPumpDeath(fd, sock, gen)
        }
    }

    private fun ipv6Reject(packet: ByteArray): ByteArray? {
        if (packet.size < 40) return null
        val nextHeader = packet[6].toInt() and 0xFF
        fun header(total: Int, nh: Int): ByteArray {
            val out = ByteArray(total)
            out[0] = 0x60
            out[4] = ((total - 40) ushr 8).toByte()
            out[5] = (total - 40).toByte()
            out[6] = nh.toByte()
            out[7] = 64
            packet.copyInto(out, 8, 24, 40)
            packet.copyInto(out, 24, 8, 24)
            return out
        }
        fun csum(p: ByteArray, nh: Int, off: Int, len: Int): Int {
            var sum = 0L
            var i = 8
            while (i < 40) {
                sum += ((p[i].toInt() and 0xFF) shl 8) or
                    (p[i + 1].toInt() and 0xFF)
                i += 2
            }
            sum += len + nh
            i = off
            while (i + 1 < off + len) {
                sum += ((p[i].toInt() and 0xFF) shl 8) or
                    (p[i + 1].toInt() and 0xFF)
                i += 2
            }
            if (i < off + len) {
                sum += (p[i].toInt() and 0xFF) shl 8
            }
            while (sum shr 16 != 0L) {
                sum = (sum and 0xFFFF) + (sum shr 16)
            }
            return (sum.inv() and 0xFFFF).toInt()
        }
        return when (nextHeader) {
            6 -> {
                if (packet.size < 60) return null
                val out = header(60, 6)
                val srcPort = u16(packet, 40)
                val dstPort = u16(packet, 42)
                val seq = ((packet[44].toInt() and 0xFF) shl 24) or
                    ((packet[45].toInt() and 0xFF) shl 16) or
                    ((packet[46].toInt() and 0xFF) shl 8) or
                    (packet[47].toInt() and 0xFF)
                out[40] = (dstPort ushr 8).toByte()
                out[41] = dstPort.toByte()
                out[42] = (srcPort ushr 8).toByte()
                out[43] = srcPort.toByte()
                // RST sequence rules (PART C audit): seq=0
                // RSTs are out-of-window and ignored, so
                // apps hung instead of falling back. If the
                // packet ACKs, RST seq = its ack; else
                // RST+ACK with ack = seq + payload + SYN/FIN.
                val flags = packet[53].toInt() and 0xFF
                val dataLen = maxOf(
                    0, packet.size - 40 -
                        ((packet[52].toInt() ushr 4) * 4),
                )
                if (flags and 0x10 != 0) {
                    packet.copyInto(out, 44, 48, 52)
                    out[53] = 0x04 // RST
                } else {
                    val ack = seq + dataLen +
                        (if (flags and 0x03 != 0) 1 else 0)
                    out[48] = (ack ushr 24).toByte()
                    out[49] = (ack ushr 16).toByte()
                    out[50] = (ack ushr 8).toByte()
                    out[51] = ack.toByte()
                    out[53] = 0x14 // RST+ACK
                }
                out[52] = (5 shl 4).toByte()
                val c = csum(out, 6, 40, 20)
                out[56] = (c ushr 8).toByte()
                out[57] = c.toByte()
                out
            }
            17 -> {
                val quote = minOf(packet.size, 1232)
                val out = header(48 + quote, 58)
                out[40] = 1
                out[41] = 4
                packet.copyInto(out, 48, 0, quote)
                val c = csum(out, 58, 40, 8 + quote)
                out[42] = (c ushr 8).toByte()
                out[43] = c.toByte()
                out
            }
            else -> null
        }
    }

    private fun readHttpHeader(input: InputStream, deadline: Long): String {
        val sb = StringBuilder()
        while (System.currentTimeMillis() < deadline && sb.length < 8192) {
            val b = input.read()
            if (b < 0) break
            sb.append(b.toChar())
            if (sb.endsWith("\r\n\r\n")) break
        }
        return sb.toString()
    }

    // ------------------------------------------------------------ session

    private inner class Session(
        private val server: VpnGateServer,
        private val cert: X509Certificate,
        private val input: InputStream,
        private val output: OutputStream,
        private val deadline: Long,
        private val sock: SSLSocket,
        private val gen: Int,
    ) {
        var failure: String? = null
        /** Handshake phase for failure logging/timeouts. */
        @Volatile var phase: String = "CALL_CONNECT"
            private set
        var authFailed = false
        var localIp = ByteArray(4)
        var dnsServers: List<String> = emptyList()
        /** Peer MRU honoured from LCP Nak (v0.7.13). */
        @Volatile var peerMru: Int = TUN_MTU

        private var nonce = ByteArray(32)
        private var hashProtocol: Byte = 2 // SHA-256
        private var hlak: ByteArray? = null
        private var authDone = false
        private var callConnectedSent = false
        private var lcpClientAcked = false
        private var lcpServerAcked = false
        private var ipcpClientAcked = false
        private var ipcpServerAcked = false
        private var dnsRejected = false
        private var frameId = 0
        private val magic = SecureRandom().nextInt()
        private var chap: MsChapV2? = null
        private var chapChallenges = 0
        /** Negotiated LCP auth protocol: PPP_PAP or PPP_CHAP. */
        private var authProtocol = 0
        private var papSent = false
        private var papAttempts = 0
        private var lastPapAt = 0L
        /** DNS addresses from the server's IPCP Nak, echoed back
         *  in the next Configure-Request (see handleIpcp). */
        private var suggestedDns: List<ByteArray> = emptyList()
        private var ipcpNakCount = 0
        private var lastLcpRequestAt = 0L
        private var lcpClientAckAt = 0L
        private var ipcpClientAckAt = 0L
        private var serverLcpSeen = false
        private var lastIpcpRequestAt = 0L
        private var lcpId = 0
        private var ipcpId = 0

        fun handshake(): Boolean {
            phase = "CALL_CONNECT"
            // SSTP Call Connect Request (encapsulated protocol = PPP).
            val attr = ByteBuffer.allocate(6)
                .put(0).put(1).putShort(6).putShort(1).array()
            sendRaw(controlPacket(MSG_CALL_CONNECT_REQUEST, attr, 1))
            var acked = false
            val ackDeadline = minOf(deadline, System.currentTimeMillis() + 10_000)
            while (!acked && System.currentTimeMillis() < ackDeadline) {
                val packet = try {
                    readSstpPacket()
                } catch (e: java.net.SocketTimeoutException) {
                    if (partialPacket) {
                        failure = "FRAMING_LOST"; return false
                    }
                    continue
                } ?: run { failure = "EOF"; return false }
                if (!packet.control) continue
                when (packet.messageType) {
                    MSG_CALL_CONNECT_ACK -> {
                        // Crypto Binding Request attr: id 4, len 40,
                        // 3 reserved + bitmask + 32-byte server nonce.
                        val body = packet.payload
                        var sawCryptoBinding = false
                        var offset = 0
                        while (offset + 4 <= body.size) {
                            val id = body[offset + 1].toInt()
                            val len = u16(body, offset + 2)
                            if (len < 4 || offset + len > body.size) break
                            if (id == 4 && len >= 40) {
                                sawCryptoBinding = true
                                val bitmask = body[offset + 7].toInt()
                                hashProtocol = when {
                                    bitmask and 2 != 0 -> 2
                                    bitmask and 1 != 0 -> 1
                                    else -> { failure = "HASH_UNSUPPORTED"; return false }
                                }
                                nonce = body.copyOfRange(offset + 8, offset + 40)
                            }
                            offset += len
                        }
                        if (!sawCryptoBinding) {
                            // No crypto-binding attribute: the PPP
                            // auth cannot be bound to this TLS
                            // session — fail instead of proceeding
                            // with a zero nonce (audit).
                            failure = "NO_CRYPTO_BINDING"
                            return false
                        }
                        acked = true
                    }
                    MSG_CALL_CONNECT_NAK -> { failure = "NAK"; return false }
                    MSG_ECHO_REQUEST -> sendControl(MSG_ECHO_RESPONSE)
                    else -> { failure = "UNEXPECTED_${packet.messageType}"; return false }
                }
            }
            if (!acked) { failure = "ACK_TIMEOUT"; return false }
            DiagLog.log("sstp call ack", "host=${server.hostName} hash=${if (hashProtocol.toInt() == 2) "sha256" else "sha1"}")
            phase = "LCP"
            sendLcpRequest()
            while (System.currentTimeMillis() < deadline) {
                // IPCP server-ack grace: some PPP servers
                // never send their own Configure-Request
                // (their side is simply open); waiting for
                // it burned the whole budget on a working
                // lease. 3 s after our Ack with a lease IP
                // is enough evidence.
                val ipcpGrace = ipcpClientAcked &&
                    !ipcpServerAcked && ipcpClientAckAt > 0 &&
                    System.currentTimeMillis() -
                        ipcpClientAckAt > 3_000
                if (authDone && ipcpClientAcked &&
                    (ipcpServerAcked || ipcpGrace) &&
                    localIp.any { it != 0.toByte() }
                ) {
                    DiagLog.log(
                        "sstp ppp up",
                        "host=${server.hostName} " +
                            "ipcpServerAcked=$ipcpServerAcked",
                    )
                    return true
                }
                // Retransmit our Configure-Requests if unanswered.
                val now = System.currentTimeMillis()
                if (!lcpClientAcked && now - lastLcpRequestAt > 3_000) sendLcpRequest()
                if (papSent && !authDone && now - lastPapAt > 3_000) {
                    papSent = false
                    maybeSendPap()
                }
                if (authDone && !ipcpClientAcked && now - lastIpcpRequestAt > 3_000) {
                    sendIpcpRequest()
                }
                // Server never sent its LCP Configure-
                // Request but Acked ours: no auth was ever
                // offered, so waiting for PAP/CHAP deadlocks
                // until the deadline. Proceed as no-auth.
                if (!authDone && authProtocol == 0 &&
                    lcpClientAcked && !lcpServerAcked &&
                    lcpClientAckAt > 0 &&
                    now - lcpClientAckAt > 3_000
                ) {
                    DiagLog.log(
                        "sstp lcp no server request; no-auth",
                        "host=${server.hostName}",
                    )
                    lcpServerAcked = true
                    onAuthDone()
                }
                val packet = try {
                    readSstpPacket()
                } catch (e: java.net.SocketTimeoutException) {
                    if (partialPacket) {
                        failure = "FRAMING_LOST"; return false
                    }
                    continue
                } ?: run { failure = "EOF"; return false }
                when {
                    packet.control -> when (packet.messageType) {
                        MSG_ECHO_REQUEST -> sendControl(MSG_ECHO_RESPONSE)
                        MSG_CALL_DISCONNECT, MSG_CALL_ABORT -> {
                            failure = "SERVER_DISCONNECT"; return false
                        }
                        else -> DiagLog.log("sstp control during handshake", "type=${packet.messageType}")
                    }
                    packet.pppProtocol == PPP_LCP -> handleLcp(packet.payload, postConnect = false)
                    packet.pppProtocol == PPP_CHAP -> handleChap(packet.payload)
                    packet.pppProtocol == PPP_PAP -> handlePap(packet.payload)
                    packet.pppProtocol == PPP_IPCP -> handleIpcp(packet.payload, postConnect = false)
                    else -> { /* IP before TUN / unknown: drop */ }
                }
                if (failure != null) return false
            }
            failure = "TIMEOUT_$phase"
            return false
        }

        // ---- LCP ----
        private fun sendLcpRequest() {
            lastLcpRequestAt = System.currentTimeMillis()
            lcpId = ++frameId and 0xFF
            // MRU only: SoftEther Configure-Rejects the magic-
            // number option, costing a round trip per server
            // (live probe 2026-12-12). Echo-Replies still carry
            // our magic value.
            val options = ByteBuffer.allocate(4)
                .put(1).put(4).putShort(TUN_MTU.toShort()) // MRU
                .array()
            sendPpp(PPP_LCP, configFrame(1, lcpId, options))
        }

        fun handleLcp(payload: ByteArray, postConnect: Boolean) {
            if (payload.size < 4) return
            val code = payload[0].toInt() and 0xFF
            val id = payload[1].toInt() and 0xFF
            val options = payload.copyOfRange(4, payload.size)
            when (code) {
                1 -> { // Configure-Request from server
                    val parsed = parseOptions(options)
                    val unknown = parsed.filter { it.first !in KNOWN_LCP_OPTIONS }
                    if (unknown.isNotEmpty()) {
                        sendPpp(PPP_LCP, configFrame(4, id, joinOptions(unknown)))
                        return
                    }
                    // Auth option: accept PAP or MS-CHAPv2.
                    // SoftEther volunteers offer PAP only in LCP
                    // (live probe 2026-12-12: Configure-Request
                    // auth = PAP; Nak-ing to MS-CHAPv2 got a CHAP
                    // challenge that always failed E=691, because
                    // SoftEther password users store
                    // SHA1(password+UPPER(user)), not the NT hash
                    // MS-CHAPv2 verification needs). The old
                    // "never downgrade to PAP" audit rule made
                    // SSTP fail against every volunteer. PAP here
                    // is safe to accept: the credential is the
                    // public vpn/vpn, sent inside the TLS session
                    // to the cert-pinned server — there is no
                    // secret to leak. PAP yields no HLAK, so the
                    // Call Connected crypto binding uses a zero
                    // key (sendCallConnected already falls back);
                    // SoftEther accepts that (probe-verified).
                    // Anything else (EAP etc.): Nak suggesting
                    // PAP, the one method these servers can do.
                    val auth = parsed.firstOrNull { it.first == 3 }
                    if (auth != null) {
                        val proto = if (auth.second.size >= 4) u16(auth.second, 2) else 0
                        val chapAlg = if (auth.second.size >= 5) auth.second[4].toInt() and 0xFF else -1
                        val ok = proto == PPP_PAP ||
                            (proto == PPP_CHAP && chapAlg == 0x81)
                        if (!ok) {
                            // PAP auth option is 4 bytes
                            // total (type,len,proto); the
                            // old len=5 with 4 bytes made
                            // the option overrun the frame.
                            val nakAuth = byteArrayOf(3, 4, (PPP_PAP ushr 8).toByte(), PPP_PAP.toByte())
                            sendPpp(PPP_LCP, configFrame(3, id, nakAuth))
                            return
                        }
                        authProtocol = proto
                    }
                    // Server MRU = max frame it can receive:
                    // record it (PART C audit; only Nak was
                    // honoured before, so a small-MRU server
                    // silently dropped our 1400-byte frames).
                    parsed.firstOrNull { it.first == 1 }
                        ?.second?.takeIf { it.size >= 4 }
                        ?.let {
                            peerMru = u16(it, 2)
                                .coerceIn(576, TUN_MTU)
                        }
                    sendPpp(PPP_LCP, configFrame(2, id, options))
                    lcpServerAcked = true
                    serverLcpSeen = true
                    if (auth == null) {
                        // Server offered no auth at all:
                        // once our request is Acked too,
                        // PPP goes straight to IPCP.
                        maybeNoAuthDone()
                    } else {
                        phase = if (authProtocol == PPP_PAP) {
                            "AUTH_PAP"
                        } else {
                            "AUTH_CHAP"
                        }
                        maybeSendPap()
                    }
                }
                2 -> if (id == lcpId) {
                    lcpClientAcked = true
                    if (lcpClientAckAt == 0L) {
                        lcpClientAckAt =
                            System.currentTimeMillis()
                    }
                    if (serverLcpSeen && authProtocol == 0) {
                        maybeNoAuthDone()
                    } else {
                        maybeSendPap()
                    }
                }
                3 -> { // Nak: honour suggested MRU, resend
                    parseOptions(options).forEach { (type, raw) ->
                        if (type == 1 && raw.size >= 4) {
                            peerMru = u16(raw, 2)
                                .coerceIn(576, TUN_MTU)
                        }
                    }
                    if (!postConnect) sendLcpRequest()
                }
                4 -> { /* Reject: resend without options */ if (!postConnect) {
                    lastLcpRequestAt = System.currentTimeMillis()
                    lcpId = ++frameId and 0xFF
                    sendPpp(PPP_LCP, configFrame(1, lcpId, ByteArray(0)))
                } }
                5 -> { // Terminate-Request
                    sendPpp(PPP_LCP, configFrame(6, id, ByteArray(0)))
                    if (!postConnect) failure = "LCP_TERMINATE"
                    // Generation-checked (all-cores audit):
                    // a stale reader must not stop the
                    // session that replaced this one.
                    else stopIfCurrent(gen)
                }
                9 -> { // Echo-Request -> Echo-Reply with our magic
                    val data = ByteBuffer.allocate(4).putInt(magic).array()
                    sendPpp(PPP_LCP, configFrame(10, id, data))
                }
                else -> { /* discard/reject: ignore */ }
            }
        }

        // ---- Auth ----
        private fun handleChap(payload: ByteArray) {
            if (payload.size < 5) return
            val code = payload[0].toInt() and 0xFF
            val id = payload[1].toInt() and 0xFF
            when (code) {
                1 -> { // Challenge
                    val valueSize = payload[4].toInt() and 0xFF
                    // MS-CHAPv2 challenge is exactly 16 bytes;
                    // repeated challenges must not loop auth
                    // until the deadline (PART C audit).
                    if (valueSize != 16 || ++chapChallenges > 3) {
                        authFailed = true
                        failure = "AUTH_FAILED"
                        return
                    }
                    if (payload.size < 5 + valueSize) return
                    val challenge = payload.copyOfRange(5, 5 + valueSize)
                    val ms = MsChapV2("vpn", "vpn")
                    chap = ms
                    val responseValue = ms.response(challenge)
                    val body = ByteBuffer.allocate(1 + responseValue.size + 3)
                        .put(responseValue.size.toByte()).put(responseValue)
                        .put("vpn".toByteArray(Charsets.US_ASCII)).array()
                    sendPpp(PPP_CHAP, configFrame(2, id, body))
                }
                3 -> { // Success: verify authenticator if present
                    val message = payload.copyOfRange(4, payload.size)
                    val ms = chap
                    if (ms == null) {
                        // Success without a Challenge (v0.7.9):
                        // we never answered one, so there is
                        // no authenticator/HLAK to verify —
                        // accepting would let any server (or
                        // injector) skip MS-CHAPv2 entirely.
                        DiagLog.log(
                            "sstp chap success without challenge",
                            "host=${server.hostName}",
                        )
                        failure = "AUTH_FAILED"
                        authFailed = true
                        return
                    }
                    if (ms != null && message.size >= 42 && !ms.verifyServer(message)) {
                        DiagLog.log("sstp ms-chapv2 server authenticator mismatch", "host=${server.hostName}")
                        // SoftEther sometimes sends a bare success; a
                        // mismatched S= is a real warning sign — fail.
                        failure = "AUTH_VERIFY_FAILED"
                        authFailed = true
                        return
                    }
                    hlak = ms?.hlak()
                    onAuthDone()
                }
                4 -> {
                    DiagLog.log(
                        "sstp chap failure",
                        "host=${server.hostName}",
                    )
                    authFailed = true
                    failure = "AUTH_FAILED"
                }
            }
        }

        private fun maybeNoAuthDone() {
            if (authDone || authProtocol != 0) return
            if (!lcpClientAcked || !lcpServerAcked) return
            DiagLog.log(
                "sstp no-auth lcp",
                "host=${server.hostName}",
            )
            onAuthDone()
        }

        /**
         * Send the PAP Authenticate-Request once LCP is up in
         * both directions (the server waits for it; CHAP servers
         * drive auth themselves with a Challenge instead).
         * Public vpn/vpn credential inside TLS — see LCP auth.
         */
        private fun maybeSendPap() {
            if (authProtocol != PPP_PAP || papSent || authDone) return
            if (!lcpClientAcked || !lcpServerAcked) return
            if (++papAttempts > 3) {
                authFailed = true
                failure = "AUTH_FAILED"
                return
            }
            papSent = true
            lastPapAt = System.currentTimeMillis()
            val user = "vpn".toByteArray(Charsets.US_ASCII)
            val pass = "vpn".toByteArray(Charsets.US_ASCII)
            val body = ByteBuffer.allocate(2 + user.size + pass.size)
                .put(user.size.toByte()).put(user)
                .put(pass.size.toByte()).put(pass)
                .array()
            sendPpp(
                PPP_PAP,
                configFrame(1, ++frameId and 0xFF, body),
            )
            DiagLog.log("sstp pap sent", "host=${server.hostName}")
        }

        private fun handlePap(payload: ByteArray) {
            if (payload.size < 4) return
            when (payload[0].toInt() and 0xFF) {
                2 -> onAuthDone() // Authenticate-Ack
                3 -> { // Authenticate-Nak
                    val msgLen = if (payload.size > 4) {
                        payload[4].toInt() and 0xFF
                    } else {
                        0
                    }
                    val msg = if (msgLen > 0 &&
                        payload.size >= 5 + msgLen
                    ) {
                        String(
                            payload, 5, msgLen,
                            Charsets.US_ASCII,
                        ).filter { it.code in 32..126 }
                            .take(60)
                    } else {
                        ""
                    }
                    DiagLog.log(
                        "sstp pap nak",
                        "host=${server.hostName} msg=$msg",
                    )
                    authFailed = true
                    failure = "AUTH_FAILED"
                }
                else -> { /* ignore */ }
            }
        }

        private fun onAuthDone() {
            if (authDone) return
            authDone = true
            phase = "IPCP"
            DiagLog.log("sstp auth ok", "host=${server.hostName}")
            sendCallConnected()
            sendIpcpRequest()
        }

        private fun sendCallConnected() {
            if (callConnectedSent) return
            callConnectedSent = true
            val sha256 = hashProtocol.toInt() == 2
            val digestAlg = if (sha256) "SHA-256" else "SHA-1"
            val macAlg = if (sha256) "HmacSHA256" else "HmacSHA1"
            val certHash = MessageDigest.getInstance(digestAlg).digest(cert.encoded)
            // Crypto Binding attribute (104 B): header, 3 reserved,
            // hash protocol, nonce, cert hash, compound MAC (zeroed
            // while computing).
            val attr = ByteBuffer.allocate(104)
            attr.put(0).put(3).putShort(104)
            attr.put(ByteArray(3)).put(hashProtocol)
            attr.put(nonce)
            val hashField = ByteArray(32)
            certHash.copyInto(hashField, 0, 0, minOf(32, certHash.size))
            attr.put(hashField)
            attr.put(ByteArray(32))
            val packet = controlPacket(MSG_CALL_CONNECTED, attr.array(), 1)
            val key = hlak ?: ByteArray(32)
            val cmkInput = ByteBuffer.allocate(32)
                .put("SSTP inner method derived CMK".toByteArray(Charsets.US_ASCII))
                .putShort(if (sha256) 0x2000.toShort() else 0x1400.toShort())
                .put(1).array()
            val mac = Mac.getInstance(macAlg)
            mac.init(SecretKeySpec(key, macAlg))
            val cmk = mac.doFinal(cmkInput)
            mac.init(SecretKeySpec(cmk, macAlg))
            val compoundMac = mac.doFinal(packet)
            // MAC field is the last 32 bytes of the packet.
            compoundMac.copyInto(packet, packet.size - 32, 0, minOf(32, compoundMac.size))
            sendRaw(packet)
            DiagLog.log("sstp call connected sent", "host=${server.hostName}")
        }

        // ---- IPCP ----
        private fun sendIpcpRequest() {
            lastIpcpRequestAt = System.currentTimeMillis()
            ipcpId = ++frameId and 0xFF
            val options = ByteBuffer.allocate(6 + if (dnsRejected) 0 else 12)
            options.put(3).put(6).put(localIp) // IP address
            if (!dnsRejected) {
                // Echo the DNS the server Nak-suggested last
                // time (live probe 2026-12-12: re-sending
                // 0.0.0.0 after a Nak made SoftEther Nak DNS
                // forever until the deadline — the second half
                // of the all-servers-fail bug). First request
                // still asks with 0.0.0.0.
                options.put(129.toByte()).put(6)
                    .put(suggestedDns.getOrElse(0) { ByteArray(4) })
                options.put(131.toByte()).put(6)
                    .put(suggestedDns.getOrElse(1) { ByteArray(4) })
            }
            sendPpp(PPP_IPCP, configFrame(1, ipcpId, options.array()))
        }

        fun handleIpcp(payload: ByteArray, postConnect: Boolean) {
            if (payload.size < 4) return
            val code = payload[0].toInt() and 0xFF
            if (!postConnect) {
                DiagLog.log(
                    "sstp ipcp", "host=${server.hostName} code=$code",
                )
            }
            val id = payload[1].toInt() and 0xFF
            val options = payload.copyOfRange(4, payload.size)
            when (code) {
                1 -> { // server request.
                    // ACK only known options (IP/DNS). Unknown
                    // options get Configure-Reject (core audit
                    // P2): ACKing IP-Compression (VJ, option 2)
                    // let the server send VJ-compressed TCP
                    // (PPP 0x002d) our reader drops — TCP dead
                    // inside a "connected" tunnel. The old
                    // ack-everything was for DNS options,
                    // which stay ACKed here.
                    val parsed = parseOptions(options)
                    val unknown = parsed.filter {
                        it.first !in KNOWN_IPCP_OPTIONS
                    }
                    if (unknown.isNotEmpty()) {
                        sendPpp(
                            PPP_IPCP,
                            configFrame(4, id, joinOptions(unknown)),
                        )
                        return
                    }
                    sendPpp(PPP_IPCP, configFrame(2, id, options))
                    ipcpServerAcked = true
                }
                2 -> if (id == ipcpId) {
                    ipcpClientAcked = true
                    if (ipcpClientAckAt == 0L) {
                        ipcpClientAckAt =
                            System.currentTimeMillis()
                    }
                }
                3 -> { // Nak: adopt suggested IP/DNS, resend
                    val dns = mutableListOf<String>()
                    val dnsBytes = mutableListOf<ByteArray>()
                    for ((type, raw) in parseOptions(options)) {
                        if (raw.size < 6) continue
                        val addr = raw.copyOfRange(2, 6)
                        when (type) {
                            3 -> localIp = addr
                            129, 131 -> if (addr.any { it != 0.toByte() }) {
                                dns += addr.joinToString(".") { (it.toInt() and 0xFF).toString() }
                                dnsBytes += addr
                            }
                        }
                    }
                    if (dns.isNotEmpty()) {
                        dnsServers = dns
                        suggestedDns = dnsBytes
                    }
                    // A server that keeps Nak-ing after we echo
                    // its own suggestions: drop the DNS options
                    // so IPCP can still converge on the IP.
                    if (++ipcpNakCount > 4) dnsRejected = true
                    if (!postConnect) sendIpcpRequest()
                }
                4 -> { // Reject: drop DNS options if that was it
                    val rejected = parseOptions(options).map { it.first }
                    if (rejected.any { it == 129 || it == 131 }) dnsRejected = true
                    if (!postConnect) sendIpcpRequest()
                }
                5 -> sendPpp(PPP_IPCP, configFrame(6, id, ByteArray(0)))
            }
        }

        // ---- framing ----

        /** True when a timeout hit mid-packet: framing lost. */
        var partialPacket = false
            private set

        fun readSstpPacket(): SstpPacket? {
            // While handshaking, never block past the
            // per-server deadline (fixed 2 s reads could
            // overshoot it and starve the next server's
            // share of the route budget). After connect
            // the reader loop owns the 30 s echo cadence.
            if (!authDone || !ipcpClientAcked) {
                val left = deadline -
                    System.currentTimeMillis()
                try {
                    sock.soTimeout = minOf(2_000L, left)
                        .coerceAtLeast(100).toInt()
                } catch (_: Throwable) {}
            }
            partialPacket = false
            val header = ByteArray(4)
            if (!readFully(header)) return null
            val type = u16(header, 0)
            val length = u16(header, 2)
            // Cap at 4096 (PART C audit): PPP payload is
            // bounded by our 1400 MRU + control attrs; a
            // 64 KB length field only serves allocation DoS.
            if (length < 4 || length > 4_096) throw IllegalStateException("bad sstp length $length")
            val body = ByteArray(length - 4)
            partialPacket = body.isNotEmpty()
            if (body.isNotEmpty() && !readFully(body)) return null
            partialPacket = false
            return if (type == 0x1001) {
                // Control: message type(2) + num attributes(2) + attrs.
                val messageType = if (body.size >= 2) u16(body, 0) else 0
                val attrs = if (body.size > 4) body.copyOfRange(4, body.size) else ByteArray(0)
                SstpPacket(true, messageType, 0, attrs)
            } else {
                // Data: FF03 + PPP protocol(2) + payload. Tolerate
                // address/control compression (no FF03).
                var offset = 0
                if (body.size >= 2 && body[0] == 0xFF.toByte() && body[1] == 0x03.toByte()) {
                    offset = 2
                }
                if (body.size < offset + 2) return SstpPacket(false, 0, 0, ByteArray(0))
                var protocol = u16(body, offset)
                offset += 2
                if (protocol and 0x0100 == 0 && protocol < 0x100) {
                    // PFC: single-byte protocol already handled by u16
                    // reading next byte as part of protocol — rare with
                    // SoftEther; treat as-is.
                }
                SstpPacket(false, 0, protocol, body.copyOfRange(offset, body.size))
            }
        }

        private fun readFully(buffer: ByteArray): Boolean {
            var read = 0
            while (read < buffer.size) {
                val n = try {
                    input.read(buffer, read, buffer.size - read)
                } catch (e: java.net.SocketTimeoutException) {
                    // Mid-packet timeout desyncs framing
                    // permanently (v0.7.11 audit); between
                    // packets (read==0 at header start) is
                    // the only safe retry.
                    if (read > 0) partialPacket = true
                    throw e
                }
                if (n < 0) return false
                read += n
            }
            return true
        }

        fun sendControl(messageType: Int) =
            sendRaw(controlPacket(messageType, ByteArray(0), 0))

        fun sendPpp(protocol: Int, payload: ByteArray) {
            val packet = ByteBuffer.allocate(8 + payload.size)
                .putShort(0x1000).putShort((8 + payload.size).toShort())
                .put(0xFF.toByte()).put(0x03)
                .putShort(protocol.toShort())
                .put(payload).array()
            sendRaw(packet)
        }

        private fun sendRaw(packet: ByteArray) {
            synchronized(writeLock) {
                output.write(packet)
                output.flush()
            }
        }
    }

    companion object {
        private const val TAG = "SstpRoute"
        const val SSTP_PORT = 443
        private const val TUN_MTU = 1400

        private const val MSG_CALL_CONNECT_REQUEST = 1
        private const val MSG_CALL_CONNECT_ACK = 2
        private const val MSG_CALL_CONNECT_NAK = 3
        private const val MSG_CALL_CONNECTED = 4
        private const val MSG_CALL_ABORT = 5
        private const val MSG_CALL_DISCONNECT = 6
        private const val MSG_ECHO_REQUEST = 8
        private const val MSG_ECHO_RESPONSE = 9

        private const val PPP_IP = 0x0021
        private const val PPP_IPCP = 0x8021
        private const val PPP_LCP = 0xC021
        private const val PPP_PAP = 0xC023
        private const val PPP_CHAP = 0xC223

        // PFC (7) / ACFC (8) deliberately NOT known: we do not
        // implement protocol/address-field compression, so ACKing
        // them (the old behaviour) invited the server to send
        // compressed frames our parser misreads. They now get a
        // Configure-Reject and the server resends without them.
        private val KNOWN_LCP_OPTIONS = setOf(1, 2, 3, 5)

        // IPCP options we can honour: IP address + DNS.
        // Everything else (incl. VJ IP-Compression, 2) is
        // Configure-Rejected.
        private val KNOWN_IPCP_OPTIONS = setOf(3, 129, 131)

        /** RFC1918 + CGNAT lease addresses only. */
        internal fun isPrivateLeaseIp(ip: ByteArray): Boolean {
            if (ip.size != 4) return false
            val a = ip[0].toInt() and 0xFF
            val b = ip[1].toInt() and 0xFF
            return a == 10 || (a == 172 && b in 16..31) ||
                (a == 192 && b == 168) ||
                (a == 100 && b in 64..127)
        }

        internal fun u16(bytes: ByteArray, offset: Int): Int =
            ((bytes[offset].toInt() and 0xFF) shl 8) or (bytes[offset + 1].toInt() and 0xFF)

        internal fun controlPacket(messageType: Int, attributes: ByteArray, numAttributes: Int): ByteArray =
            ByteBuffer.allocate(8 + attributes.size)
                .putShort(0x1001).putShort((8 + attributes.size).toShort())
                .putShort(messageType.toShort()).putShort(numAttributes.toShort())
                .put(attributes).array()

        internal fun configFrame(code: Int, id: Int, options: ByteArray): ByteArray =
            ByteBuffer.allocate(4 + options.size)
                .put(code.toByte()).put(id.toByte())
                .putShort((4 + options.size).toShort())
                .put(options).array()

        internal fun parseOptions(options: ByteArray): List<Pair<Int, ByteArray>> {
            val result = mutableListOf<Pair<Int, ByteArray>>()
            var offset = 0
            while (offset + 2 <= options.size) {
                val type = options[offset].toInt() and 0xFF
                val length = options[offset + 1].toInt() and 0xFF
                if (length < 2 || offset + length > options.size) break
                result += type to options.copyOfRange(offset, offset + length)
                offset += length
            }
            return result
        }

        internal fun joinOptions(options: List<Pair<Int, ByteArray>>): ByteArray {
            val total = options.sumOf { it.second.size }
            val buffer = ByteBuffer.allocate(total)
            options.forEach { buffer.put(it.second) }
            return buffer.array()
        }
    }
}

private class SstpPacket(
    val control: Boolean,
    val messageType: Int,
    val pppProtocol: Int,
    val payload: ByteArray,
)

/**
 * MS-CHAPv2 (RFC 2759) + MPPE master-key/HLAK derivation for SSTP
 * crypto binding. Adapted from Open SSTP Client (MIT).
 */
internal class MsChapV2(private val username: String, private val password: String) {
    private var serverChallenge = ByteArray(16)
    private var clientChallenge = ByteArray(16)
    private var clientResponse = ByteArray(24)

    fun response(challenge: ByteArray): ByteArray {
        serverChallenge = challenge.copyOf(16)
        SecureRandom().nextBytes(clientChallenge)
        val passwordHash = md4(password.toByteArray(Charsets.UTF_16LE))
        val padded = ByteArray(21)
        passwordHash.copyInto(padded)
        val digest = challengeDigest()
        val cipher = Cipher.getInstance("DES/ECB/NoPadding")
        repeat(3) { i ->
            cipher.init(
                Cipher.ENCRYPT_MODE,
                SecretKeySpec(desKey(padded.copyOfRange(i * 7, (i + 1) * 7)), "DES"),
            )
            cipher.doFinal(digest).copyInto(clientResponse, i * 8)
        }
        val value = ByteArray(49)
        clientChallenge.copyInto(value)
        clientResponse.copyInto(value, 24)
        return value
    }

    fun verifyServer(message: ByteArray): Boolean {
        val magic1 = "Magic server to client signing constant".toByteArray(Charsets.US_ASCII)
        val magic2 = "Pad to make it do more than one iteration".toByteArray(Charsets.US_ASCII)
        val sha1 = MessageDigest.getInstance("SHA-1")
        sha1.update(md4(md4(password.toByteArray(Charsets.UTF_16LE))))
        sha1.update(clientResponse)
        sha1.update(magic1)
        val temp = sha1.digest()
        sha1.reset()
        sha1.update(temp)
        sha1.update(challengeDigest())
        sha1.update(magic2)
        val expected = "S=" + sha1.digest().joinToString("") { "%02X".format(it) }
        val received = String(message.copyOf(minOf(42, message.size)), Charsets.US_ASCII)
        return expected == received
    }

    fun hlak(): ByteArray {
        val sha1 = MessageDigest.getInstance("SHA-1")
        sha1.update(md4(md4(password.toByteArray(Charsets.UTF_16LE))))
        sha1.update(clientResponse)
        sha1.update("This is the MPPE Master Key".toByteArray(Charsets.US_ASCII))
        val masterKey = sha1.digest().copyOf(16)
        val pad1 = ByteArray(40)
        val pad2 = ByteArray(40) { 0xF2.toByte() }
        val result = ByteArray(32)
        sha1.reset()
        sha1.update(masterKey); sha1.update(pad1)
        sha1.update(
            ("On the client side, this is the send key; on the server side, " +
                "it is the receive key.").toByteArray(Charsets.US_ASCII),
        )
        sha1.update(pad2)
        sha1.digest().copyInto(result, 0, 0, 16)
        sha1.reset()
        sha1.update(masterKey); sha1.update(pad1)
        sha1.update(
            ("On the client side, this is the receive key; on the server side, " +
                "it is the send key.").toByteArray(Charsets.US_ASCII),
        )
        sha1.update(pad2)
        sha1.digest().copyInto(result, 16, 0, 16)
        return result
    }

    private fun challengeDigest(): ByteArray {
        val sha1 = MessageDigest.getInstance("SHA-1")
        sha1.update(clientChallenge)
        sha1.update(serverChallenge)
        sha1.update(username.toByteArray(Charsets.US_ASCII))
        return sha1.digest().copyOf(8)
    }

    private fun desKey(sevenBytes: ByteArray): ByteArray {
        var holder = 0L
        for (b in sevenBytes) holder = (holder shl 8) or (b.toLong() and 0xFF)
        holder = holder shl 8
        val key = ByteArray(8)
        for (i in 0 until 8) {
            var b = ((holder ushr (i * 7)) and 0x7F).toInt()
            b = (b shl 1) + if (Integer.bitCount(b) % 2 == 0) 1 else 0
            key[7 - i] = b.toByte()
        }
        return key
    }
}

/** MD4 (RFC 1320) — needed for MS-CHAPv2; adapted from Open SSTP Client (MIT). */
internal fun md4(input: ByteArray): ByteArray {
    fun Int.rev(): Int = Integer.reverseBytes(this)
    val remainder = input.size % 64
    val padLength = if (remainder >= 56) 64 - (remainder - 56) else 56 - remainder
    val total = input.size + padLength + 8
    val bytes = ByteBuffer.allocate(total)
    bytes.put(input)
    bytes.put(0x80.toByte())
    bytes.position(total - 8)
    bytes.putLong((8L * input.size).let { java.lang.Long.reverseBytes(it) })
    bytes.clear()
    var a = 0x01234567.rev(); var b = 0x89ABCDEF.toInt().rev()
    var c = 0xFEDCBA98.toInt().rev(); var d = 0x76543210.rev()
    fun f(x: Int, y: Int, z: Int) = (x and y) or (x.inv() and z)
    fun g(x: Int, y: Int, z: Int) = (x and y) or (y and z) or (z and x)
    fun h(x: Int, y: Int, z: Int) = x xor y xor z
    fun rot(x: Int, s: Int) = (x shl s) or (x ushr (32 - s))
    val words = IntArray(16)
    repeat(total / 64) {
        val aa = a; val bb = b; val cc = c; val dd = d
        for (i in 0 until 16) words[i] = bytes.int.rev()
        fun r1(aa2: Int, bb2: Int, cc2: Int, dd2: Int, k: Int, s: Int) =
            rot(aa2 + f(bb2, cc2, dd2) + words[k], s)
        fun r2(aa2: Int, bb2: Int, cc2: Int, dd2: Int, k: Int, s: Int) =
            rot(aa2 + g(bb2, cc2, dd2) + words[k] + 0x5A827999, s)
        fun r3(aa2: Int, bb2: Int, cc2: Int, dd2: Int, k: Int, s: Int) =
            rot(aa2 + h(bb2, cc2, dd2) + words[k] + 0x6ED9EBA1, s)
        a = r1(a, b, c, d, 0, 3); d = r1(d, a, b, c, 1, 7); c = r1(c, d, a, b, 2, 11); b = r1(b, c, d, a, 3, 19)
        a = r1(a, b, c, d, 4, 3); d = r1(d, a, b, c, 5, 7); c = r1(c, d, a, b, 6, 11); b = r1(b, c, d, a, 7, 19)
        a = r1(a, b, c, d, 8, 3); d = r1(d, a, b, c, 9, 7); c = r1(c, d, a, b, 10, 11); b = r1(b, c, d, a, 11, 19)
        a = r1(a, b, c, d, 12, 3); d = r1(d, a, b, c, 13, 7); c = r1(c, d, a, b, 14, 11); b = r1(b, c, d, a, 15, 19)
        a = r2(a, b, c, d, 0, 3); d = r2(d, a, b, c, 4, 5); c = r2(c, d, a, b, 8, 9); b = r2(b, c, d, a, 12, 13)
        a = r2(a, b, c, d, 1, 3); d = r2(d, a, b, c, 5, 5); c = r2(c, d, a, b, 9, 9); b = r2(b, c, d, a, 13, 13)
        a = r2(a, b, c, d, 2, 3); d = r2(d, a, b, c, 6, 5); c = r2(c, d, a, b, 10, 9); b = r2(b, c, d, a, 14, 13)
        a = r2(a, b, c, d, 3, 3); d = r2(d, a, b, c, 7, 5); c = r2(c, d, a, b, 11, 9); b = r2(b, c, d, a, 15, 13)
        a = r3(a, b, c, d, 0, 3); d = r3(d, a, b, c, 8, 9); c = r3(c, d, a, b, 4, 11); b = r3(b, c, d, a, 12, 15)
        a = r3(a, b, c, d, 2, 3); d = r3(d, a, b, c, 10, 9); c = r3(c, d, a, b, 6, 11); b = r3(b, c, d, a, 14, 15)
        a = r3(a, b, c, d, 1, 3); d = r3(d, a, b, c, 9, 9); c = r3(c, d, a, b, 5, 11); b = r3(b, c, d, a, 13, 15)
        a = r3(a, b, c, d, 3, 3); d = r3(d, a, b, c, 11, 9); c = r3(c, d, a, b, 7, 11); b = r3(b, c, d, a, 15, 15)
        a += aa; b += bb; c += cc; d += dd
    }
    val out = ByteBuffer.allocate(16)
    out.putInt(a.rev()); out.putInt(b.rev()); out.putInt(c.rev()); out.putInt(d.rev())
    return out.array()
}
