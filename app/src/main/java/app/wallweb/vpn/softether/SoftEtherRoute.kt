package app.wallweb.vpn.softether

import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.util.Log
import app.wallweb.vpn.DiagLog
import app.wallweb.vpn.Prefs
import app.wallweb.vpn.SplitTunnel
import app.wallweb.vpn.vpngate.VpnGateServer
import java.io.BufferedInputStream
import java.io.ByteArrayOutputStream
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
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.TimeUnit
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLParameters
import javax.net.ssl.SSLSocket
import javax.net.ssl.TrustManager
import javax.net.ssl.X509TrustManager

/**
 * SoftEther SSL-VPN client route to VPN Gate volunteer servers.
 *
 * Why SoftEther: it is VPN Gate's native protocol — TLS with an
 * HTTPS-like duplex POST, then Ethernet frames inside the TLS
 * session. Same volunteers as OpenVPN/SSTP, different wire shape:
 * when OpenVPN's fingerprint or SSTP's PPP negotiation is filtered
 * on a relay, this may still pass. The feed carries no SoftEther
 * port field; volunteers forward one TCP port to the SoftEther
 * listener (the OpenVPN TCP port in the profile), and that listener
 * multiplexes OpenVPN/SSTP/SoftEther, so the probe dials that port
 * first, then 443/992. Hub "VPNGATE", user/pass vpn/vpn (public
 * VPN Gate credentials, hashed-password auth).
 *
 * Implementation: compact in-app client (TLS + PACK handshake +
 * DHCP/ARP over the L2 tunnel + TUN pump), written for WallWeb
 * from the protocol's public shape (SoftEtherVPN project,
 * Apache-2.0 — see assets/licenses/softether/). Single TCP
 * connection, no compression, no UDP acceleration: max_connection
 * is negotiated as 1 and a welcome that turns compression on or
 * encryption off is refused instead of silently mishandled.
 *
 * Certificate policy mirrors SSTP: volunteers normally present
 * the shared VPN Gate Let's Encrypt cert (CN=opengw.net, SAN
 * *.opengw.net; verified live 2026-12-12) but may present
 * something else, so the presented cert is accepted (expiry
 * still checked) and its SHA-256
 * fingerprint pinned per host on first successful lease; a changed
 * fingerprint fails that server. Clearing connection memory in
 * Settings clears the pins.
 *
 * Like SSTP/OpenVPN this route owns its TUN and the app itself is
 * NOT excluded (the TLS socket is protect()ed), so direct HTTPS
 * proof/monitor traffic really rides the tunnel. Smart Iran
 * routing does not apply (no per-flow hook).
 */
class SoftEtherRoute(
    private val service: VpnService,
    /** DNS used when DHCP offers none (selected DNS service). */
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
    /** Serializes connect() attempts on this singleton
     *  route (same race as SSTP, phone log v0.7.45: 7
     *  servers / 1 s). A second connect loop overlapping a
     *  blocked attempt stop()ed and overwrote the shared
     *  socket/TUN/generation, so both loops burned every
     *  server instantly. One attempt at a time; a queued
     *  caller aborts the in-flight attempt so it releases
     *  the lock fast. stop() does NOT take this lock: it
     *  is the abort path. */
    private val connectLock = ReentrantLock()
    private val writeLock = Any()
    private val tunWriteLock = ReentrantLock()
    @Volatile private var socket: Socket? = null
    @Volatile private var tunFd: ParcelFileDescriptor? = null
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
     * Connect to [server] (blocking, IO dispatcher). True when the
     * session is up, DHCP lease + gateway ARP resolved, TUN
     * established and pumps running. On false everything is already
     * torn down; caller may try the next server.
     */
    fun connect(
        server: VpnGateServer, timeoutMs: Long,
        port: Int = SOFTETHER_PORT, probeOnly: Boolean = false,
        stillWanted: () -> Boolean = { true },
    ): Boolean {
        if (!stillWanted()) return false
        val queuedAt = System.currentTimeMillis()
        if (!connectLock.tryLock()) {
            // Superseded while queueing: never abort the
            // successor attempt that holds the lock.
            if (!stillWanted()) return false
            DiagLog.log(
                "softether connect queued",
                "host=${server.hostName} another attempt " +
                    "in flight; aborting it",
            )
            stop()
            val acquired = try {
                connectLock.tryLock(12, TimeUnit.SECONDS)
            } catch (e: InterruptedException) {
                Thread.currentThread().interrupt()
                false
            }
            if (!acquired) {
                DiagLog.log(
                    "softether attempt failed",
                    "host=${server.hostName} ip=${server.ip} " +
                        "port=$port reason=CONNECT_BUSY " +
                        "stage=QUEUE elapsedMs=" +
                        "${System.currentTimeMillis() - queuedAt} " +
                        "budgetMs=$timeoutMs",
                )
                return false
            }
            DiagLog.log(
                "softether connect dequeued",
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
        // (v0.7.45: only "trying" lines, no reason per
        // host, so the all-host failure was undiagnosable).
        // Budget starts after the connect lock is held.
        var stage = "VALIDATE"
        fun fail(reason: String): Boolean {
            if (gen == generation) lastEvent = reason
            DiagLog.log(
                "softether attempt failed",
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
            // Hostname sanitize: feed data goes into the HTTP
            // Host header — CRLF/space would be header injection.
            val cleanHost = server.hostName.trim().lowercase()
            if (!cleanHost.matches(
                    Regex("[a-z0-9][a-z0-9.-]*[a-z0-9]"),
                ) || cleanHost.contains("..")
            ) {
                return fail("BAD_HOSTNAME")
            }
            val hostFqdn = if (cleanHost.contains('.')) cleanHost
                else "$cleanHost.opengw.net"
            DiagLog.log(
                "softether connecting",
                "host=${server.hostName} ip=${server.ip} " +
                    "country=${server.countryShort} port=$port",
            )
            // Dial only a public IP literal: a feed row with a
            // sinkhole/private IP or a hostname (filtered system
            // DNS) never dials.
            if (!app.wallweb.vpn.dns.ResolverRacer
                    .isPublicIpv4(server.ip)
            ) {
                return fail("BAD_SERVER_IP")
            }
            // --- TCP + TLS (protected before connect) ---
            stage = "TCP"
            if (remaining() < 1_500) return fail("BUDGET_TOO_SMALL")
            val raw = Socket()
            socket = raw
            // protect() marks the transport socket to
            // bypass the VPN. While the kill-switch
            // placeholder is the active TUN it disallows
            // our package and protect() returns false on
            // Xiaomi (v0.7.46 log) — the socket is then
            // UNMARKED. Safe only until our own TUN
            // replaces the placeholder: the probe TUN
            // allows only our package (winner: all apps),
            // so an unmarked transport socket loops into
            // the TUN (CONNECTED, tunOut=0). Remember the
            // result and re-protect after establish().
            val transportProtected = service.protect(raw)
            if (!transportProtected) {
                DiagLog.log(
                    "softether protect false at dial, re-protect after TUN",
                    "host=${server.hostName}",
                )
            }
            raw.tcpNoDelay = true
            raw.connect(
                InetSocketAddress(server.ip, port),
                minOf(4_000L, remaining()).coerceAtLeast(250)
                    .toInt(),
            )
            stage = "TLS"
            DiagLog.log(
                "softether tcp ok",
                "host=${server.hostName} port=$port elapsedMs=" +
                    "${System.currentTimeMillis() - startedAt}",
            )
            var peerCert: X509Certificate? = null
            var peerChain: Array<out X509Certificate>? = null
            val trustManager = object : X509TrustManager {
                override fun checkClientTrusted(
                    chain: Array<out X509Certificate>?,
                    authType: String?,
                ) {}
                override fun checkServerTrusted(
                    chain: Array<out X509Certificate>?,
                    authType: String?,
                ) {
                    peerCert = chain?.firstOrNull()
                    peerChain = chain
                }
                override fun getAcceptedIssuers():
                    Array<X509Certificate> = emptyArray()
            }
            val ctx = SSLContext.getInstance("TLS")
            ctx.init(
                null, arrayOf<TrustManager>(trustManager),
                SecureRandom(),
            )
            val tls = ctx.socketFactory.createSocket(
                raw, hostFqdn, port, true,
            ) as SSLSocket
            socket = tls
            // No SNI on the wire (v0.7.45 root cause, as
            // SSTP): the opengw hostname in the ClientHello
            // was the only cleartext identifier and every
            // host died instantly at TLS while TCP passed.
            // The volunteer IP is dialled directly and
            // SoftEther presents its single cert regardless
            // of SNI; authentication is the pin +
            // chain/SAN check below using hostFqdn locally.
            // TLS 1.2 only for the legacy SoftEther
            // listener (less middlebox novelty).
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
                ?: (tls.session.peerCertificates.firstOrNull()
                    as? X509Certificate)
                ?: throw IllegalStateException("no peer certificate")
            try {
                cert.checkValidity()
            } catch (e: Exception) {
                DiagLog.log(
                    "softether cert expired/invalid",
                    "host=${server.hostName} $e " +
                        "notBefore=${cert.notBefore} " +
                        "notAfter=${cert.notAfter} " +
                        "deviceNow=${java.util.Date()}",
                )
                return fail("CERT_EXPIRED")
            }
            val fingerprint = MessageDigest.getInstance("SHA-256")
                .digest(cert.encoded)
                .joinToString("") { "%02x".format(it) }
            val pinned = Prefs.softEtherCertPin(server.hostName)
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
                    "softether cert pin mismatch",
                    "host=${server.hostName} " +
                        "seen=${fingerprint.take(16)}… " +
                        "pinned=${pinned?.substringBefore('|')?.take(16)}… " +
                        "chainValid=$chainValid",
                )
                return fail("CERT_CHANGED")
            }
            DiagLog.log(
                "softether tls ok",
                "host=${server.hostName} " +
                    "cert=${fingerprint.take(16)}… " +
                    "chainValid=$chainValid " +
                    "proto=${tls.session.protocol} " +
                    "cipher=${tls.session.cipherSuite}",
            )
            stage = "HELLO"
            tls.soTimeout = minOf(5_000L, remaining())
                .coerceAtLeast(250).toInt()
            val input = BufferedInputStream(tls.inputStream, 32_768)
            val output = tls.outputStream
            val session = Session(server, input, output, deadline, tls, gen)

            // --- HTTP duplex POST + PACK hello/login/welcome ---
            if (!session.handshake(hostFqdn)) {
                if (gen == generation) {
                    authFailed = session.authFailed
                }
                stage = session.phase
                return fail(session.failure ?: "HANDSHAKE_FAILED")
            }
            // --- DHCP lease + gateway ARP over the L2 tunnel ---
            stage = "DHCP"
            tls.soTimeout = minOf(1_000L, remaining())
                .coerceAtLeast(100).toInt()
            if (!session.dhcpAndArp()) {
                stage = session.phase
                return fail(session.failure ?: "DHCP_FAILED")
            }
            if (gen != generation) {
                try { tls.close() } catch (_: Throwable) {}
                try { raw.close() } catch (_: Throwable) {}
                return fail("SUPERSEDED")
            }
            stage = "TUN"
            // Pin on first fully successful session (welcome +
            // lease), never at TLS time alone.
            if (certDecision == app.wallweb.vpn.vpngate
                    .VpnGateCert.Decision.ACCEPT_REPIN
            ) {
                Prefs.pinSoftEtherCert(server.hostName, fingerprint)
            }

            // --- TUN ---
            // Chosen DNS first; volunteer DHCP DNS is a labelled
            // fallback only (same policy as SSTP).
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
                    "softether volunteer DNS in use",
                    "dns=$volunteerDns",
                )
            }
            val builder = service.Builder()
                .setSession("WallWeb VPN")
                .setMtu(TUN_MTU)
                .addAddress(
                    InetAddress.getByAddress(session.localIp),
                    session.prefixLength,
                )
                .addRoute("0.0.0.0", 0)
                // IPv6 into the TUN and rejected (no v6 lease
                // here): prevents v6 leak outside the VPN.
                .addAddress("fd00::2", 128)
                .addRoute("::", 0)
                .setBlocking(true)
            var dnsAdded = 0
            dns.take(2).forEach {
                runCatching { builder.addDnsServer(it) }
                    .onSuccess { dnsAdded++ }
            }
            if (dnsAdded == 0) {
                return fail("TUN_FAILED_NO_DNS")
            }
            if (probeOnly && !app.wallweb.vpn.Prefs.effectiveKillSwitch) {
                // Kill switch OFF only (same as SSTP);
                // kill switch ON uses the split below.
                try {
                    builder.addAllowedApplication(
                        service.packageName,
                    )
                } catch (e: Exception) {
                    DiagLog.log(
                        "softether probe allowed-app failed",
                        e.toString(),
                    )
                    return fail("TUN_FAILED_ALLOWED_APP")
                }
            } else if (!SplitTunnel.apply(
                    builder, service.packageName,
                    ownRidesTunnel = true, route = "softether",
                )
            ) {
                // Winner TUN: session split, own package
                // rides it for proof/monitor (transport
                // socket is protect()ed).
                return fail("TUN_FAILED_SPLIT_TUNNEL")
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                builder.setMetered(false)
            }
            if (!stillWanted() || gen != generation) {
                return fail("SUPERSEDED")
            }
            val fd = builder.establish()
            if (fd == null) {
                return fail("TUN_ESTABLISH_NULL")
            }
            if (gen != generation) {
                try { fd.close() } catch (_: Throwable) {}
                return fail("SUPERSEDED")
            }
            tunFd = fd
            DiagLog.log(
                "softether tun established",
                "host=${server.hostName} " +
                    "ip=${ipString(session.localIp)}/" +
                    "${session.prefixLength} " +
                    "gw=${ipString(session.gatewayIp)} dns=$dns",
            )
            if (!transportProtected) {
                // Placeholder deactivated by establish():
                // mark the transport socket now, before
                // pumps/proof send anything. Still false =
                // transport would loop into our TUN; fail
                // locally (host is not sunk for this).
                val reprotected = service.protect(raw)
                DiagLog.log(
                    "softether transport re-protect",
                    "host=${server.hostName} ok=$reprotected",
                )
                if (!reprotected) {
                    return fail("PROTECT_FAILED")
                }
            }
            running.set(true)
            isConnected = true
            lastEvent = "CONNECTED"
            // Dead-peer detection: 15 s read timeout
            // (v0.7.19, was 5 s = 720 idle wakeups/h),
            // keepalive block at the first wake after
            // 15 s of send silence (so 15-30 s), session
            // dead after 60 s of receive silence,
            // detected at the next wake (<=75 s). DHCP
            // renew checks ride the same wake; lease/2
            // margin absorbs 15 s granularity.
            tls.soTimeout = 15_000
            Thread(
                { readerLoop(session, fd, tls, gen) },
                "wallweb-softether-read",
            ).apply { isDaemon = true; start() }
            Thread(
                { pumpLoop(session, fd, tls, gen) },
                "wallweb-softether-pump",
            ).apply { isDaemon = true; start() }
            if (gen != generation) {
                if (generation == gen + 1) {
                    isConnected = false
                    running.set(false)
                    lastEvent = "DISCONNECTED"
                    disconnectedSinceMs =
                        System.currentTimeMillis()
                }
                if (tunFd === fd) tunFd = null
                if (socket === tls) socket = null
                try { tls.close() } catch (_: Throwable) {}
                try { fd.close() } catch (_: Throwable) {}
                return fail("SUPERSEDED")
            }
            DiagLog.log(
                "softether attempt ok",
                "host=${server.hostName} port=$port elapsedMs=" +
                    "${System.currentTimeMillis() - startedAt} " +
                    "budgetMs=$timeoutMs",
            )
            return true
        } catch (t: Throwable) {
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
                "softether connect exception",
                "host=${server.hostName} stage=$stage " +
                    "error=${t.javaClass.simpleName}: ${t.message}",
            )
            Log.w(TAG, "softether connect failed", t)
            return fail(reason)
        }
    }

    private fun stopIfCurrent(gen: Int) {
        stopInternal(gen)
    }

    /** Bounded barrier on the reader's TUN write (same fd-reuse
     *  guard as SSTP). */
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
        var sock: Socket? = null
        var fd: ParcelFileDescriptor? = null
        synchronized(stateLock) {
            if (expectedGen != null &&
                expectedGen != generation
            ) {
                return
            }
            generation++
            sock = socket
            socket = null
            fd = tunFd
            tunFd = null
        }
        val wasConnected = isConnected
        isConnected = false
        running.set(false)
        tunWriteBarrier()
        if (wasConnected) {
            disconnectedSinceMs = System.currentTimeMillis()
        }
        // Close the socket FIRST: unblocks the reader and any
        // pump stuck in a write; the server sees the TLS close.
        try { sock?.close() } catch (_: Throwable) {}
        try { fd?.close() } catch (_: Throwable) {}
    }

    private fun onPumpDeath(
        fd: ParcelFileDescriptor,
        sock: Socket,
        gen: Int,
    ) {
        val wasCurrent = gen == generation
        if (wasCurrent) {
            isConnected = false
            running.set(false)
            disconnectedSinceMs = System.currentTimeMillis()
            lastEvent = "DISCONNECTED"
        }
        if (socket === sock) socket = null
        try { sock.close() } catch (_: Throwable) {}
        if (tunFd === fd) tunFd = null
        tunWriteBarrier()
        try { fd.close() } catch (_: Throwable) {}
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
        try {
            while (running.get() && gen == generation) {
                val frames = try {
                    session.readMessage()
                } catch (e: java.net.SocketTimeoutException) {
                    if (session.partialMessage) {
                        DiagLog.log(
                            "softether framing lost",
                            "timeout mid-message",
                        )
                        break
                    }
                    val now = System.currentTimeMillis()
                    if (now - session.lastRecvMs > 60_000) {
                        DiagLog.log(
                            "softether dead peer",
                            "no block for 60s despite keepalives",
                        )
                        break
                    }
                    if (now - session.lastSendMs > 15_000) {
                        try {
                            session.sendKeepAlive()
                        } catch (_: Throwable) {
                            break
                        }
                    }
                    if (!session.maybeRenewDhcp(now)) break
                    continue
                } ?: break
                // Renew check on busy path too (v0.7.26):
                // idle-only renew let leases expire
                // mid-session under traffic.
                if (!session.maybeRenewDhcp(
                        System.currentTimeMillis(),
                    )
                ) break
                for (frame in frames) {
                    if (!running.get() || gen != generation) break
                    val ip = session.handleFrame(frame) ?: continue
                    if (ip.isEmpty()) continue
                    tunWriteLock.withLock {
                        if (running.get() && gen == generation) {
                            tunOut.write(ip)
                            bytesDown.addAndGet(ip.size.toLong())
                        }
                    }
                }
            }
        } catch (t: Throwable) {
            if (running.get() && gen == generation) {
                DiagLog.log("softether reader ended", t.toString())
            }
        } finally {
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
                when ((buffer[0].toInt() ushr 4)) {
                    6 -> {
                        // IPv6 fast-reject into the TUN so apps
                        // fall back to IPv4 at once.
                        val reply = ipv6Reject(buffer.copyOf(read))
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
                    }
                    4 -> {
                        if (read > TUN_MTU) {
                            oversizeDropped++
                            if (oversizeDropped % 100L == 1L) {
                                DiagLog.log(
                                    "softether oversize dropped",
                                    "count=$oversizeDropped",
                                )
                            }
                            continue
                        }
                        session.sendIp(buffer.copyOf(read))
                        bytesUp.addAndGet(read.toLong())
                    }
                    else -> { /* not IP: drop */ }
                }
            }
        } catch (t: Throwable) {
            if (running.get() && gen == generation) {
                DiagLog.log("softether pump ended", t.toString())
            }
        } finally {
            onPumpDeath(fd, sock, gen)
        }
    }

    /** IPv6 RST / ICMPv6 unreachable reply (same math as SSTP). */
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
                // RST sequence rules (PART C audit, as SSTP).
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

    // ------------------------------------------------------------ session

    private inner class Session(
        private val server: VpnGateServer,
        private val input: InputStream,
        private val output: OutputStream,
        private val deadline: Long,
        private val sock: SSLSocket,
        private val gen: Int,
    ) {
        var failure: String? = null
        /** Handshake phase for failure logging/timeouts. */
        @Volatile var phase: String = "HELLO"
            private set
        var authFailed = false
        var localIp = ByteArray(4)
        var prefixLength = 24
        var gatewayIp = ByteArray(4)
        var dnsServers: List<String> = emptyList()
        @Volatile var lastRecvMs = System.currentTimeMillis()
        @Volatile var lastSendMs = System.currentTimeMillis()
        /** True when a timeout hit mid-message: framing lost. */
        var partialMessage = false
            private set

        // v0.7.20 audit: random per-session locally-
        // administered MAC. The old host-derived MAC was
        // identical for every WallWeb user on a volunteer
        // (DHCP/L2 collisions + correlation).
        private val clientMac: ByteArray = run {
            val rnd = ByteArray(5)
            SecureRandom().nextBytes(rnd)
            byteArrayOf(0x02, rnd[0], rnd[1], rnd[2], rnd[3], rnd[4])
        }
        @Volatile private var gatewayMac: ByteArray? = null
        private var dhcpServerIp = ByteArray(4)
        private var leaseSeconds = 0L
        private var renewAtMs = Long.MAX_VALUE
        private var leaseExpiryMs = Long.MAX_VALUE
        private val xid = SecureRandom().nextInt()
        private var messageBytes = 0

        fun handshake(hostFqdn: String): Boolean {
            // SoftEther SSL-VPN handshake (live-probe verified
            // 2026-12-12 against public-vpn-51/52 and opengw;
            // the previous shape had never been live-tested and
            // failed every server in ~0.4 s):
            // 1. POST /vpnsvc/connect.cgi with the signature
            //    postdata. The server recognises its clients by
            //    this body and serves a decoy 403 page to
            //    anything else — the old request sent no body
            //    with Content-Length 2^64-1 and always got 403.
            //    The full watermark image also works; the short
            //    "VPNCONNECT" postdata is accepted by the same
            //    check and avoids embedding it. Host is the
            //    server IP; no SNI is sent (see connectLocked).
            // 2. Hello PACK in the HTTP response body
            //    (Content-Length framed, no length prefix, no
            //    "method" field): hello/version/build/random.
            // 3. Login PACK POSTed to /vpnsvc/vpn.cgi; welcome
            //    PACK back the same way (success = no "error"
            //    field + session_name present; no "method").
            val signature = "VPNCONNECT".toByteArray(Charsets.US_ASCII)
            val httpRequest = (
                "POST /vpnsvc/connect.cgi HTTP/1.1\r\n" +
                    "Host: ${server.ip}\r\n" +
                    "Content-Type: image/jpeg\r\n" +
                    "Connection: Keep-Alive\r\n" +
                    "Content-Length: ${signature.size}\r\n" +
                    "\r\n"
                ).toByteArray(Charsets.US_ASCII)
            synchronized(writeLock) {
                output.write(httpRequest)
                output.write(signature)
                output.flush()
            }
            lastSendMs = System.currentTimeMillis()
            phase = "HELLO"
            val hello = readHttpPack() ?: run {
                if (failure == null) failure = "HELLO_EOF"
                return false
            }
            val random = hello.data("random")
            if (random == null || random.size != 20) {
                failure = "NO_RANDOM"
                return false
            }
            DiagLog.log(
                "softether hello",
                "host=${server.hostName} " +
                    "hello=${hello.str("hello")} " +
                    "version=${hello.int("version")} " +
                    "build=${hello.int("build")}",
            )
            // Hashed-password auth: SHA1(SHA1(pw + UPPER(user))
            // + server_random). Public VPN Gate credentials.
            val hashed = MessageDigest.getInstance("SHA-1")
                .digest("vpnVPN".toByteArray(Charsets.US_ASCII))
            val secure = MessageDigest.getInstance("SHA-1")
                .digest(hashed + random)
            // Login fields mirror the upstream client exactly
            // (probe-verified: inconsistent hello/client_str/
            // version fields got a welcome, then the server
            // dropped the session on the first data block;
            // client_id is an int, and a random "pencore"
            // dummy element rides along). unique_id is a hash
            // of our random per-session MAC, not a device id.
            val pencore = ByteArray(64)
            SecureRandom().nextBytes(pencore)
            val login = PackWriter()
                .str("method", "login")
                .str("hubname", HUB_NAME)
                .str("username", "vpn")
                .int("authtype", 1) // hashed password
                .data("secure_password", secure)
                .int("protocol", 0) // TCP
                .str("hello", CLIENT_STR)
                .int("version", CLIENT_VER)
                .int("build", CLIENT_BUILD)
                .str("client_str", CLIENT_STR)
                .int("client_ver", CLIENT_VER)
                .int("client_build", CLIENT_BUILD)
                .int("client_id", SecureRandom().nextInt())
                .data(
                    "unique_id",
                    MessageDigest.getInstance("SHA-1")
                        .digest(clientMac),
                )
                .int("max_connection", 1)
                .int("use_encrypt", 1)
                .int("use_compress", 0)
                .int("half_connection", 0)
                .int("qos", 0)
                .int("require_bridge_routing_mode", 0)
                .int("require_monitor_mode", 0)
                .data("pencore", pencore)
            phase = "LOGIN"
            // Fresh stage timeout for the welcome read:
            // hello must not leave a nearly-expired
            // soTimeout that kills a healthy login.
            try {
                sock.soTimeout = minOf(
                    5_000L,
                    deadline - System.currentTimeMillis(),
                ).coerceAtLeast(250).toInt()
            } catch (_: Throwable) {}
            postPack(login)
            val welcome = readHttpPack() ?: run {
                if (failure == null) failure = "WELCOME_EOF"
                return false
            }
            val error = welcome.int("error") ?: 0
            if (error != 0 || welcome.str("session_name") == null) {
                DiagLog.log(
                    "softether login rejected",
                    "host=${server.hostName} error=$error",
                )
                // Auth-shaped server errors sink the host in
                // ranking; transient ones do not.
                authFailed = error in AUTH_ERROR_CODES
                failure = "LOGIN_ERROR_$error"
                return false
            }
            if ((welcome.int("use_compress") ?: 0) != 0) {
                DiagLog.log(
                    "softether welcome compress on",
                    "host=${server.hostName}",
                )
                failure = "COMPRESS_UNSUPPORTED"
                return false
            }
            if ((welcome.int("use_encrypt") ?: 1) == 0) {
                DiagLog.log(
                    "softether welcome encrypt off",
                    "host=${server.hostName}",
                )
                failure = "ENCRYPT_OFF"
                return false
            }
            DiagLog.log(
                "softether welcome",
                "host=${server.hostName} " +
                    "session=${welcome.str("session_name")} " +
                    "timeout=${welcome.int("timeout")}",
            )
            return true
        }

        /** DHCP lease, then ARP the gateway. Blocking, bounded
         *  by the connect deadline. */
        fun dhcpAndArp(): Boolean {
            // Sub-deadlines: the offer wait used to be able
            // to eat the whole per-server budget, leaving
            // no time for request/ACK/ARP even when an
            // offer arrived late. Offer gets 45% of what
            // remains, ACK up to 75%, ARP the rest.
            val dhcpStart = System.currentTimeMillis()
            val total = (deadline - dhcpStart).coerceAtLeast(0)
            val offerDeadline = dhcpStart + total * 45 / 100
            val ackDeadline = dhcpStart + total * 75 / 100
            phase = "DHCP_OFFER"
            var offer: DhcpLease? = null
            var lastSentMs = 0L
            while (System.currentTimeMillis() < offerDeadline &&
                offer == null
            ) {
                val now = System.currentTimeMillis()
                if (now - lastSentMs >= 2_000) {
                    sendFrames(
                        listOf(
                            ethernet(
                                BROADCAST_MAC, ETH_IPV4,
                                udpPacket(
                                    ZERO_IP, BROADCAST_IP,
                                    68, 67,
                                    dhcpPacket(1, null, null),
                                ),
                            ),
                        ),
                    )
                    lastSentMs = now
                }
                val frames = readMessageOrNull() ?: continue
                for (frame in frames) {
                    val lease = parseDhcp(frame) ?: continue
                    if (lease.messageType == 2) offer = lease
                }
            }
            if (offer == null) {
                failure = "DHCP_NO_OFFER"
                return false
            }
            DiagLog.log(
                "softether dhcp offer",
                "host=${server.hostName} " +
                    "ip=${ipString(offer.ip)} " +
                    "gw=${offer.gateway?.let { ipString(it) }}",
            )
            phase = "DHCP_ACK"
            var ack: DhcpLease? = null
            lastSentMs = 0L
            while (System.currentTimeMillis() < ackDeadline &&
                ack == null
            ) {
                val now = System.currentTimeMillis()
                if (now - lastSentMs >= 2_000) {
                    sendFrames(
                        listOf(
                            ethernet(
                                BROADCAST_MAC, ETH_IPV4,
                                udpPacket(
                                    ZERO_IP, BROADCAST_IP,
                                    68, 67,
                                    dhcpPacket(
                                        3, offer.ip,
                                        offer.serverId,
                                    ),
                                ),
                            ),
                        ),
                    )
                    lastSentMs = now
                }
                val frames = readMessageOrNull() ?: continue
                for (frame in frames) {
                    val lease = parseDhcp(frame) ?: continue
                    when (lease.messageType) {
                        5 -> ack = lease
                        6 -> {
                            failure = "DHCP_NAK"
                            return false
                        }
                    }
                }
            }
            if (ack == null) {
                failure = "DHCP_NO_ACK"
                return false
            }
            if (!isUsableLeaseIp(ack.ip)) {
                failure = "DHCP_BAD_IP"
                return false
            }
            val gateway = ack.gateway ?: offer.gateway
                ?: ack.serverId ?: offer.serverId
            if (gateway == null || !isUsableLeaseIp(gateway) ||
                gateway.contentEquals(ack.ip)
            ) {
                failure = "DHCP_NO_GATEWAY"
                return false
            }
            localIp = ack.ip
            gatewayIp = gateway
            dhcpServerIp = ack.serverId ?: offer.serverId
                ?: gateway
            prefixLength = prefixFromMask(
                ack.mask ?: offer.mask,
            )
            dnsServers = (ack.dns + offer.dns).distinct()
            leaseSeconds = ack.leaseSeconds
            renewAtMs = if (leaseSeconds > 0) {
                System.currentTimeMillis() +
                    leaseSeconds * 500 // half-life, ms
            } else {
                Long.MAX_VALUE
            }
            leaseExpiryMs = if (leaseSeconds > 0) {
                System.currentTimeMillis() + leaseSeconds * 1000
            } else {
                Long.MAX_VALUE
            }
            DiagLog.log(
                "softether dhcp lease",
                "host=${server.hostName} " +
                    "ip=${ipString(localIp)}/$prefixLength " +
                    "gw=${ipString(gatewayIp)} " +
                    "dns=$dnsServers lease=${leaseSeconds}s",
            )
            // ARP the gateway; announce ourselves too.
            phase = "ARP"
            sendGratuitousArp()
            lastSentMs = 0L
            while (System.currentTimeMillis() < deadline &&
                gatewayMac == null
            ) {
                val now = System.currentTimeMillis()
                if (now - lastSentMs >= 1_500) {
                    sendFrames(
                        listOf(
                            ethernet(
                                BROADCAST_MAC, ETH_ARP,
                                arpPacket(
                                    1, clientMac, localIp,
                                    ZERO_MAC, gatewayIp,
                                ),
                            ),
                        ),
                    )
                    lastSentMs = now
                }
                val frames = readMessageOrNull() ?: continue
                for (frame in frames) handleArp(frame)
            }
            if (gatewayMac == null) {
                failure = "ARP_NO_REPLY"
                return false
            }
            DiagLog.log(
                "softether gateway resolved",
                "host=${server.hostName} " +
                    "gw=${ipString(gatewayIp)} " +
                    "mac=${gatewayMac!!.joinToString(":") {
                        "%02x".format(it)
                    }}",
            )
            return true
        }

        private fun readMessageOrNull(): List<ByteArray>? {
            // Never block past the per-server deadline.
            try {
                sock.soTimeout = minOf(
                    1_000L,
                    deadline - System.currentTimeMillis(),
                ).coerceAtLeast(100).toInt()
            } catch (_: Throwable) {}
            return try {
                readMessage()
            } catch (e: java.net.SocketTimeoutException) {
                if (partialMessage) throw e
                null
            }
        }

        /** Renew the lease at half-life (reader thread).
         *  False = session must die (NAK / address changed). */
        fun maybeRenewDhcp(now: Long): Boolean {
            // Lease expiry enforced (PART C audit): renew
            // silence used to keep the session alive past
            // expiry, when the address may be reassigned
            // to another hub client. Die for failover.
            if (now >= leaseExpiryMs) {
                DiagLog.log(
                    "softether dhcp lease expired",
                    "host=${server.hostName}",
                )
                return false
            }
            if (now < renewAtMs) return true
            // Retry well inside the remaining lease, not a
            // flat 60 s that can overshoot a short lease.
            val remainingMs = leaseExpiryMs - now
            renewAtMs = now + minOf(
                60_000L, maxOf(5_000L, remainingMs / 4),
            )
            DiagLog.log(
                "softether dhcp renew",
                "host=${server.hostName} ip=${ipString(localIp)}",
            )
            return try {
                val dstMac = gatewayMac ?: BROADCAST_MAC
                sendFrames(
                    listOf(
                        ethernet(
                            dstMac, ETH_IPV4,
                            udpPacket(
                                localIp, dhcpServerIp, 68, 67,
                                dhcpPacket(3, null, null, localIp),
                            ),
                        ),
                    ),
                )
                true
            } catch (_: Throwable) {
                false
            }
        }

        /**
         * One inbound Ethernet frame. Returns an IPv4 packet for
         * the TUN, an empty array for handled control traffic
         * (ARP/DHCP), or null to drop.
         */
        fun handleFrame(frame: ByteArray): ByteArray? {
            if (frame.size < 14) return null
            return when (u16(frame, 12)) {
                ETH_ARP -> {
                    handleArp(frame)
                    ByteArray(0)
                }
                ETH_IPV4 -> {
                    val ip = frame.copyOfRange(14, frame.size)
                    if (ip.size < 20 ||
                        (ip[0].toInt() ushr 4) != 4
                    ) {
                        return null
                    }
                    val total = u16(ip, 2)
                    if (total < 20 || total > ip.size) return null
                    val packet = ip.copyOf(total)
                    // DHCP replies are ours, never TUN traffic.
                    if (isDhcpReply(packet)) {
                        val lease = parseDhcp(frame)
                        if (lease != null) {
                            when (lease.messageType) {
                                5 -> {
                                    if (!lease.ip
                                            .contentEquals(localIp)
                                    ) {
                                        DiagLog.log(
                                            "softether dhcp " +
                                                "address changed",
                                            "was=" +
                                                ipString(localIp) +
                                                " now=" +
                                                ipString(lease.ip),
                                        )
                                        // TUN address is fixed;
                                        // die for failover.
                                        // Generation-checked
                                        // (all-cores audit): a
                                        // stale reader must not
                                        // stop its replacement.
                                        stopIfCurrent(gen)
                                    } else {
                                        leaseSeconds =
                                            lease.leaseSeconds
                                        renewAtMs =
                                            if (leaseSeconds > 0) {
                                                System
                                                    .currentTimeMillis() +
                                                    leaseSeconds * 500
                                            } else {
                                                Long.MAX_VALUE
                                            }
                                        leaseExpiryMs =
                                            if (leaseSeconds > 0) {
                                                System
                                                    .currentTimeMillis() +
                                                    leaseSeconds * 1000
                                            } else {
                                                Long.MAX_VALUE
                                            }
                                        DiagLog.log(
                                            "softether dhcp renewed",
                                            "lease=" +
                                                "${leaseSeconds}s",
                                        )
                                    }
                                }
                                6 -> {
                                    DiagLog.log(
                                        "softether dhcp nak " +
                                            "on renew",
                                        "host=${server.hostName}",
                                    )
                                    stopIfCurrent(gen)
                                }
                            }
                        }
                        return ByteArray(0)
                    }
                    val dst = packet.copyOfRange(16, 20)
                    val src = packet.copyOfRange(12, 16)
                    // Only traffic addressed to our lease (or
                    // broadcast) enters the TUN; a volunteer
                    // must not inject packets for other hosts,
                    // and our own address as source is a spoof.
                    if (src.contentEquals(localIp)) return null
                    if (!dst.contentEquals(localIp) &&
                        !dst.contentEquals(BROADCAST_IP)
                    ) {
                        return null
                    }
                    packet
                }
                else -> null // IPv6/other L2: drop
            }
        }

        private fun handleArp(frame: ByteArray) {
            if (frame.size < 42 || u16(frame, 12) != ETH_ARP) {
                return
            }
            val arp = frame.copyOfRange(14, 42)
            if (u16(arp, 0) != 1 || u16(arp, 2) != ETH_IPV4 ||
                arp[4].toInt() != 6 || arp[5].toInt() != 4
            ) {
                return
            }
            val op = u16(arp, 6)
            val senderMac = arp.copyOfRange(8, 14)
            val senderIp = arp.copyOfRange(14, 18)
            val targetIp = arp.copyOfRange(24, 28)
            // v0.7.20: pin gateway MAC after first resolve;
            // later claims are ARP-poisoning attempts.
            if (senderIp.contentEquals(gatewayIp) &&
                senderMac.any { it != 0.toByte() } &&
                gatewayMac == null
            ) {
                gatewayMac = senderMac
            }
            if (op == 1 && targetIp.contentEquals(localIp) &&
                localIp.any { it != 0.toByte() }
            ) {
                try {
                    sendFrames(
                        listOf(
                            ethernet(
                                senderMac, ETH_ARP,
                                arpPacket(
                                    2, clientMac, localIp,
                                    senderMac, senderIp,
                                ),
                            ),
                        ),
                    )
                } catch (_: Throwable) {}
            }
        }

        private fun sendGratuitousArp() {
            try {
                sendFrames(
                    listOf(
                        ethernet(
                            BROADCAST_MAC, ETH_ARP,
                            arpPacket(
                                1, clientMac, localIp,
                                ZERO_MAC, localIp,
                            ),
                        ),
                    ),
                )
            } catch (_: Throwable) {}
        }

        /** TUN IPv4 packet -> Ethernet frame to the gateway. */
        fun sendIp(packet: ByteArray) {
            val dst = packet.copyOfRange(16, 20)
            // Broadcast/multicast never leaves via the
            // volunteer hub (PART C audit): mDNS/SSDP and
            // LAN discovery would leak to every hub client.
            if (dst.contentEquals(BROADCAST_IP) ||
                (dst[0].toInt() and 0xF0) == 0xE0
            ) {
                return
            }
            val dstMac = gatewayMac ?: BROADCAST_MAC
            sendFrames(
                listOf(ethernet(dstMac, ETH_IPV4, packet)),
            )
        }

        fun sendKeepAlive() {
            // Keepalive message: the magic sits in the
            // block-COUNT position, then uint32 size + random
            // payload the peer skips (live-probe verified
            // 2026-12-12; the old count=1 shape made the
            // server read a 0xFFFFFFFF block size and drop
            // the session).
            val payload = ByteArray(16)
            SecureRandom().nextBytes(payload)
            val out = ByteArrayOutputStream()
            out.write(u32Bytes(KEEPALIVE_MAGIC))
            out.write(u32Bytes(payload.size))
            out.write(payload)
            synchronized(writeLock) {
                output.write(out.toByteArray())
                output.flush()
            }
            lastSendMs = System.currentTimeMillis()
        }

        private fun sendFrames(frames: List<ByteArray>) {
            val out = ByteArrayOutputStream()
            out.write(u32Bytes(frames.size))
            for (frame in frames) {
                val padded = if (frame.size < 60) {
                    frame + ByteArray(60 - frame.size)
                } else {
                    frame
                }
                out.write(u32Bytes(padded.size))
                out.write(padded)
            }
            synchronized(writeLock) {
                output.write(out.toByteArray())
                output.flush()
            }
            lastSendMs = System.currentTimeMillis()
        }

        /**
         * One data-channel message: uint32 block count, then per
         * block uint32 size + Ethernet frame. A count of
         * 0xFFFFFFFF is a keepalive message instead (uint32
         * length + skipped payload; live-probe verified
         * 2026-12-12 — the old reader treated it as a bad
         * block count and killed the session). Null on EOF.
         */
        fun readMessage(): List<ByteArray>? {
            partialMessage = false
            messageBytes = 0
            val countBytes = readFullyCounted(4) ?: return null
            val count = u32(countBytes, 0)
            if (count == KEEPALIVE_MAGIC) {
                val lenBytes = readFullyCounted(4)
                    ?: throw IllegalStateException(
                        "eof in keepalive",
                    )
                val len = u32(lenBytes, 0)
                if (len < 0 || len > MAX_KEEPALIVE_BYTES) {
                    throw IllegalStateException(
                        "bad keepalive length $len",
                    )
                }
                if (len > 0) {
                    discardCounted(len)
                }
                lastRecvMs = System.currentTimeMillis()
                return emptyList()
            }
            if (count < 0 || count > MAX_BLOCKS_PER_MESSAGE) {
                throw IllegalStateException(
                    "bad softether block count $count",
                )
            }
            val frames = mutableListOf<ByteArray>()
            repeat(count) {
                val sizeBytes = readFullyCounted(4)
                    ?: throw IllegalStateException(
                        "eof mid-message",
                    )
                val size = u32(sizeBytes, 0)
                if (size < 14 || size > MAX_BLOCK_BYTES) {
                    throw IllegalStateException(
                        "bad softether frame size $size",
                    )
                }
                if (size <= MAX_FRAME_BYTES) {
                    frames += readFullyCounted(size)
                        ?: throw IllegalStateException(
                            "eof mid-frame",
                        )
                } else {
                    // Oversize: consume in chunks without
                    // allocating the frame (PART C audit:
                    // 64 KB alloc per hostile block).
                    oversizeDropped++
                    discardCounted(size)
                }
            }
            lastRecvMs = System.currentTimeMillis()
            return frames
        }

        private fun readFullyCounted(n: Int): ByteArray? {
            val buffer = ByteArray(n)
            var read = 0
            while (read < n) {
                val got = try {
                    input.read(buffer, read, n - read)
                } catch (e: java.net.SocketTimeoutException) {
                    // Timeout after any byte of this message
                    // desyncs framing permanently; between
                    // messages is the only safe retry.
                    if (messageBytes + read > 0) {
                        partialMessage = true
                    }
                    throw e
                }
                if (got < 0) {
                    return if (read == 0 && messageBytes == 0) {
                        null
                    } else {
                        partialMessage = true
                        null
                    }
                }
                read += got
            }
            messageBytes += n
            return buffer
        }

        /** Consume [n] bytes in bounded chunks, keeping
         *  partialMessage semantics of readFullyCounted. */
        private fun discardCounted(n: Int) {
            val chunk = ByteArray(4096)
            var left = n
            while (left > 0) {
                val want = minOf(chunk.size, left)
                var read = 0
                while (read < want) {
                    val got = try {
                        input.read(chunk, read, want - read)
                    } catch (e: java.net.SocketTimeoutException) {
                        partialMessage = true
                        throw e
                    }
                    if (got < 0) {
                        throw IllegalStateException(
                            "eof mid-frame",
                        )
                    }
                    read += got
                }
                messageBytes += want
                left -= want
            }
        }

        // ---- PACK ----

        /** POST a PACK to /vpnsvc/vpn.cgi (login). The PACK is
         *  the raw HTTP body — no length prefix. */
        private fun postPack(writer: PackWriter) {
            val body = writer.bytes()
            val date = java.text.SimpleDateFormat(
                "EEE, dd MMM yyyy HH:mm:ss 'GMT'",
                java.util.Locale.US,
            ).apply {
                timeZone = java.util.TimeZone.getTimeZone("GMT")
            }.format(java.util.Date())
            val header = (
                "POST /vpnsvc/vpn.cgi HTTP/1.1\r\n" +
                    "Date: $date\r\n" +
                    "Host: ${server.ip}\r\n" +
                    "Keep-Alive: timeout=15; max=19\r\n" +
                    "Connection: Keep-Alive\r\n" +
                    "Content-Type: application/octet-stream\r\n" +
                    "Content-Length: ${body.size}\r\n" +
                    "\r\n"
                ).toByteArray(Charsets.US_ASCII)
            synchronized(writeLock) {
                output.write(header)
                output.write(body)
                output.flush()
            }
            lastSendMs = System.currentTimeMillis()
        }

        /**
         * Read one HTTP response whose body is a raw PACK
         * (hello/welcome): status 200, Content-Type
         * application/octet-stream, Content-Length framing.
         * Null on EOF/rejection (failure set for rejection).
         */
        private fun readHttpPack(): Pack? {
            val header = readHttpHeader()
            if (header.isEmpty()) return null
            val statusLine = header.lineSequence()
                .firstOrNull().orEmpty()
            if (!Regex("^HTTP/1\\.[01] 200( |$)").containsMatchIn(statusLine)) {
                DiagLog.log(
                    "softether http rejected",
                    "host=${server.hostName} phase=$phase " +
                        "status=$statusLine",
                )
                failure = "HTTP_REJECTED"
                return null
            }
            var contentLength = -1
            var octetStream = false
            for (line in header.lineSequence().drop(1)) {
                val idx = line.indexOf(':')
                if (idx <= 0) continue
                val name = line.substring(0, idx).trim().lowercase()
                val value = line.substring(idx + 1).trim()
                when (name) {
                    "content-length" ->
                        contentLength = value.toIntOrNull() ?: -1
                    "content-type" ->
                        octetStream = value.lowercase()
                            .startsWith("application/octet-stream")
                }
            }
            if (!octetStream || contentLength <= 0 ||
                contentLength > MAX_PACK_BYTES
            ) {
                DiagLog.log(
                    "softether bad pack header",
                    "host=${server.hostName} " +
                        "octet=$octetStream len=$contentLength",
                )
                failure = "BAD_PACK_HEADER"
                return null
            }
            val body = readFullyPlain(contentLength) ?: return null
            lastRecvMs = System.currentTimeMillis()
            return Pack.parse(body)
        }

        private fun readFullyPlain(n: Int): ByteArray? {
            val buffer = ByteArray(n)
            var read = 0
            while (read < n) {
                // Slow-drip guard: per-read soTimeout alone
                // let a byte-trickling peer hold the attempt
                // past its deadline indefinitely.
                if (System.currentTimeMillis() > deadline) {
                    failure = "PACK_TIMEOUT_$phase"
                    return null
                }
                val got = input.read(buffer, read, n - read)
                if (got < 0) return null
                read += got
            }
            return buffer
        }

        private fun readHttpHeader(): String {
            val sb = StringBuilder()
            while (System.currentTimeMillis() < deadline &&
                sb.length < 8192
            ) {
                val b = input.read()
                if (b < 0) break
                sb.append(b.toChar())
                if (sb.endsWith("\r\n\r\n")) break
            }
            return sb.toString()
        }

        // ---- Ethernet / IP / UDP / DHCP builders ----

        private fun ethernet(
            dstMac: ByteArray,
            ethertype: Int,
            payload: ByteArray,
        ): ByteArray =
            dstMac + clientMac +
                byteArrayOf(
                    (ethertype ushr 8).toByte(),
                    ethertype.toByte(),
                ) + payload

        private fun arpPacket(
            op: Int,
            senderMac: ByteArray,
            senderIp: ByteArray,
            targetMac: ByteArray,
            targetIp: ByteArray,
        ): ByteArray {
            val out = ByteBuffer.allocate(28)
            out.putShort(1).putShort(ETH_IPV4.toShort())
            out.put(6).put(4).putShort(op.toShort())
            out.put(senderMac).put(senderIp)
            out.put(targetMac).put(targetIp)
            return out.array()
        }

        private fun udpPacket(
            srcIp: ByteArray,
            dstIp: ByteArray,
            srcPort: Int,
            dstPort: Int,
            payload: ByteArray,
        ): ByteArray {
            val udpLen = 8 + payload.size
            val udp = ByteBuffer.allocate(udpLen)
            udp.putShort(srcPort.toShort())
            udp.putShort(dstPort.toShort())
            udp.putShort(udpLen.toShort())
            udp.putShort(0)
            udp.put(payload)
            val udpBytes = udp.array()
            val pseudo = srcIp + dstIp + byteArrayOf(
                0, 17,
                (udpLen ushr 8).toByte(), udpLen.toByte(),
            )
            val udpChecksum = checksum(pseudo + udpBytes)
            udpBytes[6] = (udpChecksum ushr 8).toByte()
            udpBytes[7] = udpChecksum.toByte()
            if (udpBytes[6].toInt() == 0 &&
                udpBytes[7].toInt() == 0
            ) {
                udpBytes[7] = 0xFF.toByte()
            }
            val total = 20 + udpLen
            val ip = ByteBuffer.allocate(20)
            ip.put(0x45).put(0)
            ip.putShort(total.toShort())
            ip.putShort(xid.toShort())
            ip.putShort(0x4000)
            ip.put(64).put(17).putShort(0)
            ip.put(srcIp).put(dstIp)
            val ipBytes = ip.array()
            val ipChecksum = checksum(ipBytes)
            ipBytes[10] = (ipChecksum ushr 8).toByte()
            ipBytes[11] = ipChecksum.toByte()
            return ipBytes + udpBytes
        }

        private fun dhcpPacket(
            messageType: Int,
            requestedIp: ByteArray?,
            serverId: ByteArray?,
            ciaddr: ByteArray = ZERO_IP,
        ): ByteArray {
            val out = ByteArrayOutputStream()
            out.write(
                byteArrayOf(1, 1, 6, 0),
            )
            out.write(u32Bytes(xid))
            out.write(byteArrayOf(0, 0, 0x80.toByte(), 0))
            out.write(ciaddr)
            out.write(ByteArray(12)) // yiaddr/siaddr/giaddr
            out.write(clientMac)
            out.write(ByteArray(10))
            out.write(ByteArray(192)) // sname + file
            out.write(byteArrayOf(0x63, 0x82.toByte(), 0x53, 0x63))
            out.write(byteArrayOf(53, 1, messageType.toByte()))
            out.write(byteArrayOf(55, 4, 1, 3, 6, 51))
            if (requestedIp != null) {
                out.write(byteArrayOf(50, 4))
                out.write(requestedIp)
            }
            if (serverId != null) {
                out.write(byteArrayOf(54, 4))
                out.write(serverId)
            }
            out.write(0xFF)
            return out.toByteArray()
        }

        private fun isDhcpReply(ip: ByteArray): Boolean {
            if (ip.size < 28 || ip[9].toInt() != 17) return false
            val ihl = (ip[0].toInt() and 0xF) * 4
            if (ip.size < ihl + 8) return false
            return u16(ip, ihl + 2) == 68
        }

        private fun parseDhcp(frame: ByteArray): DhcpLease? {
            if (frame.size < 14 + 20 + 8 + 240 ||
                u16(frame, 12) != ETH_IPV4
            ) {
                return null
            }
            val ip = frame.copyOfRange(14, frame.size)
            if ((ip[0].toInt() ushr 4) != 4 || ip[9].toInt() != 17) {
                return null
            }
            val ihl = (ip[0].toInt() and 0xF) * 4
            if (ip.size < ihl + 8 + 240) return null
            val udp = ip.copyOfRange(ihl, ip.size)
            if (u16(udp, 2) != 68) return null
            val dhcp = udp.copyOfRange(8, udp.size)
            if (dhcp.size < 240 || dhcp[0].toInt() != 2) return null
            // Our transaction + MAC only: another client's lease
            // on the shared hub must never become ours.
            if (u32(dhcp, 4) != xid) return null
            if (!dhcp.copyOfRange(28, 34).contentEquals(clientMac)) {
                return null
            }
            if (dhcp[236].toInt() and 0xFF != 0x63 ||
                dhcp[237].toInt() and 0xFF != 0x82 ||
                dhcp[238].toInt() and 0xFF != 0x53 ||
                dhcp[239].toInt() and 0xFF != 0x63
            ) {
                return null
            }
            val yiaddr = dhcp.copyOfRange(16, 20)
            var messageType = -1
            var mask: ByteArray? = null
            var gateway: ByteArray? = null
            var serverId: ByteArray? = null
            var leaseSeconds = 0L
            val dns = mutableListOf<String>()
            var pos = 240
            while (pos < dhcp.size) {
                val code = dhcp[pos].toInt() and 0xFF
                pos++
                if (code == 255) break
                if (code == 0) continue
                if (pos >= dhcp.size) break
                val len = dhcp[pos].toInt() and 0xFF
                pos++
                if (pos + len > dhcp.size) break
                val value = dhcp.copyOfRange(pos, pos + len)
                pos += len
                when (code) {
                    53 -> if (len >= 1) {
                        messageType = value[0].toInt() and 0xFF
                    }
                    1 -> if (len >= 4) mask = value.copyOf(4)
                    3 -> if (len >= 4) gateway = value.copyOf(4)
                    6 -> {
                        var i = 0
                        while (i + 4 <= len) {
                            dns += ipString(value.copyOfRange(i, i + 4))
                            i += 4
                        }
                    }
                    51 -> if (len >= 4) {
                        leaseSeconds =
                            u32(value, 0).toLong() and 0xFFFFFFFFL
                    }
                    54 -> if (len >= 4) serverId = value.copyOf(4)
                }
            }
            if (messageType < 0) return null
            return DhcpLease(
                messageType, yiaddr, mask, gateway, dns,
                serverId, leaseSeconds,
            )
        }
    }

    companion object {
        private const val TAG = "SoftEtherRoute"
        const val SOFTETHER_PORT = 443
        const val HUB_NAME = "VPNGATE"
        // Client identity sent in the login PACK. Must be
        // consistent across hello/client_str and
        // version/client_ver (see handshake): the protocol
        // level implemented is SoftEther 4.44.
        private const val CLIENT_STR = "SoftEther VPN Client"
        private const val CLIENT_VER = 444
        private const val CLIENT_BUILD = 9807
        private const val TUN_MTU = 1400
        private const val ETH_IPV4 = 0x0800
        private const val ETH_ARP = 0x0806
        private const val KEEPALIVE_MAGIC = -1 // 0xFFFFFFFF
        private const val MAX_BLOCKS_PER_MESSAGE = 512
        private const val MAX_FRAME_BYTES = 2_048
        private const val MAX_BLOCK_BYTES = 65_535
        private const val MAX_KEEPALIVE_BYTES = 65_535
        private const val MAX_PACK_BYTES = 1_048_576
        // SoftEther server error codes that mean "this host
        // rejects our login" (authtype unsupported, hub not
        // found, auth failed, access denied).
        private val AUTH_ERROR_CODES = setOf(7, 8, 9, 12)
        private val BROADCAST_MAC =
            byteArrayOf(-1, -1, -1, -1, -1, -1)
        private val ZERO_MAC = ByteArray(6)
        private val ZERO_IP = ByteArray(4)
        private val BROADCAST_IP =
            byteArrayOf(-1, -1, -1, -1)

        internal fun u16(data: ByteArray, offset: Int): Int =
            ((data[offset].toInt() and 0xFF) shl 8) or
                (data[offset + 1].toInt() and 0xFF)

        internal fun u32(data: ByteArray, offset: Int): Int =
            ((data[offset].toInt() and 0xFF) shl 24) or
                ((data[offset + 1].toInt() and 0xFF) shl 16) or
                ((data[offset + 2].toInt() and 0xFF) shl 8) or
                (data[offset + 3].toInt() and 0xFF)

        internal fun u32Bytes(value: Int): ByteArray =
            byteArrayOf(
                (value ushr 24).toByte(),
                (value ushr 16).toByte(),
                (value ushr 8).toByte(),
                value.toByte(),
            )

        internal fun ipString(ip: ByteArray): String =
            ip.joinToString(".") { (it.toInt() and 0xFF).toString() }

        internal fun checksum(data: ByteArray): Int {
            var sum = 0L
            var i = 0
            while (i + 1 < data.size) {
                sum += ((data[i].toInt() and 0xFF) shl 8) or
                    (data[i + 1].toInt() and 0xFF)
                i += 2
            }
            if (i < data.size) {
                sum += (data[i].toInt() and 0xFF) shl 8
            }
            while (sum shr 16 != 0L) {
                sum = (sum and 0xFFFF) + (sum shr 16)
            }
            return (sum.inv() and 0xFFFF).toInt()
        }

        /** Lease IPs are private by design (SecureNAT).
         *  RFC1918 + CGNAT only (PART C audit): a public
         *  lease address (e.g. the chosen DNS resolver)
         *  as our TUN address hijacks that destination. */
        internal fun isUsableLeaseIp(ip: ByteArray): Boolean {
            if (ip.size != 4) return false
            val a = ip[0].toInt() and 0xFF
            val b = ip[1].toInt() and 0xFF
            return a == 10 || (a == 172 && b in 16..31) ||
                (a == 192 && b == 168) ||
                (a == 100 && b in 64..127)
        }

        internal fun prefixFromMask(mask: ByteArray?): Int {
            if (mask == null || mask.size != 4) return 24
            var bits = 0
            var seenZero = false
            for (byte in mask) {
                for (shift in 7 downTo 0) {
                    val bit = (byte.toInt() ushr shift) and 1
                    if (bit == 1) {
                        if (seenZero) return 24
                        bits++
                    } else {
                        seenZero = true
                    }
                }
            }
            return bits.coerceIn(8, 30)
        }
    }
}

/**
 * SoftEther PACK serialization. Layout: uint32 element count,
 * then per element: uint32 name length+1 + name bytes, uint32
 * type (0 int, 1 data, 2 string, 3 unicode string, 4 int64),
 * uint32 value count, then values (int/int64 big-endian;
 * data/string as uint32 length + bytes). All integers big-endian.
 */
internal class PackWriter {
    private val elements = mutableListOf<ByteArray>()
    private var count = 0

    fun int(name: String, value: Int): PackWriter =
        add(name, 0, SoftEtherRoute.u32Bytes(value))

    fun data(name: String, value: ByteArray): PackWriter =
        add(
            name, 1,
            SoftEtherRoute.u32Bytes(value.size) + value,
        )

    fun str(name: String, value: String): PackWriter {
        val bytes = value.toByteArray(Charsets.UTF_8)
        return add(
            name, 2,
            SoftEtherRoute.u32Bytes(bytes.size) + bytes,
        )
    }

    private fun add(
        name: String,
        type: Int,
        value: ByteArray,
    ): PackWriter {
        val nameBytes = name.toByteArray(Charsets.US_ASCII)
        elements += SoftEtherRoute.u32Bytes(nameBytes.size + 1) +
            nameBytes +
            SoftEtherRoute.u32Bytes(type) +
            SoftEtherRoute.u32Bytes(1) +
            value
        count++
        return this
    }

    fun bytes(): ByteArray {
        val out = ByteArrayOutputStream()
        out.write(SoftEtherRoute.u32Bytes(count))
        elements.forEach { out.write(it) }
        return out.toByteArray()
    }
}

/** Parsed PACK, bounds-safe: malformed input parses to whatever
 *  complete elements preceded the damage (callers check the
 *  fields they require). */
internal class Pack private constructor(
    private val values: Map<String, Any>,
) {
    fun int(name: String): Int? = values[name] as? Int
    fun str(name: String): String? = values[name] as? String
    fun data(name: String): ByteArray? =
        values[name] as? ByteArray

    companion object {
        fun parse(body: ByteArray): Pack {
            val values = mutableMapOf<String, Any>()
            var pos = 0
            fun readU32(): Int? {
                if (pos + 4 > body.size) return null
                val value = SoftEtherRoute.u32(body, pos)
                pos += 4
                return value
            }
            val count = readU32() ?: return Pack(values)
            if (count < 0 || count > 4096) return Pack(values)
            repeat(count) {
                val nameLenPlus1 = readU32() ?: return Pack(values)
                if (nameLenPlus1 <= 0 || nameLenPlus1 > 256) {
                    return Pack(values)
                }
                val nameLen = nameLenPlus1 - 1
                if (pos + nameLen > body.size) return Pack(values)
                val name = String(
                    body, pos, nameLen, Charsets.US_ASCII,
                )
                pos += nameLen
                val type = readU32() ?: return Pack(values)
                val numValues = readU32() ?: return Pack(values)
                if (numValues < 0 || numValues > 65_535) {
                    return Pack(values)
                }
                var first: Any? = null
                repeat(numValues) {
                    val value: Any? = when (type) {
                        0 -> readU32()
                        4 -> {
                            if (pos + 8 > body.size) {
                                return Pack(values)
                            }
                            val hi = SoftEtherRoute.u32(body, pos)
                            val lo =
                                SoftEtherRoute.u32(body, pos + 4)
                            pos += 8
                            (hi.toLong() shl 32) or
                                (lo.toLong() and 0xFFFFFFFFL)
                        }
                        1, 2, 3 -> {
                            val len = readU32()
                                ?: return Pack(values)
                            if (len < 0 || pos + len > body.size) {
                                return Pack(values)
                            }
                            val bytes =
                                body.copyOfRange(pos, pos + len)
                            pos += len
                            if (type == 1) {
                                bytes
                            } else {
                                String(bytes, Charsets.UTF_8)
                            }
                        }
                        else -> return Pack(values)
                    }
                    if (first == null) first = value
                }
                if (first != null && name !in values) {
                    values[name] = first
                }
            }
            return Pack(values)
        }
    }
}

/** One DHCP offer/ack parsed off the L2 tunnel. */
private class DhcpLease(
    val messageType: Int,
    val ip: ByteArray,
    val mask: ByteArray?,
    val gateway: ByteArray?,
    val dns: List<String>,
    val serverId: ByteArray?,
    val leaseSeconds: Long,
)
