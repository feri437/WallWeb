package app.wallweb.vpn.openvpn

import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.system.OsConstants
import android.util.Log
import app.wallweb.vpn.SplitTunnel

/**
 * WallWeb OpenVPN3 engine (phase 3, integrated).
 *
 * Native side: libwallwebovpn.so = OpenVPN3 core (MPL-2.0) + mbedTLS +
 * Asio/fmt/lz4, statically linked, loaded with System.loadLibrary.
 * Unlike Aether/ByeDPI this is NOT an exec'd child process: the core runs
 * in-process on a dedicated thread and talks to the TUN fd directly, so
 * there is no Tun2Socks/SOCKS5 hop for this route.
 *
 * Lifecycle:
 *   val engine = OpenVpnEngine(host)          // host = VpnService-side impl
 *   thread { val err = engine.connect(configText, "vpn", "vpn") }  // blocks
 *   engine.stop()                             // from any thread
 *   engine.destroy()                          // after connect() returned
 */
class OpenVpnEngine(private val host: Host) {

    /**
     * Implemented by WallWebVpnService. Every method is called on the
     * connect() thread (never the main thread). Return false / -1 to make
     * the core abort the connection attempt.
     */
    interface Host {
        /** Core events: CONNECTING, CONNECTED, DISCONNECTED, AUTH_FAILED,
         *  CONNECTION_TIMEOUT, TUN_SETUP_FAILED, ... (name/info verbatim). */
        fun onEvent(name: String, info: String, error: Boolean, fatal: Boolean)
        fun onLog(text: String)

        // --- TunBuilder sequence: tunNew, setters..., tunEstablish ---
        fun tunNew(): Boolean
        fun tunSetRemoteAddress(address: String, ipv6: Boolean): Boolean
        fun tunAddAddress(address: String, prefixLength: Int, gateway: String, ipv6: Boolean): Boolean
        fun tunRerouteGw(ipv4: Boolean, ipv6: Boolean): Boolean
        fun tunAddRoute(address: String, prefixLength: Int, ipv6: Boolean): Boolean
        fun tunExcludeRoute(address: String, prefixLength: Int, ipv6: Boolean): Boolean
        /** Pushed DNS servers; may be empty (host then applies fallback). */
        fun tunSetDns(servers: Array<String>): Boolean
        fun tunSetMtu(mtu: Int): Boolean
        fun tunSetSessionName(name: String): Boolean
        fun tunAllowFamily(af: Int, allow: Boolean): Boolean

        /**
         * Build the TUN now and return its DETACHED fd
         * (ParcelFileDescriptor.detachFd()). Ownership passes to the
         * native core, which closes it on teardown/reconnect — Kotlin
         * must not close it. Return -1 on failure.
         */
        fun tunEstablish(): Int

        /** Tunnel is going away (disconnect=true: final). The fd is
         *  already owned/closed by native; just update UI state. */
        fun tunTeardown(disconnect: Boolean)

        /** VpnService.protect(fd) for the core's transport socket, so it
         *  never routes into its own TUN. */
        fun socketProtect(fd: Int): Boolean
    }

    // Handle lifetime (v0.7.8): stop()/stats()/reconnect() run on
    // monitor/teardown threads while destroy() runs on the connect
    // thread. The old AtomicLong exchange was NOT enough: a caller
    // could capture the handle, destroy() could then exchange it
    // to 0 and nativeDestroy() delete the client, and the caller
    // would still invoke nativeStop/nativeStats on the freed
    // pointer (use-after-free; the JNI side only null-checks).
    // Refcount under a lock instead: every native call registers
    // in-flight BEFORE releasing the lock, destroy() marks the
    // engine destroyed (later calls no-op) and WAITS for the
    // in-flight count to drain before deleting. stop()/reconnect()
    // stay allowed while destroy() waits on a still-running
    // connect() — they are what makes connect() return, so
    // refusing them would deadlock destroy().
    private val handleLock = Object()
    private var handle: Long = nativeCreate(host)
    private var destroyed = false
    private var inFlight = 0
    private var connectInFlight = 0

    val isCreated: Boolean
        get() = synchronized(handleLock) { handle != 0L && !destroyed }

    /** Register a native call; returns the handle or 0 = no-op. */
    private fun acquire(
        allowDuringDestroy: Boolean,
        isConnect: Boolean = false,
    ): Long =
        synchronized(handleLock) {
            when {
                handle == 0L -> 0L
                !destroyed -> {
                    inFlight++
                    if (isConnect) connectInFlight++
                    handle
                }
                allowDuringDestroy && connectInFlight > 0 -> {
                    inFlight++
                    handle
                }
                else -> 0L
            }
        }

    private fun release() {
        synchronized(handleLock) {
            inFlight--
            if (inFlight <= 0) handleLock.notifyAll()
        }
    }

    /**
     * Blocking connect. Returns null on clean disconnect, else
     * "STATUS: message" (e.g. "AUTH_FAILED: ...", "CONNECTION_TIMEOUT: ...").
     * [configText] is the full .ovpn text from the VPN Gate feed
     * (VpnGateServer.configText); inline CA/cert/key are used as-is.
     */
    fun connect(
        configText: String,
        username: String = "vpn",
        password: String = "vpn",
        connTimeoutSec: Int = 25,
        classicProfile: Boolean = false,
        genericProfile: Boolean = false,
    ): String? {
        val acquired = acquire(
            allowDuringDestroy = false, isConnect = true,
        )
        check(acquired != 0L) { "nativeCreate failed" }
        try {
            return nativeConnect(
                acquired,
                prepareConfig(configText, classicProfile, genericProfile),
                username, password, connTimeoutSec,
            )
        } finally {
            synchronized(handleLock) { connectInFlight-- }
            release()
        }
    }

    fun stop() {
        val acquired = acquire(allowDuringDestroy = true)
        if (acquired == 0L) return
        try {
            nativeStop(acquired)
        } finally {
            release()
        }
    }

    fun reconnect(seconds: Int = 0) {
        val acquired = acquire(allowDuringDestroy = true)
        if (acquired == 0L) return
        try {
            nativeReconnect(acquired, seconds)
        } finally {
            release()
        }
    }

    data class Stats(
        /** Bytes read FROM the TUN = upload (same convention
         *  as SSTP/SoftEther Stats.tunBytesIn = bytesUp). */
        val tunBytesIn: Long,
        /** Bytes written TO the TUN = download. */
        val tunBytesOut: Long,
        /** Transport bytes received from the network. */
        val transportBytesIn: Long,
        /** Transport bytes sent to the network. */
        val transportBytesOut: Long,
        /** ms since last packet received, -1 if undefined. */
        val lastPacketMsAgo: Long,
    )

    fun stats(): Stats {
        val acquired = acquire(allowDuringDestroy = false)
        if (acquired == 0L) return Stats(0, 0, 0, 0, -1)
        try {
            val v = nativeStats(acquired)
            // Counter direction (PART C audit): OpenVPN3
            // InterfaceStats.bytesIn is TUN_BYTES_OUT (written
            // to the TUN = download) and bytesOut is
            // TUN_BYTES_IN (read from the TUN = upload) — see
            // the inversion comment in ovpncli.cpp tun_stats().
            // Mapping v[0]->tunBytesIn swapped up/down speed
            // and totals for every OpenVPN session. Swap here
            // so tunBytesIn=upload matches SSTP/SoftEther and
            // the service's currentTrafficCounters().
            // lastPacketReceived is BINARY ms (1/1024 s) in
            // TransportStats, not ms — convert.
            return Stats(
                tunBytesIn = v[1],
                tunBytesOut = v[0],
                transportBytesIn = v[2],
                transportBytesOut = v[3],
                lastPacketMsAgo = if (v[4] < 0) -1
                else v[4] * 1000 / 1024,
            )
        } finally {
            release()
        }
    }

    /** Idempotent. Marks destroyed first (later calls no-op,
     *  except stop/reconnect while connect() still runs), then
     *  waits for every in-flight native call to finish before
     *  deleting — the handle can never be freed under a caller
     *  that captured it. Normally called after connect()
     *  returned, so the wait is only for a racing stats/stop. */
    fun destroy() {
        val toDestroy = synchronized(handleLock) {
            if (destroyed) return
            destroyed = true
            var interrupted = false
            while (inFlight > 0) {
                try {
                    handleLock.wait()
                } catch (_: InterruptedException) {
                    // Keep waiting: deleting under an
                    // in-flight call is the UAF this
                    // refcount exists to prevent.
                    interrupted = true
                }
            }
            if (interrupted) Thread.currentThread().interrupt()
            val h = handle
            handle = 0L
            h
        }
        if (toDestroy != 0L) nativeDestroy(toDestroy)
    }

    private external fun nativeCreate(host: Host): Long
    private external fun nativeConnect(
        handle: Long, configText: String, username: String,
        password: String, connTimeoutSec: Int,
    ): String?
    private external fun nativeStop(handle: Long)
    private external fun nativeReconnect(handle: Long, seconds: Int)
    private external fun nativeStats(handle: Long): LongArray
    private external fun nativeDestroy(handle: Long)

    companion object {
        init {
            System.loadLibrary("wallwebovpn")
        }

        /**
         * VPN Gate configs ship `#auth-user-pass` commented out, which
         * makes the profile "autologin" and the core would not send the
         * vpn/vpn credentials SoftEther expects. Append the directive
         * when no active one exists. Everything else (cipher
         * AES-128-CBC, auth SHA1, inline certs) is passed through
         * verbatim — the native side enables non-preferred data-channel
         * algorithms so CBC is accepted instead of stripped/rewritten.
         */
        fun prepareConfig(
            configText: String,
            classicProfile: Boolean = false,
            genericProfile: Boolean = false,
        ): String {
            // Normalize. Field evidence:
            // - v0.3.5: TCP servers AUTH_FAILED (autologin profile).
            // - v0.3.6: CONNECTED then RECONNECTING 2 s later, HTTPS
            //   proof exit=IR. The SoftEther-generated profile has NO
            //   redirect-gateway/route/ping directives at all, and the
            //   server does not push them either — so the TUN was
            //   established with an address but NO routes and traffic
            //   never entered the tunnel. It also ships persist-tun,
            //   which fights the Android builder rebuild
            //   (tunPersist=false) on every core reconnect.
            // Fix: strip auth-user-pass/persist-*/resolv-retry wherever
            // they sit, then insert our own directives BEFORE the
            // inline <ca>/<cert>/<key> blocks:
            //   auth-user-pass        -> send vpn/vpn
            //   redirect-gateway def1 -> reroute default via TUN
            //   ping/ping-restart     -> keepalive, dead-peer detect
            //   tun-mtu/mssfix        -> survive mobile MTU
            // CRLF from the feed -> LF.
            // DECRYPT_ERROR saga (field logs v0.4.1-v0.5.0: every
            // CONNECTED JP TCP server -> immediate "Session
            // invalidated: DECRYPT_ERROR", tunIn/Out=0): pinning the
            // generated AES-128-CBC/SHA1 did NOT fix it, and
            // data-ciphers-fallback is a no-op in OpenVPN3 core.
            // SoftEther's OpenVPN clone negotiates heuristically
            // from the client's IV_CIPHERS; other VPN Gate clients
            // report CBC-pinned sessions decrypt-failing while
            // AEAD-first negotiation works, with ChaCha20-Poly1305
            // avoiding a SoftEther AES-GCM bug. So: strip every
            // cipher/auth/compression directive and advertise
            // CHACHA20-POLY1305 first, GCM next, CBC last; auth line
            // dropped (AEAD digest NONE) and tun-mtu/mssfix removed
            // (OCC deviation from the generated profile). Compression
            // directives stripped too (SoftEther sends none).
            val rawLines = configText.replace("\r\n", "\n").lines()
            fun directive(name: String): String? = rawLines
                .map { it.trim() }
                .firstOrNull { it.startsWith("$name ") }
                ?.substringAfter(' ')?.trim()?.takeIf { it.isNotEmpty() }
            // Generic profile (VPNBook, v0.6.4): the server's own
            // cipher/auth/data-ciphers are correct (AES-256-GCM/
            // SHA256) — keep them; only strip what fights the
            // Android TUN builder. SoftEther (VPN Gate) keeps
            // the cipher-rewriting behaviour below.
            // Route/DNS/script directives from a feed profile
            // must never bypass the TUN (v0.7.11 audit P1):
            // route ... net_gateway, dhcp-option DNS <sink>,
            // route-nopull etc. were passing the denylist.
            // Directive NAMES (v0.7.13): matched case- and
            // tab-insensitively on the first token, with
            // optional -- prefix; "ROUTE\t..." / "--route"
            // used to slip the prefix denylist.
            val stripDanger = listOf(
                "route", "route-nopull", "dhcp-option",
                "block-outside-dns", "script-security",
                "up", "down", "plugin", "management",
                "iproute", "route-gateway", "redirect-private",
                "route-ipv6", "redirect-gateway-ipv6",
                // float (PART C audit): lets the peer change
                // its source address mid-session — a feed
                // profile must not authorise session hijack
                // from a different address.
                "float",
                // Replaced by our own insertion below (core
                // audit P1): a feed profile must not weaken
                // server-cert verification. On the VPN Gate
                // profile verify-x509-name is also replaced
                // (see insertion below); a generic profile
                // keeps its own (stronger, not weaker).
                "remote-cert-tls", "ns-cert-type",
                // auth-nocache wipes the provided creds
                // after first use, so the renegotiation
                // re-auth sends empty user/pass and
                // SoftEther answers AUTH_FAILED mid-
                // session. The official profile has no
                // such directive; never let a feed add it.
                "auth-nocache",
            )
            val strip = (stripDanger + if (genericProfile) {
                listOf(
                    "auth-user-pass", "persist-tun", "persist-key",
                    "resolv-retry", "redirect-gateway", "ping",
                    "ping-restart", "keepalive", "tun-mtu", "mssfix",
                    "comp-lzo", "compress", "allow-compression",
                    "dev", "fast-io", "route-delay",
                )
            } else {
                listOf(
                    "auth-user-pass", "persist-tun", "persist-key",
                    "resolv-retry", "redirect-gateway", "ping",
                    "ping-restart", "keepalive", "tun-mtu", "mssfix",
                    "cipher", "data-ciphers", "auth", "comp-lzo",
                    "compress", "allow-compression",
                    // Replaced by our own expected-name
                    // insertion below: the feed must not point
                    // cert verification at some other name.
                    "verify-x509-name",
                    // Official VPN Gate profile has no
                    // tls-auth/tls-crypt/key-direction and
                    // the SoftEther clone does not expect
                    // them; a feed adding them only breaks
                    // the control channel. reneg-sec from
                    // a feed (validated >=60) would force
                    // a re-auth every minute against a
                    // volunteer session limit — the core
                    // default (3600) matches the official
                    // profile, which sets neither.
                    "key-direction", "reneg-sec",
                )
            }).toSet()
            // Directive ALLOWLIST (v0.7.23): the old
            // denylist let unknown feed directives
            // through (setenv, askpass, key file refs,
            // tls-remote, ...). Only known-safe client
            // directives and inline cert blocks survive;
            // everything else is stripped. The strip
            // set above still wins for allowed-but-
            // replaced directives (cipher/auth on the
            // SoftEther profile, ping, persist-*...).
            val allowedDirectives = setOf(
                "client", "dev", "proto", "remote", "nobind",
                "verb", "mute", "explicit-exit-notify",
                "auth-nocache", "reneg-sec", "connect-retry",
                "connect-retry-max", "server-poll-timeout",
                "tls-version-min", "tls-version-max",
                "verify-x509-name", "key-direction",
                "remote-random", "float", "inactive",
                "cipher", "data-ciphers",
                "data-ciphers-fallback", "auth",
                "ncp-ciphers", "tls-cipher",
                "tls-ciphersuites", "ecdh-curve", "fragment",
                "link-mtu", "sndbuf", "rcvbuf",
                "socket-flags", "txqueuelen", "comp-lzo",
                "compress", "allow-compression",
                "auth-user-pass", "persist-tun",
                "persist-key", "resolv-retry",
                "redirect-gateway", "ping", "ping-restart",
                "keepalive", "tun-mtu", "mssfix", "fast-io",
                "route-delay", "remote-cert-tls",
                "ns-cert-type",
            )
            // VPN Gate (non-generic): no tls-auth/tls-crypt
            // blocks either (see strip set above) — only
            // the official <ca>/<cert>/<key> survive.
            val allowedInlineBlocks = if (genericProfile) {
                setOf(
                    "ca", "cert", "key", "tls-auth", "tls-crypt",
                    "tls-crypt-v2", "dh", "extra-certs",
                )
            } else {
                setOf("ca", "cert", "key", "dh", "extra-certs")
            }
            var inInlineBlock = false
            var inDroppedBlock = false
            val lines = rawLines.filterNot { line ->
                val t = line.trim()
                if (t.startsWith("<") && t.endsWith(">")) {
                    val blockName = t.trim('<', '>', '/')
                        .lowercase()
                    if (t.startsWith("</")) {
                        val wasDropped = inDroppedBlock
                        inInlineBlock = false
                        inDroppedBlock = false
                        return@filterNot wasDropped
                    }
                    inInlineBlock =
                        blockName in allowedInlineBlocks
                    inDroppedBlock = !inInlineBlock
                    return@filterNot inDroppedBlock
                }
                if (inInlineBlock) return@filterNot false
                if (inDroppedBlock) return@filterNot true
                if (t.isEmpty() || t.startsWith("#") ||
                    t.startsWith(";")
                ) {
                    return@filterNot false
                }
                val parts = t.removePrefix("--")
                    .split(Regex("[ \t]+"))
                val name = parts.firstOrNull()?.lowercase() ?: ""
                // Value validation (v0.7.25, PART C audit):
                // a feed profile must not downgrade to
                // plaintext/weak TLS, flood the log, or set
                // resource/MTU values that break the TUN.
                // The old check covered only cipher/auth/
                // tls-version-min/verb/reneg-sec=0: dev tap,
                // tls-version-max 1.0, weak tls-cipher lists,
                // fragment/link-mtu extremes and inactive=0
                // all passed the allowlist by name.
                val value = parts.getOrNull(1)?.lowercase() ?: ""
                val num = value.toIntOrNull()
                val weakValue = when (name) {
                    "cipher", "data-ciphers",
                    "data-ciphers-fallback", "ncp-ciphers" ->
                        value.split(":").any { c ->
                            c.contains("none") ||
                                c.contains("bf-") ||
                                c.contains("des") ||
                                c.contains("rc2") ||
                                c.contains("seed")
                        }
                    // auth SHA1 stays (classic SoftEther
                    // profile); none/MD5 never.
                    "auth" -> value in setOf("none", "md5")
                    "tls-version-min", "tls-version-max" ->
                        value in setOf(
                            "1.0", "1.1", "sslv3", "tlsv1",
                            "tlsv1.0", "tlsv1.1",
                        )
                    "tls-cipher", "tls-ciphersuites" ->
                        listOf(
                            "null", "rc4", "des", "export",
                            "anon", "md5", "low",
                        ).any { it in value }
                    "ecdh-curve" -> value in setOf(
                        "secp192r1", "prime192v1", "secp224r1",
                    )
                    // L2 tap cannot ride our L3 TUN builder.
                    "dev" -> !value.startsWith("tun")
                    "proto" -> value !in setOf(
                        "udp", "tcp", "udp4", "tcp4", "udp6",
                        "tcp6", "tcp-client", "tcp4-client",
                        "tcp6-client",
                    )
                    "remote" -> {
                        val port = parts.getOrNull(2)
                            ?.toIntOrNull()
                        parts.size >= 3 &&
                            (port == null || port !in 1..65535)
                    }
                    "verb" -> num == null || num !in 0..3
                    "mute" -> num == null || num !in 0..1000
                    // reneg-sec 0 = never renegotiate.
                    "reneg-sec" -> num == null || num < 60
                    "inactive" -> num == null || num < 60
                    "connect-retry" ->
                        num == null || num !in 1..60
                    "connect-retry-max" ->
                        num == null || num !in 1..10
                    "server-poll-timeout" ->
                        num == null || num !in 1..60
                    "fragment" -> num == null ||
                        num !in 512..1500
                    "link-mtu" -> num == null ||
                        num !in 576..1500
                    "sndbuf", "rcvbuf" -> num == null ||
                        num !in 0..4_194_304
                    "txqueuelen" -> num == null ||
                        num !in 0..10_000
                    "key-direction" -> value !in setOf("0", "1")
                    "explicit-exit-notify" ->
                        num == null || num !in 0..3
                    else -> false
                }
                weakValue || name in strip ||
                    name !in allowedDirectives
            }
            val insertAt = lines.indexOfFirst {
                it.trim().startsWith("<ca>") || it.trim().startsWith("<cert>")
            }.let { if (it < 0) lines.size else it }
            val out = lines.toMutableList()
            out.addAll(
                insertAt,
                if (genericProfile) {
                    listOf(
                        "auth-user-pass",
                        // Server must present a serverAuth
                        // cert (core audit P1 F-3): without
                        // this, any cert from the profile CA
                        // (VPN Gate: public ISRG root) passes.
                        // NOTE: the pinned OpenVPN3 master
                        // snapshot may discard this directive
                        // (CVE-2026-106017 ancestry unknown) —
                        // the native rebuild decides; inserting
                        // it is correct either way.
                        "remote-cert-tls server",
                        "redirect-gateway def1",
                        // ping 20 (v0.7.19, was 10): half the
                        // idle keepalive packets; still well
                        // inside UDP NAT timeouts, ping-
                        // restart 60 unchanged (a server push
                        // may override both anyway).
                        "ping 20",
                        "ping-restart 60",
                        "tun-mtu 1400",
                        "mssfix 1360",
                    )
                } else if (classicProfile) {
                    // Classic profile: SoftEther's generated
                    // profile verbatim — AES-128-CBC + SHA1.
                    // NOTE (v0.7.46 AUTH_FAILED audit):
                    // OpenVPN3 IGNORES data-ciphers and
                    // data-ciphers-fallback (cliopt
                    // settings_ignoreWithWarning); IV_CIPHERS
                    // advertises every DC algorithm the
                    // native allowlist permits, so adding a
                    // fallback line changes nothing on the
                    // wire. What the server keys on is the
                    // OCC string (cipher/auth/keysize) plus
                    // the vpn/vpn creds, and SoftEther only
                    // evaluates auth at PUSH_REQUEST time —
                    // AUTH_FAILED after GET_CONFIG is its
                    // deferred rejection (hub full / session
                    // limit / wrong hub), not a cipher or
                    // credential-format error. Keep this
                    // profile faithful to the official one
                    // and let ranking/retry handle full
                    // volunteers. (tun-mtu/mssfix below are
                    // the only deliberate deviations: carrier
                    // MTU survival, data-plane only.)
                    listOf(
                        "auth-user-pass",
                        "remote-cert-tls server",
                        // Expected server name (v0.7.28 phone
                        // log: every VPN Gate server failed
                        // mbedTLS "Attempt to verify a
                        // certificate without an expected
                        // hostname"). Volunteers share one
                        // Let's Encrypt cert: CN=opengw.net,
                        // SAN *.opengw.net + opengw.net,
                        // chaining to the ISRG root in the
                        // profile <ca>. "name" mode checks the
                        // CN in OpenVPN3's verify callback and,
                        // via the native hostname patch
                        // (native/openvpn-glue/
                        // openvpn3-mbedtls-hostname.patch),
                        // is also passed to
                        // mbedtls_ssl_set_hostname() so mbedTLS
                        // checks it against the SAN. Without
                        // that patch mbedTLS 3.6 refuses client
                        // verification outright — verification
                        // is NOT disabled here.
                        "verify-x509-name opengw.net name",
                        "cipher AES-128-CBC",
                        "auth SHA1",
                        "data-ciphers AES-128-CBC",
                        "redirect-gateway def1",
                        // ping 20 (v0.7.19, was 10): half the
                        // idle keepalive packets; still well
                        // inside UDP NAT timeouts, ping-
                        // restart 60 unchanged (a server push
                        // may override both anyway).
                        "ping 20",
                        "ping-restart 60",
                        "tun-mtu 1400",
                        "mssfix 1360",
                    )
                } else {
                    // AEAD profile RETAINED but no longer
                    // auto-tried (v0.7.45 phone log):
                    // SoftEther "negotiates" CHACHA then
                    // DECRYPT_ERRORs, and the classic retry
                    // after it AUTH_FAILED. OpenVpnRoute is
                    // classic-first, one profile per host.
                    listOf(
                        "auth-user-pass",
                        "remote-cert-tls server",
                        // Expected server name: see the
                        // classic profile above.
                        "verify-x509-name opengw.net name",
                        "cipher CHACHA20-POLY1305",
                        // No CBC in the AEAD profile (audit D-10): a CBC
                        // fallback without an auth digest decrypt-fails
                        // on SoftEther; the classic profile covers CBC
                        // with SHA1 when AEAD fails.
                        "data-ciphers CHACHA20-POLY1305:AES-256-GCM:AES-128-GCM",
                        "redirect-gateway def1",
                        // ping 20 (v0.7.19, was 10): half the
                        // idle keepalive packets; still well
                        // inside UDP NAT timeouts, ping-
                        // restart 60 unchanged (a server push
                        // may override both anyway).
                        "ping 20",
                        "ping-restart 60",
                        "tun-mtu 1400",
                        "mssfix 1360",
                    )
                },
            )
            return out.joinToString("\n").trimEnd() + "\n"
        }
    }
}

/**
 * Reference Host implementation for WallWebVpnService. Collects the
 * TunBuilder calls into a VpnService.Builder and establishes the TUN.
 *
 * Integration notes vs the existing Aether path:
 * - No Tun2Socks: core reads/writes the TUN fd itself.
 * - Split tunneling applies on the winner TUN via
 *   SplitTunnel (own package rides it, see below);
 *   the probe TUN stays own-package-only.
 * - Own package is NOT disallowed on this route (unlike Aether/Tor):
 *   socketProtect() protects the core's transport socket (the standard
 *   OpenVPN Connect pattern), which lets the app itself probe HTTPS
 *   *through* the tunnel for ping/exit-country and monitor health.
 *   Side effect: app traffic (e.g. VPN Gate feed refresh) also goes
 *   through the volunteer server while this route is connected.
 * - Smart Iran routing does NOT apply to this route (no per-flow hook);
 *   Iran bypass would need exclude-routes, which the core's route
 *   emulation can express but is out of scope for v1 of this route.
 *   The UI says so plainly.
 */
class VpnServiceOpenVpnHost(
    private val service: VpnService,
    private val fallbackDns: List<String>,
    /** Probe TUN (v0.7.13): only our own package rides
     *  the unproven volunteer; winner rebuilds full. */
    private val probeOnly: Boolean = false,
    /** False once the route stopped/superseded this
     *  session: TUN establishment and socket protection
     *  are refused so a core thread outliving stop()
     *  cannot replace the next TUN or resurrect the
     *  VPN after disconnect (v0.7.45 race). */
    private val isCurrent: () -> Boolean = { true },
    private val onEvent: (name: String, info: String, error: Boolean, fatal: Boolean) -> Unit,
    private val onLog: (String) -> Unit = { Log.i(TAG, it.trim()) },
    /** Kill-switch hooks (PART C audit): core TUN teardown
     *  (internal reconnect or final death) leaves NO VPN
     *  interface — traffic goes direct until the monitor
     *  notices (10-90 s). The service arms its blocking
     *  placeholder on teardown and drops it when the core
     *  re-establishes. Winner sessions only (route gates). */
    private val onTunDown: () -> Unit = {},
    private val onTunUp: () -> Unit = {},
) : OpenVpnEngine.Host {

    private var builder: VpnService.Builder? = null
    /** Last transport fd the core asked to protect and
     *  whether protect() actually marked it. While the
     *  kill-switch placeholder (own package disallowed)
     *  is the active TUN, protect() can return false on
     *  Xiaomi, leaving the transport UNMARKED; once this
     *  TUN replaces the placeholder (probe: own package
     *  allowed; winner: all apps) an unmarked transport
     *  loops into the TUN — CONNECTED, tunOut=0. So
     *  tunEstablish re-protects after the handover. */
    @Volatile private var transportFd: Int = -1
    @Volatile private var transportProtected: Boolean = false
    private var dnsServers: List<String> = emptyList()
    private var sawAddress = false
    private var sawDefaultRoute = false
    private var sawV6Address = false
    private var sawV6DefaultRoute = false
    // /1 halves (v0.7.9): redirect-gateway def1 is
    // 0.0.0.0/1 + 128.0.0.0/1 — tracking "any prefix<=1" as
    // default meant ONE half suppressed the safety net and
    // the other half leaked outside the TUN. Default only
    // on prefix 0 or BOTH halves; safety net adds the
    // missing half. Same for ::/1 + 8000::/1.
    private var sawV4LowHalf = false
    private var sawV4HighHalf = false
    private var sawV6LowHalf = false
    private var sawV6HighHalf = false
    private val routeLog = mutableListOf<String>()

    override fun onEvent(name: String, info: String, error: Boolean, fatal: Boolean) =
        onEvent.invoke(name, info, error, fatal)

    override fun onLog(text: String) = onLog.invoke(text)

    override fun tunNew(): Boolean {
        if (!isCurrent()) {
            Log.w(TAG, "tunNew refused: stale session")
            return false
        }
        builder = service.Builder()
            .setSession("WallWeb VPN")
            .setBlocking(true)
        dnsServers = emptyList()
        sawAddress = false
        sawDefaultRoute = false
        sawV6Address = false
        sawV6DefaultRoute = false
        sawV4LowHalf = false
        sawV4HighHalf = false
        sawV6LowHalf = false
        sawV6HighHalf = false
        routeLog.clear()
        if (probeOnly && !app.wallweb.vpn.Prefs.effectiveKillSwitch) {
            try {
                builder?.addAllowedApplication(service.packageName)
            } catch (e: Exception) {
                Log.w(TAG, "probe addAllowedApplication failed", e)
                return false
            }
        } else {
            // Kill switch ON: probe TUN must cover the
            // session split, else replacing the blocking
            // placeholder leaks every other app direct
            // for the whole proof (audit P0).
            // Winner: split tunneling, own package rides
            // the TUN (protect() guards the transport
            // socket, and the app must be able to probe
            // through the tunnel — see class doc). In
            // ONLY mode SplitTunnel adds our package to
            // the allowed list for exactly that proof.
            val b = builder ?: return false
            if (!SplitTunnel.apply(
                    b, service.packageName,
                    ownRidesTunnel = true, route = "openvpn",
                )
            ) {
                return false
            }
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            builder?.setMetered(false)
        }
        return true
    }

    override fun tunSetRemoteAddress(address: String, ipv6: Boolean): Boolean = true

    override fun tunAddAddress(
        address: String, prefixLength: Int, gateway: String, ipv6: Boolean,
    ): Boolean = try {
        // Builder-null guard (core audit P1 F-4): setting
        // the "saw" flags on a no-op suppressed the safety
        // net and established a leaking TUN.
        val b = builder ?: return false
        b.addAddress(address, prefixLength)
        sawAddress = true
        if (ipv6) sawV6Address = true
        routeLog += "addr $address/$prefixLength"
        true
    } catch (e: Exception) {
        Log.w(TAG, "addAddress $address/$prefixLength failed", e)
        false
    }

    override fun tunRerouteGw(ipv4: Boolean, ipv6: Boolean): Boolean = try {
        val b = builder ?: return false
        if (ipv4) {
            b.addRoute("0.0.0.0", 0)
            sawDefaultRoute = true
        }
        if (ipv6) {
            b.addRoute("::", 0)
            sawV6DefaultRoute = true
        }
        routeLog += "rerouteGw v4=$ipv4 v6=$ipv6"
        true
    } catch (e: Exception) {
        Log.w(TAG, "rerouteGw failed", e)
        false
    }

    override fun tunAddRoute(address: String, prefixLength: Int, ipv6: Boolean): Boolean =
        try {
            val b = builder ?: return false
            b.addRoute(address, prefixLength)
            // redirect-gateway def1 arrives as 0.0.0.0/1 +
            // 128.0.0.0/1 (v6: ::/1 + 8000::/1): default
            // only when prefix 0 or both halves arrived.
            if (prefixLength == 0) {
                if (ipv6) sawV6DefaultRoute = true
                else sawDefaultRoute = true
            } else if (prefixLength == 1) {
                val highHalf = try {
                    (java.net.InetAddress.getByName(address)
                        .address[0].toInt() and 0x80) != 0
                } catch (_: Throwable) {
                    false
                }
                if (ipv6) {
                    if (highHalf) sawV6HighHalf = true
                    else sawV6LowHalf = true
                    if (sawV6LowHalf && sawV6HighHalf) {
                        sawV6DefaultRoute = true
                    }
                } else {
                    if (highHalf) sawV4HighHalf = true
                    else sawV4LowHalf = true
                    if (sawV4LowHalf && sawV4HighHalf) {
                        sawDefaultRoute = true
                    }
                }
            }
            routeLog += "route $address/$prefixLength"
            true
        } catch (e: Exception) {
            Log.w(TAG, "addRoute $address/$prefixLength failed", e)
            false
        }

    override fun tunExcludeRoute(address: String, prefixLength: Int, ipv6: Boolean): Boolean {
        // Refuse exclusions covering the default route or
        // our DNS servers (v0.7.13): a volunteer pushing
        // exclude 0.0.0.0/1 or the resolver /32 would leak
        // traffic/DNS outside while claiming connected.
        val coversDns = (fallbackDns + dnsServers).any { dns ->
            try {
                val a = java.net.InetAddress.getByName(address)
                    .address
                val d = java.net.InetAddress.getByName(dns)
                    .address
                if (a.size != d.size) false else {
                    val bits = prefixLength.coerceIn(0, a.size * 8)
                    var ok = true
                    for (i in a.indices) {
                        val byteBits = (bits - i * 8)
                            .coerceIn(0, 8)
                        val mask = if (byteBits == 0) 0
                        else (0xFF shl (8 - byteBits)) and 0xFF
                        if ((a[i].toInt() and mask) !=
                            (d[i].toInt() and mask)
                        ) { ok = false; break }
                    }
                    ok
                }
            } catch (_: Throwable) { false }
        }
        if (true) { // v0.7.32: refuse ALL server exclude routes; volunteer could carve /2s and leak traffic while UI says connected. Smart routing is not on this route, so no exclude is needed.
            Log.w(
                TAG,
                "refusing excludeRoute $address/$prefixLength",
            )
            app.wallweb.vpn.DiagLog.log(
                "openvpn exclude-route refused",
                "$address/$prefixLength coversDns=$coversDns",
            )
            return false
        }
        // Builder.excludeRoute exists on API 33+. Below that the core's
        // route emulation (enableRouteEmulation=true in native glue)
        // already turned exclusions into complementary addRoute calls,
        // so accepting here is correct.
        if (Build.VERSION.SDK_INT >= 33) {
            return try {
                val b = builder ?: return false
                b.excludeRoute(
                    android.net.IpPrefix(
                        java.net.InetAddress.getByName(address), prefixLength,
                    ),
                )
                true
            } catch (e: Exception) {
                Log.w(TAG, "excludeRoute $address/$prefixLength failed", e)
                false
            }
        }
        return true
    }

    override fun tunSetDns(servers: Array<String>): Boolean {
        dnsServers = servers.toList()
        return true
    }

    override fun tunSetMtu(mtu: Int): Boolean = try {
        // Clamp server-pushed MTU (core audit P3).
        // Builder-null is a failure, not a silent no-op
        // success (PART C audit, same class as F-4).
        val b = builder ?: return false
        if (mtu > 0) b.setMtu(mtu.coerceIn(1280, 1500))
        true
    } catch (e: Exception) {
        false
    }

    override fun tunSetSessionName(name: String): Boolean {
        // Never let the volunteer name the system VPN
        // session (PART C audit): a pushed session name
        // is shown by Android as the VPN's identity and
        // could impersonate another app/service. The
        // builder already carries "WallWeb" from tunNew.
        return true
    }

    override fun tunAllowFamily(af: Int, allow: Boolean): Boolean {
        // Only "allow" is actionable on Android; disallowing a family is
        // expressed by simply not adding its addresses/routes.
        if (allow && (af == OsConstants.AF_INET || af == OsConstants.AF_INET6)) {
            try {
                builder?.allowFamily(af)
            } catch (_: Exception) {
            }
        }
        return true
    }

    override fun tunEstablish(): Int {
        // Re-check at establish time, not only tunNew:
        // stop() can land between the builder sequence
        // and here, and establish() would replace
        // whatever TUN (placeholder / next route) the
        // service put up after disconnecting us.
        if (!isCurrent()) {
            Log.w(TAG, "tunEstablish refused: stale session")
            builder = null
            return -1
        }
        val b = builder ?: return -1
        if (!sawAddress) return -1
        // Safety net (v0.3.6 field log: TUN up, no routes, proof
        // exit=IR): if neither the profile nor the server produced a
        // default route, add it ourselves — a VPN TUN without a
        // default route silently carries nothing.
        if (!sawDefaultRoute) {
            try {
                when {
                    // One /1 half present: add only the
                    // missing half (v0.7.9).
                    sawV4LowHalf && !sawV4HighHalf -> {
                        b.addRoute("128.0.0.0", 1)
                        routeLog +=
                            "route 128.0.0.0/1 (added by app)"
                    }
                    sawV4HighHalf && !sawV4LowHalf -> {
                        b.addRoute("0.0.0.0", 1)
                        routeLog +=
                            "route 0.0.0.0/1 (added by app)"
                    }
                    else -> {
                        b.addRoute("0.0.0.0", 0)
                        routeLog +=
                            "route 0.0.0.0/0 (added by app)"
                    }
                }
            } catch (e: Exception) {
                // Fatal (core audit P1 F-4): a TUN without
                // the IPv4 default silently leaks traffic
                // outside while claiming connected.
                Log.w(TAG, "fallback addRoute failed", e)
                return -1
            }
        }
        if (!sawV6DefaultRoute) {
            // No v6 default route (v4-only tunnel, or v6 address
            // without ::/0): blackhole IPv6 into the TUN so apps do
            // not leak/hang on IPv6 outside the VPN. One /1
            // half present: add only the missing half.
            try {
                if (!sawV6Address) b.addAddress("fd00::2", 128)
                when {
                    sawV6LowHalf && !sawV6HighHalf -> {
                        b.addRoute("8000::", 1)
                        routeLog += "route 8000::/1 (added by app)"
                    }
                    sawV6HighHalf && !sawV6LowHalf -> {
                        b.addRoute("::", 1)
                        routeLog += "route ::/1 (added by app)"
                    }
                    else -> {
                        b.addRoute("::", 0)
                        routeLog += "v6 blackhole"
                    }
                }
            } catch (e: Exception) {
                // Fatal (core audit P1 F-4): no IPv6
                // blackhole = IPv6 leak outside the TUN.
                Log.w(TAG, "ipv6 blackhole failed", e)
                return -1
            }
        }
        // Pushed DNS validated (v0.7.11): sinkhole/private
        // entries dropped; none surviving = fallback, never
        // a TUN with no DNS (system resolver leak).
        // Chosen service DNS first (v0.7.13): volunteer-
        // pushed DNS is labelled and only a fallback —
        // the volunteer must not silently become the
        // resolver. Pushed v6 DNS dropped when v6 is
        // blackholed (no pushed v6 default route).
        val pushedV6Route = sawV6DefaultRoute
        val volunteerDns = dnsServers.filter {
            app.wallweb.vpn.dns.ResolverRacer.isPublicIpv4(it) ||
                (pushedV6Route &&
                    app.wallweb.vpn.dns.ResolverRacer
                        .isPublicIpv6(it))
        }
        val chosenDns = fallbackDns.filter {
            app.wallweb.vpn.dns.ResolverRacer.isPublicIpv4(it)
        }
        val dns = chosenDns.ifEmpty { volunteerDns }
        if (chosenDns.isEmpty() && volunteerDns.isNotEmpty()) {
            app.wallweb.vpn.DiagLog.log(
                "openvpn volunteer DNS in use",
                "dns=$volunteerDns (chosen service unavailable)",
            )
        }
        app.wallweb.vpn.DiagLog.log(
            "openvpn tun",
            routeLog.joinToString(" ") + " dns=$dns" +
                // Proof-routing evidence (v0.7.45: GB
                // CONNECTED, proof exit IR): record
                // whether this TUN is probe-only (own
                // package allowed, proof must ride it)
                // or full, so the next phone log shows
                // which shape the proof ran against.
                " probeOnly=$probeOnly" +
                " pkg=${service.packageName}",
        )
        var dnsAdded = 0
        for (server in dns) {
            try {
                b.addDnsServer(server)
                dnsAdded++
            } catch (e: Exception) {
                Log.w(TAG, "addDnsServer $server failed", e)
            }
        }
        if (dnsAdded == 0) {
            // Fatal (core audit P1 F-4): a TUN with no DNS
            // server leaves the system resolver path
            // undefined (leak), not "connected".
            Log.w(TAG, "no DNS server could be added")
            return -1
        }
        val pfd: ParcelFileDescriptor = try {
            b.establish() ?: return -1
        } catch (e: Exception) {
            Log.w(TAG, "establish failed", e)
            return -1
        }
        builder = null
        val fd = pfd.detachFd() // native core owns and closes it
        if (!transportProtected && transportFd >= 0) {
            // Placeholder deactivated by establish():
            // mark the transport socket now, before the
            // core sends data-plane packets through it.
            val reprotected = try {
                service.protect(transportFd)
            } catch (_: Throwable) {
                false
            }
            transportProtected = reprotected
            app.wallweb.vpn.DiagLog.log(
                "openvpn transport re-protect",
                "ok=$reprotected probeOnly=$probeOnly",
            )
        }
        try { onTunUp() } catch (_: Throwable) {}
        return fd
    }

    override fun tunTeardown(disconnect: Boolean) {
        builder = null
        try { onTunDown() } catch (_: Throwable) {}
    }

    override fun socketProtect(fd: Int): Boolean {
        // A stale core must not start a fresh transport
        // socket outside the TUN after stop(): refusing
        // protect aborts that reconnect attempt instead
        // of letting it resurrect the session.
        if (!isCurrent()) return false
        val ok = service.protect(fd)
        transportFd = fd
        transportProtected = ok
        if (!ok) {
            // Unmarked transport (placeholder excludes
            // our package): tunEstablish re-protects
            // after the handover. Returning true here
            // keeps the handshake alive — the socket
            // bypasses the placeholder by exclusion, and
            // refusing would abort every attempt while
            // the kill switch is armed.
            app.wallweb.vpn.DiagLog.log(
                "openvpn protect false at dial, " +
                    "re-protect after TUN",
                "probeOnly=$probeOnly",
            )
            return true
        }
        return true
    }

    private companion object {
        const val TAG = "WallWebOvpn"
    }
}
