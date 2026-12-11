package app.wallweb.vpn.openvpn

import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.system.OsConstants
import android.util.Log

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

    private var handle: Long = nativeCreate(host)

    val isCreated: Boolean get() = handle != 0L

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
    ): String? {
        check(handle != 0L) { "nativeCreate failed" }
        return nativeConnect(handle, prepareConfig(configText), username, password, connTimeoutSec)
    }

    fun stop() {
        if (handle != 0L) nativeStop(handle)
    }

    fun reconnect(seconds: Int = 0) {
        if (handle != 0L) nativeReconnect(handle, seconds)
    }

    data class Stats(
        val tunBytesIn: Long,
        val tunBytesOut: Long,
        val transportBytesIn: Long,
        val transportBytesOut: Long,
        /** ms since last packet received (approx), -1 if undefined. */
        val lastPacketMsAgo: Long,
    )

    fun stats(): Stats {
        if (handle == 0L) return Stats(0, 0, 0, 0, -1)
        val v = nativeStats(handle)
        return Stats(v[0], v[1], v[2], v[3], v[4])
    }

    /** Only after connect() has returned. */
    fun destroy() {
        if (handle != 0L) {
            nativeDestroy(handle)
            handle = 0L
        }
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
        fun prepareConfig(configText: String): String {
            // Normalize (field log v0.3.5: TCP servers AUTH_FAILED in
            // ~2 s): drop every commented/active auth-user-pass line
            // wherever it sits, then insert exactly one active
            // directive BEFORE the inline <ca>/<cert>/<key> blocks, so
            // no parser position quirk can make the profile autologin
            // and skip sending vpn/vpn. CRLF from the feed -> LF.
            val lines = configText.replace("\r\n", "\n").lines()
                .filterNot {
                    it.trim().trimStart('#', ';', ' ')
                        .startsWith("auth-user-pass")
                }
            val insertAt = lines.indexOfFirst {
                it.trim().startsWith("<ca>") || it.trim().startsWith("<cert>")
            }.let { if (it < 0) lines.size else it }
            val out = lines.toMutableList()
            out.add(insertAt, "auth-user-pass")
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
    private val onEvent: (name: String, info: String, error: Boolean, fatal: Boolean) -> Unit,
    private val onLog: (String) -> Unit = { Log.i(TAG, it.trim()) },
) : OpenVpnEngine.Host {

    private var builder: VpnService.Builder? = null
    private var dnsServers: List<String> = emptyList()
    private var sawAddress = false

    override fun onEvent(name: String, info: String, error: Boolean, fatal: Boolean) =
        onEvent.invoke(name, info, error, fatal)

    override fun onLog(text: String) = onLog.invoke(text)

    override fun tunNew(): Boolean {
        builder = service.Builder()
            .setSession("WallWeb")
            .setBlocking(true)
        dnsServers = emptyList()
        sawAddress = false
        // No addDisallowedApplication here: protect() guards the transport
        // socket, and the app must be able to probe through the tunnel
        // (see class doc).
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            builder?.setMetered(false)
        }
        return true
    }

    override fun tunSetRemoteAddress(address: String, ipv6: Boolean): Boolean = true

    override fun tunAddAddress(
        address: String, prefixLength: Int, gateway: String, ipv6: Boolean,
    ): Boolean = try {
        builder?.addAddress(address, prefixLength)
        sawAddress = true
        true
    } catch (e: Exception) {
        Log.w(TAG, "addAddress $address/$prefixLength failed", e)
        false
    }

    override fun tunRerouteGw(ipv4: Boolean, ipv6: Boolean): Boolean = try {
        if (ipv4) builder?.addRoute("0.0.0.0", 0)
        if (ipv6) builder?.addRoute("::", 0)
        true
    } catch (e: Exception) {
        Log.w(TAG, "rerouteGw failed", e)
        false
    }

    override fun tunAddRoute(address: String, prefixLength: Int, ipv6: Boolean): Boolean =
        try {
            builder?.addRoute(address, prefixLength)
            true
        } catch (e: Exception) {
            Log.w(TAG, "addRoute $address/$prefixLength failed", e)
            false
        }

    override fun tunExcludeRoute(address: String, prefixLength: Int, ipv6: Boolean): Boolean {
        // Builder.excludeRoute exists on API 33+. Below that the core's
        // route emulation (enableRouteEmulation=true in native glue)
        // already turned exclusions into complementary addRoute calls,
        // so accepting here is correct.
        if (Build.VERSION.SDK_INT >= 33) {
            return try {
                builder?.excludeRoute(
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
        if (mtu > 0) builder?.setMtu(mtu)
        true
    } catch (e: Exception) {
        false
    }

    override fun tunSetSessionName(name: String): Boolean {
        builder?.setSession(name)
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
        val b = builder ?: return -1
        if (!sawAddress) return -1
        val dns = dnsServers.ifEmpty { fallbackDns }
        for (server in dns) {
            try {
                b.addDnsServer(server)
            } catch (e: Exception) {
                Log.w(TAG, "addDnsServer $server failed", e)
            }
        }
        val pfd: ParcelFileDescriptor = try {
            b.establish() ?: return -1
        } catch (e: Exception) {
            Log.w(TAG, "establish failed", e)
            return -1
        }
        builder = null
        return pfd.detachFd() // native core owns and closes it
    }

    override fun tunTeardown(disconnect: Boolean) {
        builder = null
    }

    override fun socketProtect(fd: Int): Boolean = service.protect(fd)

    private companion object {
        const val TAG = "WallWebOvpn"
    }
}
