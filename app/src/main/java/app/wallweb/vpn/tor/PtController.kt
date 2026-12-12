package app.wallweb.vpn.tor

import IPtProxy.Controller
import IPtProxy.IPtProxy
import IPtProxy.OnTransportEvents
import android.content.Context
import android.util.Log
import app.wallweb.vpn.DiagLog
import java.io.File

/**
 * Singleton holder for the IPtProxy pluggable-transport controller
 * (Lyrebird webtunnel/obfs4/meek_lite + Snowflake + DNSTT in one gomobile
 * AAR, com.netzarchitekten:IPtProxy:5.10.0 — the pairing Orbot ships).
 * One controller per process; state in filesDir/pt_state. Bridge lines are
 * never logged (unsafeLogging=false).
 */
object PtController {

    private const val TAG = "PtController"

    @Volatile
    private var controller: Controller? = null

    @Volatile
    private var loadFailed = false

    // Per-transport start token (v0.7.8): transports are
    // stopped by NAME, so an async teardown of an old
    // session could stop a newer session's same-name
    // transport (Tor obfs4 vs Moat dnstt, or Tor vs Tor).
    // Every start mints a token; stopIfCurrent only stops
    // when the caller's token is still the active one.
    // Check+stop and start+token-assign are atomic under
    // this lock.
    private val tokenLock = Any()
    private val activeTokens = mutableMapOf<String, Long>()
    private var nextToken = 0L

    /** Transports this build knows how to run for Tor bridges,
     *  in ACTIONABLE rank-4 preference order. */
    val bridgeTransports = listOf(
        IPtProxy.Webtunnel, IPtProxy.Obfs4, IPtProxy.Snowflake,
        IPtProxy.MeekLite, IPtProxy.Dnstt,
    )

    private fun ensure(context: Context): Controller? {
        controller?.let { return it }
        if (loadFailed) return null
        synchronized(this) {
            controller?.let { return it }
            return try {
                val stateDir = File(context.filesDir, "pt_state")
                stateDir.mkdirs()
                Controller(
                    stateDir.absolutePath,
                    /* enableLogging = */ true,
                    /* unsafeLogging = */ false,
                    "INFO",
                    object : OnTransportEvents {
                        override fun connected(name: String?) {
                            Log.i(TAG, "PT connected: $name")
                        }

                        override fun error(name: String?, error: Exception?) {
                            Log.w(TAG, "PT error: $name $error")
                            DiagLog.log("pt error", "transport=$name error=$error")
                        }

                        override fun stopped(name: String?, error: Exception?) {
                            Log.i(TAG, "PT stopped: $name $error")
                        }
                    },
                ).also { controller = it }
            } catch (t: Throwable) {
                // UnsatisfiedLinkError (no libgojni for this ABI) etc.
                loadFailed = true
                Log.e(TAG, "IPtProxy controller failed to load", t)
                DiagLog.log("pt controller load failed", t.toString())
                null
            }
        }
    }

    /** True when the PT core loads on this device/ABI. */
    fun available(context: Context): Boolean = ensure(context) != null

    /**
     * Start [transport] (an IPtProxy name). For Snowflake, [snowflakeLine]
     * is the fetched bridge line whose url=/front=/ice= params configure
     * the broker before start. Returns the local SOCKS5 port, or 0.
     * Blocking-ish (binds a listener) — call on IO dispatcher.
     */
    fun start(context: Context, transport: String, snowflakeLine: String? = null): Int =
        startWithToken(context, transport, snowflakeLine).first

    /** Start and return (port, token); token 0 = failed. */
    fun startWithToken(
        context: Context,
        transport: String,
        snowflakeLine: String? = null,
    ): Pair<Int, Long> {
        val ctrl = ensure(context) ?: return 0 to 0L
        // Failure cleanup INSIDE tokenLock (v0.7.9): a
        // transport that started but reported port<=0, or
        // threw after start, was left running with token 0
        // — nobody could ever stopIfCurrent it. Stopping in
        // a catch outside the lock could instead kill a
        // newer session's same-name transport.
        // But only clean up when NO token was active before
        // this call (v0.7.10): if a pre-existing transport
        // was already running (its token captured here,
        // inside the lock), a failed re-start must not stop
        // it or drop its token — that session still owns it
        // and its stopIfCurrent must keep working.
        return synchronized(tokenLock) {
            val priorToken = activeTokens[transport]
            try {
            if (transport == IPtProxy.Snowflake && snowflakeLine != null) {
                val params = parseBridgeParams(snowflakeLine)
                // Only override what the line actually carries
                // (PART C audit): blanking url/front/ice when a
                // builtin line omits them destroyed IPtProxy's
                // working defaults and broke Snowflake.
                params["ice"]?.let { ctrl.snowflakeIceServers = it }
                params["url"]?.let { ctrl.snowflakeBrokerUrl = it }
                val fronts = listOfNotNull(params["front"], params["fronts"])
                    .joinToString(",")
                if (fronts.isNotEmpty()) {
                    ctrl.snowflakeFrontDomains = fronts
                }
                // Do NOT blank AMP-cache / SQS rendezvous
                // (v0.7.45 snowflake cert/timeout): those
                // are IPtProxy's fallback broker channels
                // when the fronted broker URL fails TLS
                // (stale/blocked front domain). Blanking
                // them — as this code did, right below the
                // comment warning against exactly that for
                // url/front/ice — left snowflake with one
                // rendezvous path and no fallback. Only
                // override when the bridge line carries
                // its own values.
                (params["ampcache"] ?: params["ampCacheUrl"])
                    ?.let { ctrl.snowflakeAmpCacheUrl = it }
                (params["sqsqueue"] ?: params["sqsUrl"])
                    ?.let { ctrl.snowflakeSqsUrl = it }
                (params["sqscreds"] ?: params["sqsCreds"])
                    ?.let { ctrl.snowflakeSqsCreds = it }
            }
            ctrl.start(transport, null)
            val port = ctrl.port(transport).toInt()
            DiagLog.log("pt started", "transport=$transport port=$port")
            if (port <= 0) {
                if (priorToken == null) {
                    try { ctrl.stop(transport) } catch (_: Throwable) {}
                    activeTokens.remove(transport)
                }
                0 to 0L
            } else {
                val token = ++nextToken
                activeTokens[transport] = token
                port to token
            }
            } catch (t: Throwable) {
                if (priorToken == null) {
                    try { ctrl.stop(transport) } catch (_: Throwable) {}
                    activeTokens.remove(transport)
                }
                Log.e(TAG, "PT start failed: $transport", t)
                DiagLog.log("pt start failed", "transport=$transport error=$t")
                0 to 0L
            }
        }
    }

    fun port(context: Context, transport: String): Int = try {
        ensure(context)?.port(transport)?.toInt() ?: 0
    } catch (_: Throwable) {
        0
    }

    fun stop(context: Context, transport: String) {
        synchronized(tokenLock) {
            activeTokens.remove(transport)
            try {
                ensure(context)?.stop(transport)
            } catch (_: Throwable) {
            }
        }
    }

    /** Stop only if [token] is still the active start for
     *  [transport] — atomic check+stop (v0.7.8). A stale
     *  teardown whose transport was restarted by a newer
     *  session is a no-op. */
    fun stopIfCurrent(context: Context, transport: String, token: Long) {
        if (token == 0L) return
        synchronized(tokenLock) {
            if (activeTokens[transport] != token) return
            activeTokens.remove(transport)
            try {
                ensure(context)?.stop(transport)
            } catch (_: Throwable) {
            }
        }
    }

    /** key=value params from a bridge line (values may contain '=' in URLs). */
    fun parseBridgeParams(line: String): Map<String, String> =
        line.split(" ").mapNotNull { token ->
            val eq = token.indexOf('=')
            if (eq <= 0) null else token.substring(0, eq) to token.substring(eq + 1)
        }.toMap()
}
