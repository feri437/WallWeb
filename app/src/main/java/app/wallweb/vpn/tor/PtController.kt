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

    /** Transports this build knows how to run for Tor bridges. */
    val bridgeTransports = listOf(
        IPtProxy.Webtunnel, IPtProxy.Obfs4, IPtProxy.Snowflake, IPtProxy.Dnstt,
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
    fun start(context: Context, transport: String, snowflakeLine: String? = null): Int {
        val ctrl = ensure(context) ?: return 0
        return try {
            if (transport == IPtProxy.Snowflake && snowflakeLine != null) {
                val params = parseBridgeParams(snowflakeLine)
                ctrl.snowflakeIceServers = params["ice"] ?: ""
                ctrl.snowflakeBrokerUrl = params["url"] ?: ""
                val fronts = listOfNotNull(params["front"], params["fronts"])
                    .joinToString(",")
                ctrl.snowflakeFrontDomains = fronts
                ctrl.snowflakeAmpCacheUrl = ""
                ctrl.snowflakeSqsUrl = ""
                ctrl.snowflakeSqsCreds = ""
            }
            ctrl.start(transport, null)
            val port = ctrl.port(transport).toInt()
            DiagLog.log("pt started", "transport=$transport port=$port")
            port
        } catch (t: Throwable) {
            Log.e(TAG, "PT start failed: $transport", t)
            DiagLog.log("pt start failed", "transport=$transport error=$t")
            0
        }
    }

    fun port(context: Context, transport: String): Int = try {
        ensure(context)?.port(transport)?.toInt() ?: 0
    } catch (_: Throwable) {
        0
    }

    fun stop(context: Context, transport: String) {
        try {
            ensure(context)?.stop(transport)
        } catch (_: Throwable) {
        }
    }

    /** key=value params from a bridge line (values may contain '=' in URLs). */
    fun parseBridgeParams(line: String): Map<String, String> =
        line.split(" ").mapNotNull { token ->
            val eq = token.indexOf('=')
            if (eq <= 0) null else token.substring(0, eq) to token.substring(eq + 1)
        }.toMap()
}
