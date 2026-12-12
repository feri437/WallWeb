package app.wallweb.vpn.vpngate

import java.security.cert.X509Certificate
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager

/**
 * VPN Gate volunteer certificate policy (v0.7.31).
 *
 * Volunteers normally present the shared Let's Encrypt cert
 * for *.opengw.net. When the chain validates against the
 * system trust store AND the SAN matches opengw.net, that
 * is real authentication — accept it and (re)pin. Only when
 * that fails (self-signed volunteer) do we fall back to
 * TOFU pinning, and pins carry a timestamp: after 90 days
 * a changed cert may re-pin (LE rotation), before that a
 * change fails the server. Previously every cert was
 * trust-all + permanent TOFU, so a first-connect MITM relay
 * was undetectable and then pinned forever.
 */
object VpnGateCert {

    const val PIN_TTL_MS = 90L * 24 * 3600 * 1000

    enum class Decision { ACCEPT, ACCEPT_REPIN, REJECT_CHANGED }

    /** True when [chain] is system-trusted and the leaf SAN
     *  covers opengw.net / *.opengw.net. */
    fun chainValidOpengw(
        chain: Array<out X509Certificate>?,
    ): Boolean {
        if (chain.isNullOrEmpty()) return false
        val leaf = chain[0]
        val sans = try {
            leaf.subjectAlternativeNames
                ?.filter { it.size >= 2 && it[0] == 2 }
                ?.map { it[1].toString().lowercase() }
                ?: emptyList()
        } catch (_: Throwable) {
            emptyList()
        }
        if (sans.none {
                it == "opengw.net" || it == "*.opengw.net"
            }
        ) {
            return false
        }
        return try {
            val tmf = TrustManagerFactory.getInstance(
                TrustManagerFactory.getDefaultAlgorithm(),
            )
            tmf.init(null as java.security.KeyStore?)
            val tm = tmf.trustManagers
                .filterIsInstance<X509TrustManager>()
                .firstOrNull() ?: return false
            @Suppress("UNCHECKED_CAST")
            tm.checkServerTrusted(
                chain as Array<X509Certificate>, "RSA",
            )
            true
        } catch (_: Throwable) {
            false
        }
    }

    /**
     * Decide for [fingerprint] against stored pin value
     * "fp|pinnedAtMs" (legacy plain "fp" has no timestamp
     * and is treated as fresh — upgraded on next pin).
     */
    fun decide(
        storedPin: String?,
        fingerprint: String,
        chainValid: Boolean,
        nowMs: Long = System.currentTimeMillis(),
    ): Decision {
        if (chainValid) return Decision.ACCEPT_REPIN
        if (storedPin.isNullOrEmpty()) {
            return Decision.ACCEPT_REPIN
        }
        val fp = storedPin.substringBefore('|')
        if (fp == fingerprint) return Decision.ACCEPT
        val pinnedAt = storedPin.substringAfter('|', "")
            .toLongOrNull()
        return if (pinnedAt != null &&
            nowMs - pinnedAt > PIN_TTL_MS
        ) {
            Decision.ACCEPT_REPIN
        } else {
            Decision.REJECT_CHANGED
        }
    }
}
