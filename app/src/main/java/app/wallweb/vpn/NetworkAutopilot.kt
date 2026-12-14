package app.wallweb.vpn

import android.content.Context
import org.json.JSONObject
import java.net.InetSocketAddress
import java.net.Socket
import java.security.MessageDigest
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

/**
 * Network Autopilot-lite (v1.0.21, Mirrly idea, clean-room):
 * a small per-network profile learned on-device — whether
 * global IPv6 actually answers, which MASQUE carrier/SNI
 * last proved here, and which config transport last proved
 * here. It only ORDERS the next connect on the same
 * network; it never gates a method, never changes the
 * MASQUE-first / ask-user / chosen-location / chain rules,
 * and calibration runs off the connect path so a healthy
 * instant connect is never delayed waiting for it.
 *
 * Privacy: the fingerprint is a SHA-256 of operator +
 * transport + the existing network key (Wi-Fi keys are
 * already an HMAC of the SSID; the raw SSID is never read
 * or stored here, and no location permission is used).
 * Nothing leaves the phone.
 */
object NetworkAutopilot {

    enum class Ipv6State { UNKNOWN, OK, BLACKHOLE, ABSENT }

    data class Profile(
        val fingerprint: String,
        val ipv6: Ipv6State = Ipv6State.UNKNOWN,
        val masqueCarrier: String? = null,
        val masqueSni: String? = null,
        val configTransport: String? = null,
        val calibratedAtMs: Long = 0L,
        val successAtMs: Long = 0L,
    ) {
        /** One diagnostics/log line; no identifiers. */
        fun statusLine(): String =
            "ipv6=${ipv6.name.lowercase()} " +
                "masque=${masqueCarrier ?: "-"} " +
                "sni=${masqueSni ?: "-"} " +
                "config=${configTransport ?: "-"}"
    }

    private const val PREFS = "wallweb_autopilot"
    private const val KEY_PROFILES = "profiles_v1"
    private const val MAX_PROFILES = 20
    private const val CALIBRATION_FRESH_MS = 6L * 60 * 60 * 1000
    private const val PREFERENCE_FRESH_MS = 7L * 24 * 60 * 60 * 1000
    private val ALLOWED_SNI = setOf("grok.com", "chatgpt.com")
    private val ALLOWED_CARRIER = setOf("h2", "h3")

    fun fingerprint(snapshot: NetworkIdentity.Snapshot): String {
        val raw = snapshot.operator.name + "|" +
            snapshot.transport + "|" + snapshot.key
        return MessageDigest.getInstance("SHA-256")
            .digest(raw.toByteArray(Charsets.UTF_8))
            .joinToString("") { "%02x".format(it) }
            .take(24)
    }

    @Synchronized
    fun profile(
        context: Context,
        snapshot: NetworkIdentity.Snapshot,
    ): Profile {
        val fp = fingerprint(snapshot)
        return readAll(context)[fp] ?: Profile(fp)
    }

    /** Cached MASQUE carrier that proved here recently. */
    fun preferredCarrier(
        context: Context,
        snapshot: NetworkIdentity.Snapshot,
        nowMs: Long = System.currentTimeMillis(),
    ): String? {
        val p = profile(context, snapshot)
        return p.masqueCarrier?.takeIf {
            it in ALLOWED_CARRIER &&
                nowMs - p.successAtMs in 0 until PREFERENCE_FRESH_MS
        }
    }

    /** Cached MASQUE SNI that proved here recently. */
    fun preferredSni(
        context: Context,
        snapshot: NetworkIdentity.Snapshot,
        nowMs: Long = System.currentTimeMillis(),
    ): String? {
        val p = profile(context, snapshot)
        return p.masqueSni?.takeIf {
            it in ALLOWED_SNI &&
                nowMs - p.successAtMs in 0 until PREFERENCE_FRESH_MS
        }
    }

    /** Config transport shape key that proved here. */
    fun preferredConfigTransport(
        context: Context,
        snapshot: NetworkIdentity.Snapshot,
        nowMs: Long = System.currentTimeMillis(),
    ): String? {
        val p = profile(context, snapshot)
        return p.configTransport?.takeIf {
            nowMs - p.successAtMs in 0 until PREFERENCE_FRESH_MS
        }
    }

    /**
     * Shape key for a config transport, e.g.
     * "reality/tcp/443". Ordering hint only.
     */
    fun configTransportKey(
        protocol: String,
        network: String,
        security: String,
        port: Int,
    ): String = listOf(
        protocol.lowercase().ifEmpty { "-" },
        network.lowercase().ifEmpty { "tcp" },
        security.lowercase().ifEmpty { "-" },
        if (port == 443) "443" else "other",
    ).joinToString("/")

    /** Remember what just proved on this network. */
    @Synchronized
    fun recordSuccess(
        context: Context,
        snapshot: NetworkIdentity.Snapshot,
        masqueCarrier: String? = null,
        masqueSni: String? = null,
        configTransport: String? = null,
        nowMs: Long = System.currentTimeMillis(),
    ) {
        if (snapshot.key in setOf("none", "unknown", "vpn")) return
        // Nothing actually learned (audit 125): a Tor /
        // volunteer win used to refresh successAtMs and
        // keep a stale carrier/SNI/transport preference
        // "fresh" for another 7 days without re-proof.
        val learnedCarrier = masqueCarrier
            ?.takeIf { it in ALLOWED_CARRIER }
        val learnedSni = masqueSni
            ?.takeIf { it in ALLOWED_SNI }
        val learnedConfig = configTransport
            ?.takeIf { it.isNotBlank() }?.take(64)
        if (learnedCarrier == null && learnedSni == null &&
            learnedConfig == null
        ) {
            return
        }
        val current = profile(context, snapshot)
        val updated = current.copy(
            masqueCarrier = learnedCarrier
                ?: current.masqueCarrier,
            masqueSni = learnedSni
                ?: current.masqueSni,
            configTransport = learnedConfig
                ?: current.configTransport,
            successAtMs = nowMs,
        )
        save(context, updated)
        DiagLog.log("autopilot learned", updated.statusLine())
    }

    /**
     * Bounded Happy-Eyeballs-style calibration. Blocking —
     * call on IO, off the connect path. A fresh cached
     * profile returns at once with no probe. IPv6 is only
     * called BLACKHOLE when IPv4 answers and IPv6 does
     * not; both failing is UNKNOWN (filtered/offline),
     * never a false verdict. Partial profile on timeout.
     */
    fun calibrate(
        context: Context,
        snapshot: NetworkIdentity.Snapshot,
        budgetMs: Long = 2_500L,
        nowMs: Long = System.currentTimeMillis(),
    ): Profile {
        val current = profile(context, snapshot)
        if (snapshot.key in setOf("none", "unknown", "vpn") ||
            !snapshot.usable
        ) {
            return current
        }
        if (current.calibratedAtMs > 0L &&
            nowMs - current.calibratedAtMs in
            0 until CALIBRATION_FRESH_MS
        ) {
            DiagLog.log(
                "autopilot profile cached",
                current.statusLine(),
            )
            return current
        }
        val ipv6 = if (!snapshot.ipv6Available) {
            Ipv6State.ABSENT
        } else {
            probeIpv6(budgetMs.coerceIn(500L, 4_000L))
        }
        val updated = current.copy(
            ipv6 = ipv6,
            calibratedAtMs = nowMs,
        )
        synchronized(this) { save(context, updated) }
        DiagLog.log("autopilot calibrated", updated.statusLine())
        return updated
    }

    private fun probeIpv6(budgetMs: Long): Ipv6State {
        // Race one IPv6 and one IPv4 TCP connect to a
        // well-known anycast resolver address on 443.
        // No DNS lookup, no payload, sockets closed at once.
        val pool = Executors.newFixedThreadPool(2)
        // Both probes start together (the old code
        // raced them in name only: v6 then v4
        // sequentially, so one calibration could block
        // for twice its budget).
        val v6Future = pool.submit<Boolean> {
            try {
                Socket().use { socket ->
                    socket.connect(
                        InetSocketAddress(
                            "2606:4700:4700::1111", 443,
                        ),
                        budgetMs.toInt(),
                    )
                }
                true
            } catch (_: Throwable) {
                false
            }
        }
        val v4Future = pool.submit<Boolean> {
            try {
                Socket().use { socket ->
                    socket.connect(
                        InetSocketAddress("1.1.1.1", 443),
                        budgetMs.toInt(),
                    )
                }
                true
            } catch (_: Throwable) {
                false
            }
        }
        fun await(
            future: java.util.concurrent.Future<Boolean>,
        ): Boolean = try {
            future.get(
                budgetMs + 250L, TimeUnit.MILLISECONDS,
            )
        } catch (_: Throwable) {
            future.cancel(true)
            false
        }
        return try {
            if (await(v6Future)) {
                Ipv6State.OK
            } else if (await(v4Future)) {
                Ipv6State.BLACKHOLE
            } else {
                Ipv6State.UNKNOWN
            }
        } finally {
            pool.shutdownNow()
        }
    }

    private fun readAll(context: Context): Map<String, Profile> {
        val raw = try {
            context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
                .getString(KEY_PROFILES, null)
        } catch (_: Throwable) {
            null
        } ?: return emptyMap()
        return try {
            val root = JSONObject(raw)
            val out = mutableMapOf<String, Profile>()
            val keys = root.keys()
            while (keys.hasNext()) {
                val fp = keys.next()
                val o = root.optJSONObject(fp) ?: continue
                out[fp] = Profile(
                    fingerprint = fp,
                    ipv6 = runCatching {
                        Ipv6State.valueOf(
                            o.optString("ipv6", "UNKNOWN"),
                        )
                    }.getOrDefault(Ipv6State.UNKNOWN),
                    masqueCarrier = o.optString("carrier")
                        .takeIf { it in ALLOWED_CARRIER },
                    masqueSni = o.optString("sni")
                        .takeIf { it in ALLOWED_SNI },
                    configTransport = o.optString("config")
                        .takeIf { it.isNotEmpty() }?.take(64),
                    calibratedAtMs = o.optLong("calibratedAtMs"),
                    successAtMs = o.optLong("successAtMs"),
                )
            }
            out
        } catch (_: Throwable) {
            emptyMap()
        }
    }

    private fun save(context: Context, profile: Profile) {
        try {
            val all = readAll(context).toMutableMap()
            all[profile.fingerprint] = profile
            // Bounded store: newest 20 networks only.
            val kept = all.values.sortedByDescending {
                maxOf(it.calibratedAtMs, it.successAtMs)
            }.take(MAX_PROFILES)
            val root = JSONObject()
            for (p in kept) {
                root.put(
                    p.fingerprint,
                    JSONObject()
                        .put("ipv6", p.ipv6.name)
                        .put("carrier", p.masqueCarrier ?: "")
                        .put("sni", p.masqueSni ?: "")
                        .put("config", p.configTransport ?: "")
                        .put("calibratedAtMs", p.calibratedAtMs)
                        .put("successAtMs", p.successAtMs),
                )
            }
            context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
                .edit().putString(KEY_PROFILES, root.toString())
                .apply()
        } catch (_: Throwable) {
            // Learning memory is best-effort; never fail a
            // connect over it.
        }
    }
}
