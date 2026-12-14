package app.wallweb.vpn

import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.wifi.WifiInfo
import android.os.BatteryManager
import android.os.Build
import android.os.PowerManager
import android.telephony.SubscriptionManager
import android.telephony.TelephonyManager
import java.net.Inet6Address

/**
 * Identity + health of the physical network underneath the VPN.
 *
 * SSID is used only when Android already exposes it in transportInfo.
 * WallWeb requests neither location nor ACCESS_WIFI_STATE (v0.7.61), so
 * on current Android it is normally redacted and all Wi-Fi networks share
 * the honest "wifi" key rather than guessing. Mobile
 * networks are keyed by carrier. This is only for on-device learning memory;
 * nothing leaves the phone.
 */
object NetworkIdentity {

    /**
     * Operator of the physical network underneath the
     * VPN. MODEM = Wi-Fi/Ethernet (fixed modem/router;
     * a phone hotspot also reads as MODEM — Android
     * cannot tell, and the SIM in THIS phone says
     * nothing about a hotspot's operator). OTHER =
     * a cellular carrier we do not name (other MVNO /
     * foreign SIM); UNKNOWN = no usable read.
     */
    enum class Operator {
        MCI, IRANCELL, RIGHTEL, SAMANTEL, SHATEL,
        MODEM, OTHER, UNKNOWN,
    }

    /**
     * Classify by MCCMNC first (43211 MCI, 43235
     * Irancell, 43220/43221 Rightel, 43210 SamanTel,
     * 43208/43250 Shatel Mobile), then by operator/
     * SIM name as Android reports it (EN + FA:
     * "IR-MCI", "Hamrah Aval", "MTN Irancell",
     * "RighTel", "SAMANTEL", همراه اول، ایرانسل،
     * رایتل، سامانتل، شاتل). [keyOrCarrier] may be a
     * raw carrier name or a network key
     * ("cell:<name>", "wifi[:…]", "ethernet").
     * Wi-Fi/Ethernet transport or key is MODEM even
     * when a SIM name is present.
     */
    fun classifyOperator(
        keyOrCarrier: String?,
        label: String? = null,
        operatorCode: String? = null,
        transport: String? = null,
    ): Operator {
        val key = keyOrCarrier?.trim()?.lowercase().orEmpty()
        if (transport == "wifi" || transport == "ethernet" ||
            key == "wifi" || key.startsWith("wifi:") ||
            key == "ethernet"
        ) {
            return Operator.MODEM
        }
        when (operatorCode?.trim()) {
            "43211" -> return Operator.MCI
            "43235" -> return Operator.IRANCELL
            "43220", "43221" -> return Operator.RIGHTEL
            "43210" -> return Operator.SAMANTEL
            "43208", "43250" -> return Operator.SHATEL
        }
        val name = listOfNotNull(keyOrCarrier, label)
            .joinToString(" ")
            .lowercase()
            .replace("cell:", " ")
            .replace(Regex("[-_]+"), " ")
            .replace(Regex("\\s+"), " ")
            .trim()
        if (name.isEmpty() || name == "—" ||
            key in setOf("none", "unknown", "vpn", "other")
        ) {
            return Operator.UNKNOWN
        }
        val tokens = name.split(" ").toSet()
        return when {
            // SamanTel/Shatel before the host brands:
            // MVNO names never contain them, but keep
            // the specific names first regardless.
            "samantel" in name || "saman tel" in name ||
                "سامانتل" in name || "سامان تل" in name ->
                Operator.SAMANTEL
            "shatel" in name || "شاتل" in name ->
                Operator.SHATEL
            "rightel" in name || "righ tel" in name ||
                "رایتل" in name ->
                Operator.RIGHTEL
            "irancell" in name || "ایرانسل" in name ||
                "mtn" in tokens ->
                Operator.IRANCELL
            "hamrah" in tokens || "همراه" in tokens ||
                "همراه اول" in name ||
                "mobile communication company of iran" in
                name || "mci" in tokens ->
                Operator.MCI
            key.startsWith("cell:") ||
                transport == "cellular" ->
                Operator.OTHER
            else -> Operator.OTHER
        }
    }

    /** Short display name; OTHER keeps the raw carrier. */
    fun operatorDisplayName(
        operator: Operator,
        rawCarrier: String? = null,
        persian: Boolean = false,
    ): String = when (operator) {
        Operator.MCI ->
            if (persian) "همراه اول (MCI)" else "MCI"
        Operator.IRANCELL ->
            if (persian) "ایرانسل" else "Irancell"
        Operator.RIGHTEL ->
            if (persian) "رایتل" else "Rightel"
        Operator.SAMANTEL ->
            if (persian) "سامانتل" else "SamanTel"
        Operator.SHATEL ->
            if (persian) "شاتل" else "Shatel"
        Operator.MODEM ->
            if (persian) "مودم / Wi-Fi" else "Modem / Wi-Fi"
        Operator.OTHER -> rawCarrier
            ?.trim()?.takeIf {
                it.isNotEmpty() && it != "?" && it != "—"
            } ?: if (persian) "اپراتور دیگر" else "Other operator"
        Operator.UNKNOWN ->
            if (persian) "نامشخص" else "Unknown"
    }

    data class Snapshot(
        val key: String,
        val label: String,
        val transport: String,
        val hasInternetCapability: Boolean,
        val validated: Boolean,
        val captivePortal: Boolean,
        /**
         * Chosen physical network carries a global
         * IPv6 address (not link-local/ULA): IPv6 is
         * actually available on this network, e.g.
         * for the MCI-IPv6 ByeDPI OOB prior. The
         * address itself is never stored or logged.
         */
        val ipv6Available: Boolean = false,
        /**
         * MCCMNC of the cellular network (cellular
         * transport only), for operator-aware
         * ordering. On-device only; never in the
         * key/label/log.
         */
        val operatorCode: String? = null,
    ) {
        val usable: Boolean get() = key != "none" && hasInternetCapability && !captivePortal

        /** Operator of this physical network (see [Operator]). */
        val operator: Operator
            get() = classifyOperator(
                key, label, operatorCode, transport,
            )

        /** Localized operator label for Home. */
        fun operatorDisplayName(
            persian: Boolean,
        ): String = NetworkIdentity.operatorDisplayName(
            operator,
            rawCarrier = label.takeIf {
                transport == "cellular"
            },
            persian = persian,
        )
    }

    /**
     * MASQUE SNI per operator (Patt channel field data):
     * Irancell passes chatgpt.com, MCI (Hamrah-e Aval)
     * passes grok.com. Never leave `--masque-sni auto` to
     * the core: its rotation can pick www.cloudflare.com,
     * which is cut on h2/IPv4 — a scan that would have
     * connected dies on the SNI alone. Every other
     * detected operator (Rightel, SamanTel, Shatel,
     * modem/Wi-Fi, other/unknown) starts from
     * chatgpt.com, the Irancell-proven name, instead of
     * rotating — no field data says grok.com passes
     * there, and MVNO host networks are not disclosed
     * consistently enough to borrow MCI's name.
     * Classification uses the MCCMNC when present, so
     * an MCI SIM reporting an odd name still gets
     * grok.com.
     */
    fun masqueSni(snapshot: Snapshot): String =
        masqueSniFor(snapshot.operator)

    fun masqueSniFor(operator: Operator): String =
        // SamanTel is an MVNO riding MCI's network,
        // so it gets MCI's proven grok.com first
        // (overnight audit; chatgpt.com was the
        // non-MCI default and could be cut on the
        // host network).
        if (operator == Operator.MCI ||
            operator == Operator.SAMANTEL
        ) {
            "grok.com"
        } else {
            "chatgpt.com"
        }

    /**
     * MASQUE SNI rotation list per operator (Narcic
     * 4.3.7 idea, clean-room): MCI/SamanTel try
     * grok.com first, then chatgpt.com; Irancell and
     * others the reverse. Only the two field-proven
     * names — www.cloudflare.com is never in the list
     * (Patt rule: cut on h2/IPv4). AetherProcess
     * advances the list after an unproven MASQUE
     * start on the same network; proof pins the name
     * via NetworkAutopilot learning.
     */
    fun masqueSniList(operator: Operator): List<String> =
        if (operator == Operator.MCI ||
            operator == Operator.SAMANTEL
        ) {
            listOf("grok.com", "chatgpt.com")
        } else {
            listOf("chatgpt.com", "grok.com")
        }

    /** Pure form of [masqueSni] for sim checks. */
    fun masqueSniFor(key: String, label: String): String =
        masqueSniFor(classifyOperator(key, label))

    fun snapshot(context: Context): Snapshot {
        return try {
            val cm = context.getSystemService(ConnectivityManager::class.java)
                ?: return Snapshot("none", "—", "none", false, false, false)
            // Prefer the physical network underneath any VPN: our own app is
            // excluded from the tunnel, but activeNetwork can still report
            // the VPN on some devices, which would hide Wi-Fi/mobile switches.
            val candidates = cm.allNetworks.mapNotNull { network ->
                cm.getNetworkCapabilities(network)?.let { network to it }
            }
            // Dual-SIM: the DATA subscription is the line
            // in use. The default TelephonyManager reads
            // the default (often voice/SIM1) subscription,
            // so switching data MCI -> SamanTel left the
            // operator stuck on MCI (2026-12-13).
            val dataSubId = defaultDataSubscriptionId()
            val chosen = candidates
                .filter { (_, caps) ->
                    caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) &&
                        !caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
                }
                .maxByOrNull { (_, caps) ->
                    var score = 0
                    if (caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)) score += 4
                    // Wi-Fi/Ethernet is the physical line
                    // when validated: it must beat a
                    // cellular network kept alive by
                    // "mobile data always active" (the
                    // +8 data-SIM bonus used to make
                    // Home show SamanTel on modem Wi-Fi).
                    // +20 only when VALIDATED: modem
                    // Wi-Fi with dead WAN/captive must
                    // not beat working validated mobile
                    // data (wrong operator + SNI).
                    val validatedNow = caps.hasCapability(
                        NetworkCapabilities.NET_CAPABILITY_VALIDATED,
                    )
                    if (caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) {
                        score += if (validatedNow) 20 else 2
                    }
                    if (caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)) {
                        score += if (validatedNow) 20 else 2
                    }
                    if (caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)) score += 1
                    // Both SIMs can expose a cellular
                    // network; among cellular candidates
                    // the data SIM is the line in use.
                    if (caps.hasTransport(
                            NetworkCapabilities.TRANSPORT_CELLULAR,
                        ) && dataSubId != null &&
                        cellularSubscriptionId(caps) == dataSubId
                    ) {
                        score += 8
                    }
                    score
                }
                ?: cm.activeNetwork?.let { network ->
                    cm.getNetworkCapabilities(network)?.let { network to it }
                }
                ?: return Snapshot("none", "—", "none", false, false, false)
            val caps = chosen.second
            val ipv6 = ipv6Available(cm, chosen.first)
            val internet = caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            val validated = caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)
            val captive = caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_CAPTIVE_PORTAL)
            when {
                caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> {
                    val ssid = wifiSsid(context, caps)
                    if (ssid != null) {
                        Snapshot(
                            // v0.7.23 M1: HMAC-SHA256 with a
                            // per-install random salt — a
                            // plain hash of an SSID is
                            // dictionary-reversible. SSID
                            // itself never in label/log.
                            // (Old plain-hash keys orphan
                            // learning once; acceptable.)
                            "wifi:" + ssidHmac(context, ssid),
                            "Wi-Fi", "wifi", internet, validated, captive,
                            ipv6Available = ipv6,
                        )
                    } else {
                        Snapshot(
                            "wifi", "Wi-Fi", "wifi", internet,
                            validated, captive, ipv6Available = ipv6,
                        )
                    }
                }
                caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> {
                    val tmBase = context.getSystemService(TelephonyManager::class.java)
                    // Read the subscription that owns THIS
                    // cellular network (its specifier), else
                    // the default-data subscription — never
                    // the bare default TelephonyManager,
                    // which follows SIM1/voice on dual-SIM
                    // phones and stayed on MCI after the
                    // data line moved to SamanTel.
                    val subId = cellularSubscriptionId(caps)
                        ?: dataSubId
                    val tm = if (subId != null && tmBase != null) {
                        try {
                            tmBase.createForSubscriptionId(subId)
                        } catch (_: Throwable) {
                            tmBase
                        }
                    } else {
                        tmBase
                    }
                    // SIM identity before registered-network
                    // identity: SamanTel is an MVNO riding
                    // MCI's network, so networkOperatorName/
                    // networkOperator report the HOST (MCI /
                    // 43211) while simOperatorName/
                    // simOperator report the line the user
                    // is actually on (SAMANTEL / 43210).
                    // Network values stay as fallback for
                    // blank/numeric SIM reads.
                    val simName =
                        usableCarrierName(tm?.simOperatorName)
                    val carrier = simName
                        ?: usableCarrierName(tm?.networkOperatorName)
                        ?: "?"
                    // Normalized key: field log showed the same carrier
                    // as both "SAMANTEL" and "SamanTel" across sessions,
                    // which orphaned all learning history (scores=new,
                    // h3 burned 40 s first again). Label keeps display.
                    val keyCarrier = carrier.trim().lowercase()
                        .replace(Regex("\\s+"), " ")
                    // Host MCCMNC must not override a
                    // known SIM carrier name (MVNO on a
                    // host network read as the host).
                    val operatorCode =
                        usableOperatorCode(tm?.simOperator)
                            ?: if (simName != null) {
                                null
                            } else {
                                usableOperatorCode(
                                    tm?.networkOperator,
                                )
                            }
                    Snapshot(
                        "cell:$keyCarrier", carrier, "cellular",
                        internet, validated, captive,
                        ipv6Available = ipv6,
                        operatorCode = operatorCode,
                    )
                }
                caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) ->
                    Snapshot(
                        "ethernet", "Ethernet", "ethernet", internet,
                        validated, captive, ipv6Available = ipv6,
                    )
                caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) ->
                    Snapshot("vpn", "VPN", "vpn", internet, validated, captive)
                else -> Snapshot("other", "—", "other", internet, validated, captive)
            }
        } catch (_: Throwable) {
            Snapshot("unknown", "—", "unknown", true, false, false)
        }
    }

    /** Default-data subscription id, or null when unset. */
    private fun defaultDataSubscriptionId(): Int? = try {
        SubscriptionManager.getDefaultDataSubscriptionId()
            .takeIf {
                it != SubscriptionManager.INVALID_SUBSCRIPTION_ID
            }
    } catch (_: Throwable) {
        null
    }

    /**
     * Subscription owning a cellular network, from its
     * transport specifier (API 30+); null on older
     * Android or non-cellular networks.
     */
    private fun cellularSubscriptionId(
        caps: NetworkCapabilities,
    ): Int? {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.R) {
            return null
        }
        return try {
            (caps.transportInfo as?
                android.net.TelephonyNetworkSpecifier)
                ?.subscriptionId
                ?.takeIf {
                    it !=
                        SubscriptionManager.INVALID_SUBSCRIPTION_ID
                }
        } catch (_: Throwable) {
            null
        }
    }

    /** Carrier name worth showing/classifying, else null. */
    private fun usableCarrierName(raw: String?): String? =
        raw?.trim()?.takeIf {
            it.isNotEmpty() && it != "?" && it != "—" &&
                !it.all { ch -> ch.isDigit() }
        }

    /** MCCMNC (5-6 digits) worth classifying, else null. */
    private fun usableOperatorCode(raw: String?): String? =
        raw?.trim()?.takeIf {
            it.length in 5..6 && it.all { ch -> ch.isDigit() }
        }

    /**
     * True when [network] carries a global IPv6
     * address. Link-local (fe80::/10), loopback,
     * unspecified and ULA (fc00::/7, incl. our own
     * TUN fd00::2) do not count: the MCI-IPv6
     * blacklist prior needs real carrier IPv6.
     * Only the boolean leaves this function.
     */
    private fun ipv6Available(
        cm: ConnectivityManager,
        network: android.net.Network,
    ): Boolean = try {
        cm.getLinkProperties(network)?.linkAddresses
            ?.any { link ->
                val address = link.address
                address is Inet6Address &&
                    !address.isLinkLocalAddress &&
                    !address.isLoopbackAddress &&
                    !address.isAnyLocalAddress &&
                    (address.address[0].toInt() and 0xfe) !=
                    0xfc
            } == true
    } catch (_: Throwable) {
        false
    }

    @Volatile private var saltCache: ByteArray? = null

    private fun ssidHmac(context: Context, ssid: String): String {
        val salt = saltCache ?: synchronized(this) {
            saltCache ?: run {
                val prefs = context.getSharedPreferences(
                    "wallweb_identity", Context.MODE_PRIVATE,
                )
                val stored = prefs.getString("ssid_salt", null)
                val bytes = if (stored != null) {
                    try {
                        android.util.Base64.decode(
                            stored, android.util.Base64.NO_WRAP,
                        )
                    } catch (_: Throwable) {
                        null
                    }
                } else {
                    null
                } ?: ByteArray(32).also { fresh ->
                    java.security.SecureRandom().nextBytes(fresh)
                    prefs.edit().putString(
                        "ssid_salt",
                        android.util.Base64.encodeToString(
                            fresh, android.util.Base64.NO_WRAP,
                        ),
                    ).apply()
                }
                saltCache = bytes
                bytes
            }
        }
        val mac = javax.crypto.Mac.getInstance("HmacSHA256")
        mac.init(
            javax.crypto.spec.SecretKeySpec(salt, "HmacSHA256"),
        )
        return mac.doFinal(ssid.toByteArray(Charsets.UTF_8))
            .joinToString("") { "%02x".format(it) }
            .take(16)
    }

    private fun wifiSsid(context: Context, caps: NetworkCapabilities): String? {
        // API 31+: transport info carries WifiInfo (SSID may be redacted).
        // No WifiManager fallback: that needed ACCESS_WIFI_STATE and,
        // without location permission, still returned a redacted SSID
        // on current Android. Permission minimization (v0.7.61).
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            val info = caps.transportInfo as? WifiInfo
            return cleanSsid(info?.ssid)
        }
        return null
    }

    private fun cleanSsid(raw: String?): String? {
        val ssid = raw?.trim()?.removeSurrounding("\"")?.trim().orEmpty()
        if (ssid.isEmpty() || ssid == "<unknown ssid>" || ssid == "0x") return null
        return ssid
    }

    /**
     * True when the screen is off (ACTIONABLE rank 7):
     * scans and ping batches stop, monitor ping skips —
     * nobody is watching the numbers, so do not burn
     * battery measuring them. Unknown reads as screen-on
     * (never suppress work on a guess).
     */
    fun screenOff(context: Context): Boolean = try {
        context.getSystemService(PowerManager::class.java)
            ?.isInteractive == false
    } catch (_: Throwable) {
        false
    }

    /** True when probing/monitoring should lighten up to save battery. */
    fun batteryConstrained(context: Context): Boolean {
        return try {
            val power = context.getSystemService(PowerManager::class.java)
            if (power?.isPowerSaveMode == true) return true
            val battery = context.getSystemService(BatteryManager::class.java)
            val level = battery?.getIntProperty(BatteryManager.BATTERY_PROPERTY_CAPACITY) ?: -1
            val charging = battery?.isCharging == true
            level in 0..20 && !charging
        } catch (_: Throwable) {
            false
        }
    }

    /**
     * Thermal QoS (v1.0.21, Mirrly idea): phone hot
     * (thermal status severe+, or battery >= 42 C) means
     * background probes/radar/monitor cadence back off.
     * Disconnect/death detection never uses this.
     */
    fun thermalConstrained(context: Context): Boolean {
        return try {
            val power = context.getSystemService(
                PowerManager::class.java,
            )
            val status = power?.currentThermalStatus
                ?: PowerManager.THERMAL_STATUS_NONE
            if (status >= PowerManager.THERMAL_STATUS_SEVERE) {
                return true
            }
            val sticky = context.registerReceiver(
                null,
                IntentFilter(Intent.ACTION_BATTERY_CHANGED),
            )
            val tenths = sticky?.getIntExtra(
                BatteryManager.EXTRA_TEMPERATURE, -1,
            ) ?: -1
            tenths >= 420
        } catch (_: Throwable) {
            false
        }
    }

    /** Hot or low battery: QoS backoff for probes only. */
    fun qosConstrained(context: Context): Boolean =
        batteryConstrained(context) ||
            thermalConstrained(context)

    /** 0=night, 1=morning, 2=afternoon, 3=evening — learning time bucket. */
    fun timeBucket(atMs: Long = System.currentTimeMillis()): Int {
        val hour = java.util.Calendar.getInstance().apply { timeInMillis = atMs }
            .get(java.util.Calendar.HOUR_OF_DAY)
        return when (hour) {
            in 6..11 -> 1
            in 12..17 -> 2
            in 18..23 -> 3
            else -> 0
        }
    }
}
