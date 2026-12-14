package app.wallweb.vpn

import java.util.Locale

/**
 * Excluded exit countries (Farham): Russia and China
 * exits/configs are filtered everywhere — config
 * catalog + sources, VPN Gate / VPNBook feeds, country
 * pins/pickers, Tor exit selection and Aether
 * --exit-loc. One policy object so no surface can
 * re-offer an RU/CN exit another surface filtered.
 *
 * This is an exit-country rule only: it never touches
 * routing/DNS for RU/CN destinations, and a config
 * whose verified exit is elsewhere stays usable even
 * if its name flag says RU/CN (the flag is a hint,
 * the IP country is the exit).
 */
object ExitPolicy {

    val excluded: Set<String> = setOf("RU", "CN")

    /** Normalized ISO code, or null when not a code.
     *  UK is the reserved alias feeds/pickers spell;
     *  the ISO/GeoIP code every proof reports is GB,
     *  so a UK pin could never match its own exit. */
    fun normalize(code: String?): String? =
        code?.trim()?.uppercase()
            ?.takeIf { it.matches(Regex("[A-Z]{2}")) }
            ?.let { if (it == "UK") "GB" else it }

    fun isExcluded(code: String?): Boolean =
        normalize(code) in excluded

    /**
     * Aether --exit-loc for nearest WARP (IR exit is
     * fine there, RU/CN never): core blocklist syntax
     * "!RU,CN" = refuse those exits, reconnect to
     * another gateway (research-aether.md).
     */
    const val AETHER_NEAREST_EXIT_LOC: String = "!RU,CN"

    /**
     * Aether --exit-loc for foreign-exit routes:
     * every ISO country except IR/RU/CN, as an
     * allowlist. The blocklist form "!IR,RU,CN"
     * cannot be used here: the service proof reads a
     * comma exit-loc as an allowlist, so a blocklist
     * would reject every real foreign exit. The
     * allowlist form keeps core + proof in agreement
     * with the same meaning (any exit but IR/RU/CN).
     */
    val aetherForeignExitLoc: String by lazy {
        Locale.getISOCountries()
            .filter { it != "IR" && it !in excluded }
            .joinToString(",")
    }

    /** Tor ExcludeExitNodes value (GeoIP codes). */
    const val TOR_EXCLUDE_EXIT_NODES: String =
        "{ru},{cn}"
}
