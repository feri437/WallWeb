package app.wallweb.vpn.byedpi

/**
 * Per-service profiles (Nova idea, original code):
 * one strategy/route for everything is wrong —
 * YouTube, Telegram, Discord and Cloudflare-fronted
 * resources are filtered differently. Each profile
 * has its own probe target, preferred ByeDPI niches,
 * and route advice. Cloudflare-fronted traffic is
 * never fragmented (operators throttle the whole CF
 * network and fragmentation breaks it): it belongs
 * in the tunnel, so a CF probe failure never fails
 * an otherwise working ByeDPI strategy.
 */
object ServiceProfiles {

    enum class Profile(
        val probeUrl: String?,
        val preferredNiches: List<String>,
        /** True when ByeDPI must not carry this service. */
        val tunnelOnly: Boolean,
    ) {
        YOUTUBE(
            "https://www.youtube.com/generate_204",
            listOf("tlsrec", "split", "disorder"),
            tunnelOnly = false,
        ),
        TELEGRAM(
            "https://web.telegram.org/",
            listOf("split", "oob", "disoob"),
            tunnelOnly = false,
        ),
        // Voice is high-port UDP: a TCP desync proxy
        // cannot carry it; honest tunnel-only.
        DISCORD(
            "https://discord.com/api/v9/gateway",
            emptyList(),
            tunnelOnly = true,
        ),
        CLOUDFLARE(
            "https://www.cloudflare.com/cdn-cgi/trace",
            emptyList(),
            tunnelOnly = true,
        ),
        GENERAL(
            "https://www.google.com/generate_204",
            listOf("split", "disorder"),
            tunnelOnly = false,
        ),
    }

    /** Profiles a ByeDPI strategy is actually judged on. */
    val judgedProfiles: List<Profile> =
        Profile.entries.filter { !it.tunnelOnly }

    private val suffixes: List<Pair<String, Profile>> = listOf(
        "youtube.com" to Profile.YOUTUBE,
        "youtu.be" to Profile.YOUTUBE,
        "googlevideo.com" to Profile.YOUTUBE,
        "ytimg.com" to Profile.YOUTUBE,
        "telegram.org" to Profile.TELEGRAM,
        "t.me" to Profile.TELEGRAM,
        "discord.com" to Profile.DISCORD,
        "discord.gg" to Profile.DISCORD,
        "discord.media" to Profile.DISCORD,
        "discordapp.com" to Profile.DISCORD,
        "cloudflare.com" to Profile.CLOUDFLARE,
        "workers.dev" to Profile.CLOUDFLARE,
        "pages.dev" to Profile.CLOUDFLARE,
        "cfargotunnel.com" to Profile.CLOUDFLARE,
        "trycloudflare.com" to Profile.CLOUDFLARE,
    )

    /** Classify a destination host into its profile. */
    fun classify(host: String): Profile {
        val h = host.trim().lowercase()
            .removeSuffix(".")
        if (h.isEmpty()) return Profile.GENERAL
        for ((suffix, profile) in suffixes) {
            if (h == suffix || h.endsWith(".$suffix")) {
                return profile
            }
        }
        return Profile.GENERAL
    }

    /**
     * Preferred niches for ordering a search: the union
     * of judged profiles, YouTube first (hardest filter
     * in Iran), deduplicated.
     */
    fun searchNiches(): List<String> =
        judgedProfiles.flatMap { it.preferredNiches }
            .distinct()

    /**
     * A strategy passes when the FILTERED services it
     * exists for — YouTube and Telegram — both pass.
     * GENERAL (google generate_204) is recorded but
     * does not veto (v0.7.45: 12 strategies, none
     * passed): google is reachable direct on most
     * Iranian networks, and a desync group that breaks
     * its first connection is exactly what ciadpi's
     * auto cache repairs on the second connection to
     * that IP in live traffic — the one-shot probe
     * never sees that repair, so requiring google
     * first-shot rejected strategies that unblock the
     * actually-filtered services. Tunnel-only results
     * (Cloudflare, Discord) likewise never block.
     */
    fun strategyPasses(
        results: Map<Profile, Boolean>,
    ): Boolean = results[Profile.YOUTUBE] == true &&
        results[Profile.TELEGRAM] == true
}
