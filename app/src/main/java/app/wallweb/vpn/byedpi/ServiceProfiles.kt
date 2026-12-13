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
        /**
         * Probe targets in order; the profile passes
         * when ANY target answers. One target is a
         * single point of failure: every
         * *.telegram.org host shares one IPv4
         * (149.154.167.99), so that one IP being
         * blackholed failed Telegram for every
         * strategy (MCI log 2026-12-13: YouTube=true,
         * Telegram=false on all). api.telegram.org is
         * a different IPv4 (149.154.166.110) and t.me
         * a different SNI on the shared IP, so the
         * three together separate IP-block, SNI-block
         * and desync failure.
         */
        val probeUrls: List<String>,
        val preferredNiches: List<String>,
        /** True when ByeDPI must not carry this service. */
        val tunnelOnly: Boolean,
    ) {
        YOUTUBE(
            listOf(
                "https://www.youtube.com/generate_204",
                "https://www.youtube.com/",
            ),
            listOf("tlsrec", "split", "disorder"),
            tunnelOnly = false,
        ),
        TELEGRAM(
            listOf(
                "https://web.telegram.org/",
                "https://api.telegram.org/",
                "https://t.me/",
            ),
            listOf("split", "oob", "disoob"),
            tunnelOnly = false,
        ),
        // Voice is high-port UDP: a TCP desync proxy
        // cannot carry it; honest tunnel-only.
        DISCORD(
            listOf("https://discord.com/api/v9/gateway"),
            emptyList(),
            tunnelOnly = true,
        ),
        CLOUDFLARE(
            listOf(
                "https://www.cloudflare.com/cdn-cgi/trace",
            ),
            emptyList(),
            tunnelOnly = true,
        ),
        GENERAL(
            listOf("https://www.google.com/generate_204"),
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
     * Per-service verdict for one probed strategy.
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
    enum class Verdict {
        /** YouTube and Telegram both pass. */
        FULL,

        /**
         * YouTube passes, Telegram does not. Still a
         * working light mode for everything the desync
         * can reach: Telegram's IPs are IP-blocked (not
         * just SNI-filtered) on many Iranian carriers,
         * and no desync strategy can fix a blackholed
         * SYN — requiring Telegram vetoed every
         * strategy on MCI (2026-12-13 log) and discarded
         * proven YouTube unblocking. A partial winner is
         * accepted only after the search had its chance
         * to find a FULL one (or Telegram proved
         * IP-unreachable, when searching further cannot
         * change the outcome).
         */
        PARTIAL_YOUTUBE,

        /** YouTube does not pass: not a winner. */
        FAIL,
    }

    fun verdict(results: Map<Profile, Boolean>): Verdict =
        when {
            results[Profile.YOUTUBE] != true -> Verdict.FAIL
            results[Profile.TELEGRAM] == true -> Verdict.FULL
            else -> Verdict.PARTIAL_YOUTUBE
        }

    /** True only for a full YouTube+Telegram pass. */
    fun strategyPasses(
        results: Map<Profile, Boolean>,
    ): Boolean = verdict(results) == Verdict.FULL
}
