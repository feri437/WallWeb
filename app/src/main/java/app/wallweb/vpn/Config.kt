package app.wallweb.vpn

/**
 * App configuration constants. No bundled configs/subscriptions by design:
 * routes are the free services themselves (Aether/WARP, ByeDPI, DNS).
 */
object Config {
    /** GitHub repo for update checks. Placeholder until the public repo exists. */
    const val GITHUB_REPO = "farham4371/wallweb"

    /** Local SOCKS5 port the Aether core will listen on (phase 2). */
    const val AETHER_SOCKS_PORT = 1819

}
