package app.wallweb.vpn

/**
 * App configuration constants. No bundled configs/subscriptions by design:
 * routes are the free services themselves (Aether/WARP, ByeDPI, DNS).
 */
object Config {
    /** GitHub repo for update checks. Placeholder until the public repo exists. */
    const val GITHUB_REPO = "farham4371/wallweb"

    /** Local SOCKS5 port the Aether core listens on. */
    const val AETHER_SOCKS_PORT = 1819

    /** Local SOCKS5 port the ByeDPI (ciadpi) core listens on. */
    const val BYEDPI_SOCKS_PORT = 1080

    /** Local SOCKS5 port Tor listens on (pinned in TorService defaults). */
    const val TOR_SOCKS_PORT = 19050

    /** Local UDP DNS port Tor listens on (DNSPort in torrc). */
    const val TOR_DNS_PORT = 19053

    /** Local SOCKS5 port the Xray core (config section) listens on. */
    const val XRAY_SOCKS_PORT = 10808

    /** Temp SOCKS5 port for one-config real-delay tests. */
    const val XRAY_TEST_PORT = 10809
}
