package app.wallweb.vpn.psiphon

/**
 * Psiphon route — ready behind a flag, BLOCKED on permission
 * (Farham order 2026-12-12: «سایفون رو هم حتما اضافه کن»).
 *
 * Verified 2026-12-12: psiphon-tunnel-core is GPL-3.0 (combinable
 * with WallWeb's AGPL-3.0), but Psiphon's Terms allow connecting to
 * the Psiphon network only with clients published by Psiphon;
 * third-party/sponsored use requires an issued sponsor config
 * (PropagationChannelId + SponsorId + matched embedded server
 * entries + remote server list URLs/keys) from sponsor@psiphon.ca.
 * There is no legitimate public/test config; placeholder IDs copied
 * from other clients would violate the Terms and can be blocked.
 *
 * Integration plan once approved (drop-in):
 * 1. Add official AAR ca.psiphon:psiphontunnel (arm64 abiFilter).
 * 2. Implement HostService with the issued config (build-time
 *    injection, never committed), startTunneling/stop, notices.
 * 3. TUN -> Tun2Socks -> Psiphon local SOCKS port; protect its
 *    sockets; TCP-only (DNS via DoH/TCP, explicit UDP policy).
 * 4. Location picker -> EgressRegion; show connected region.
 *
 * Draft sponsor email: docs/psiphon-sponsor-email-draft.md
 * (DO NOT SEND without Farham's explicit approval).
 */
object PsiphonRoute {

    /** Issued sponsor config goes here at build time once approved. */
    const val PROPAGATION_CHANNEL_ID = ""
    const val SPONSOR_ID = ""

    val isConfigured: Boolean
        get() = PROPAGATION_CHANNEL_ID.isNotEmpty() &&
            SPONSOR_ID.isNotEmpty()
}
