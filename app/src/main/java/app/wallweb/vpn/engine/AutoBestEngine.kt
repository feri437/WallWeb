package app.wallweb.vpn.engine

import androidx.annotation.StringRes
import app.wallweb.vpn.ExitPolicy
import app.wallweb.vpn.LocationKind
import app.wallweb.vpn.R
import app.wallweb.vpn.WarpMode

/**
 * "Auto best" engine: automatically finds the best connection method for the
 * user (best ping + speed) — Farham's explicit requirement.
 *
 * Candidates are Aether transports. Aether's own endpoint scanning (--scan)
 * runs inside each candidate; the app probes candidates on top by starting
 * the core with the candidate's args and measuring a real HTTPS request
 * through its SOCKS5 (latency + quick throughput sample).
 *
 * Policy (v0.2.2, after Farham's Outside-Iran hang):
 * - Every route has a hard per-route budget and the whole connect has an
 *   overall deadline; nothing probes silently for minutes.
 * - First success wins immediately. (v0.2.1 kept probing other routes for
 *   a better score after a success, stopped the working tunnel, then had
 *   to restart it — slow and could lose the connection entirely.)
 * - Remembered winner for this network (7-day expiry) goes first with a
 *   short budget; if it works, connect immediately.
 * - Outside Iran: nested routes (--gool, then --mim) get a bounded window;
 *   if neither produces a foreign exit, fall back to WARP nearest and say
 *   so plainly instead of hanging on "Finding the best connection…".
 * - Failover: tunnel drop or ping >800 ms for 3 samples -> next candidate.
 * - Manual Settings mode (Auto/WireGuard/MASQUE) always restricts the list.
 * - MASQUE priority (Farham, v0.7.58 log): plain MASQUE
 *   h2/h3 leads Auto/WARP ladders (IR WARP exit accepted
 *   where the method allows it, RU/CN always refused),
 *   the foreign MASQUE hunt leads Foreign, and only then
 *   config/volunteer/WG routes run. Inside MASQUE, h2/TCP
 *   leads unless h3 is proven on the network and h2 is
 *   not (QUIC dies first under filtering). Tor stays
 *   last. IPv4 is the default scan/connect family
 *   (Aether -4; TUN rejects IPv6 fast, Xray UseIPv4).
 */
enum class CandidateKind { MASQUE_H3, MASQUE_H2, WIREGUARD, AMNEZIAWG, GOOL_FOREIGN, MIM_FOREIGN, OPENVPN_VPNGATE, SSTP_VPNGATE, SOFTETHER_VPNGATE, TOR, XRAY_CONFIG, XRAY_CHAIN, OPENVPN_VPNBOOK, WG_VPNBOOK, OUTLINE_VPNBOOK, WARP_SCAN, WARP_IN_WARP }

val CandidateKind.isAether: Boolean
    get() = this == CandidateKind.MASQUE_H3 ||
        this == CandidateKind.MASQUE_H2 ||
        this == CandidateKind.WIREGUARD ||
        this == CandidateKind.GOOL_FOREIGN ||
        this == CandidateKind.MIM_FOREIGN

/**
 * SOCKS5 WARP cores on the shared port 1819 (Aether +
 * AmneziaWG): same TUN/probe/monitor/failover plumbing.
 * AmneziaWG is obfuscated WireGuard to the same WARP
 * servers — exit usually IR like WARP, a backup signature
 * when MASQUE/plain WG are blocked, not a foreign exit.
 */
val CandidateKind.isSocksWarp: Boolean
    get() = isAether || isAmneziaCore

/** Real WARP exit (warp=on proof applies). VPNBook WG
 *  rides the Amnezia core but is NOT WARP (v0.7.35). */
val CandidateKind.isWarpExit: Boolean
    get() = isSocksWarp && this != CandidateKind.WG_VPNBOOK

/**
 * Routes running in the AmneziaWG Go core on the shared
 * SOCKS port 1819 (2026-12-12 round 2): stealth WARP,
 * bounded endpoint scan, WARP-in-WARP, VPNBook
 * WireGuard. Same TUN/probe/monitor plumbing as Aether.
 */
val CandidateKind.isAmneziaCore: Boolean
    get() = this == CandidateKind.AMNEZIAWG ||
        this == CandidateKind.WARP_SCAN ||
        this == CandidateKind.WARP_IN_WARP ||
        this == CandidateKind.WG_VPNBOOK

/** Xray routes (config direct/chain + VPNBook Outline
 *  Shadowsocks keys): SOCKS on the Xray port. */
val CandidateKind.isXrayConfig: Boolean
    get() = this == CandidateKind.XRAY_CONFIG ||
        this == CandidateKind.XRAY_CHAIN ||
        this == CandidateKind.OUTLINE_VPNBOOK

/** Any VPNBook route (trust warning + explicit-only). */
val CandidateKind.isVpnBook: Boolean
    get() = this == CandidateKind.OPENVPN_VPNBOOK ||
        this == CandidateKind.WG_VPNBOOK ||
        this == CandidateKind.OUTLINE_VPNBOOK

/** Routes that own their TUN (no Tun2Socks hop). */
val CandidateKind.isRouteTun: Boolean
    get() = isOpenVpn ||
        this == CandidateKind.SSTP_VPNGATE ||
        this == CandidateKind.SOFTETHER_VPNGATE

/** OpenVPN routes that own their TUN (VPN Gate + VPNBook). */
val CandidateKind.isOpenVpn: Boolean
    get() = this == CandidateKind.OPENVPN_VPNGATE ||
        this == CandidateKind.OPENVPN_VPNBOOK

/**
 * Carrier tier for ladder ordering (ACTIONABLE rank 1):
 * 0 = TCP/443-family carrier (MASQUE h2 incl. mim/gool outer
 * hop, Xray config/chain, SSTP, SoftEther, OpenVPN with
 * TCP/443 server preference, VPNBook Outline/OpenVPN),
 * 1 = UDP carrier (MASQUE h3/QUIC, WireGuard, AmneziaWG,
 * WARP scan, WARP-in-WARP, VPNBook WireGuard, gool-classic
 * WG-in-WG — same kind as gool, hence the id check),
 * 2 = Tor (slow by design; Snowflake inside it is UDP).
 * Ladders and the learned-ranking partition sort by this
 * tier first, learned score second.
 */
val Candidate.carrierTier: Int
    get() = when {
        kind == CandidateKind.TOR -> 2
        kind == CandidateKind.MASQUE_H3 ||
            kind == CandidateKind.WIREGUARD ||
            kind == CandidateKind.AMNEZIAWG ||
            kind == CandidateKind.WARP_SCAN ||
            kind == CandidateKind.WARP_IN_WARP ||
            kind == CandidateKind.WG_VPNBOOK -> 1
        id == "gool_classic" -> 1
        else -> 0
    }

/** True for UDP-carrier routes (tier 1, see [carrierTier]). */
val Candidate.isUdpCarrier: Boolean
    get() = carrierTier == 1


data class Candidate(
    val id: String,
    val kind: CandidateKind,
    @StringRes val plainNameRes: Int,
    /** Aether CLI args for this candidate. */
    val aetherArgs: List<String>,
    /** Optional --exit-loc filter (foreign-exit location). */
    val exitLoc: String? = null,
    /** False until the route's core is embedded (OpenVPN: phase 3). */
    val available: Boolean = true,
    /** Hard budget for this route's probe (first connect incl. registration). */
    val budgetMs: Long = AutoBestPolicy.CANDIDATE_BUDGET_MS,
    /**
     * Aether endpoint scan mode. Field log 2026-12-11: balanced scan
     * (2079 candidates, target 6 successes, 120 s core deadline) on a
     * ~5 s-RTT network never finishes inside app budgets — candidates
     * were found and then killed by the app. Nearest routes use turbo
     * (first answering candidate, 45 s core deadline); foreign nested
     * routes use verified (60 s, hops kept in separate ranges, which is
     * what moves the exit out of Iran).
     */
    val scanMode: String = "turbo",
    /** True for nested foreign-exit routes (must prove a non-IR exit). */
    val foreignExit: Boolean = false,
    /**
     * Unified target-country mode: probe success counts
     * ONLY with a proven exit in exactly this country
     * (enforced centrally in probeLadder + winner
     * restart). Null = normal ladder semantics.
     */
    val targetCountry: String? = null,
)

object Candidates {
    val masqueH3 = Candidate(
        "masque_h3", CandidateKind.MASQUE_H3, R.string.method_masque_h3,
        // No --ech auto: fail-closed when its UDP ECH lookup is
        // filtered (core refuses to start). GREASE + fragment instead.
        // Aether 2.5.0: --opener auto = STUN request + QUIC v2 packet
        // ahead of the h3 handshake (Iran cuts unrecognised UDP flows
        // after a dozen packets, lets call-like ones through);
        // --masque-sni auto is a placeholder only:
        // AetherProcess.start pins the per-operator SNI
        // (Irancell/unknown chatgpt.com, MCI grok.com;
        // NetworkIdentity.masqueSni) — left as auto, the
        // core rotation can pick www.cloudflare.com,
        // cut on h2/IPv4.
        listOf(
            "--masque", "--h3", "--fragment", "--enable-ech-grease",
            "--opener", "auto", "--masque-sni", "auto",
        ),
        // Nearest exit may stay IR, never RU/CN.
        exitLoc = ExitPolicy.AETHER_NEAREST_EXIT_LOC,
        budgetMs = 45_000,
    )
    val masqueH2 = Candidate(
        "masque_h2", CandidateKind.MASQUE_H2, R.string.method_masque_h2,
        listOf("--masque", "--h2", "--fragment", "--masque-sni", "auto"),
        exitLoc = ExitPolicy.AETHER_NEAREST_EXIT_LOC,
        // 40 s, not 75 s (field log 2026-12-13): proven h2
        // connects land in ~8 s (quick-reconnect faster);
        // the old budget let a dead gateway scan burn the
        // full 75 s before h3 — which answered at 134 ms
        // on the same network — was even tried. A tunnel
        // that validates late still gets its proof grace
        // on top (TunnelProber.awaitReady), so the cut
        // only trims scan-and-hope time.
        budgetMs = 40_000,
    )
    val wireGuard = Candidate(
        "wg", CandidateKind.WIREGUARD, R.string.method_wg,
        listOf("--wg", "--fragment"),
        exitLoc = ExitPolicy.AETHER_NEAREST_EXIT_LOC,
        budgetMs = 60_000,
    )
    /**
     * AmneziaWG-over-WARP: junk-packet-obfuscated WireGuard
     * to the same Cloudflare WARP servers (own core +
     * own registered device; S1/S2/H pinned stock, only
     * Jc/Jmin/Jmax obfuscate). Backup when MASQUE/plain WG
     * signatures are blocked; exit usually IR like WARP.
     * Budget covers first-run device registration plus
     * endpoint rotation.
     */
    val amneziaWg = Candidate(
        "amneziawg", CandidateKind.AMNEZIAWG,
        R.string.method_amneziawg,
        emptyList(), budgetMs = 60_000,
    )
    // Foreign-exit routes (Farham 2026-12-11: «سرور خارجی نیاز دارم
    // ایرانی خوب وصل میشه خارجی نه»). Field evidence: QUIC/h3 scans
    // never find a gateway on SamanTel (2072 candidates, 120 s, fail)
    // while MASQUE h2/TCP connects in ~3 s and WG in ~10 s. gool/mim
    // default to an h3 outer hop — that was the foreign-exit failure.
    // Both now run their outer hop over h2/TCP with ClientHello
    // fragmentation, the exact carrier proven on his network.
    val mimForeign = Candidate(
        "mim", CandidateKind.MIM_FOREIGN, R.string.method_mim,
        listOf("--mim", "--h2", "--fragment", "--masque-sni", "auto"),
        exitLoc = ExitPolicy.aetherForeignExitLoc,
        budgetMs = 60_000, foreignExit = true, scanMode = "verified",
    )
    val goolForeign = Candidate(
        "gool", CandidateKind.GOOL_FOREIGN, R.string.method_gool,
        // Aether 2.5.0: gool's WireGuard hop is dialled through a
        // public NAT64 (NL/GB/FI/US), so the exit lands in the
        // NAT64's country. --nat64 auto (explicit) keeps the
        // answer-probe + direct-dial fallback; naming countries
        // would drop that fallback, so do not pin a list here.
        listOf(
            "--gool", "--h2", "--fragment", "--masque-sni", "auto",
            "--nat64", "auto",
        ), exitLoc = ExitPolicy.aetherForeignExitLoc,
        budgetMs = 60_000, foreignExit = true, scanMode = "verified",
    )
    /**
     * Plain MASQUE h2 with a foreign-exit allowlist: the core checks
     * the finished tunnel's exit country before serving SOCKS and
     * reconnects to another gateway when the exit is not wanted, so
     * this hunts for a gateway whose WARP exit is already foreign —
     * no nesting, full speed when it lands.
     */
    val masqueForeign = Candidate(
        "masque_foreign", CandidateKind.MASQUE_H2, R.string.method_masque_foreign,
        listOf("--masque", "--h2", "--fragment", "--masque-sni", "auto"),
        exitLoc = "DE,NL,GB,FR,SE,FI,PL,CZ,AT,CH,BE,DK,NO,IE,ES,IT,PT,GR,HU,RO,BG,HR,SK,SI,EE,LV,LT,LU,IS,CA,US,JP,KR,SG,AU",
        budgetMs = 75_000, foreignExit = true, scanMode = "verified",
    )
    /** WireGuard-in-WireGuard nested route (WG carrier proven). */
    val goolClassicForeign = Candidate(
        "gool_classic", CandidateKind.GOOL_FOREIGN, R.string.method_gool_classic,
        listOf("--gool-classic", "--fragment"), exitLoc = ExitPolicy.aetherForeignExitLoc, budgetMs = 60_000,
        foreignExit = true, scanMode = "verified",
    )
    // NOTE: masqueForeign is a bounded gateway hunt (75 s, verified
    // scan, allowlist), not the v0.2.1 unbounded plain+exit-loc hang:
    // if no foreign-exit gateway answers, it fails and the ladder
    // moves on to gool-classic/OpenVPN/Tor.

    /**
     * VPN Gate volunteer servers via OpenVPN3 (phase 3). Probe = real
     * connect (core owns the TUN); bounded 45 s across up to 3 servers of
     * the selected country. In Auto it sits after the Aether routes and
     * is only probed when they fail (or it is the learned fastest, or
     * ask-after-test is on) — probing it always would churn the TUN and
     * add up to 45 s to every connect.
     */
    val openVpnGate = Candidate(
        "openvpn_vpngate", CandidateKind.OPENVPN_VPNGATE, R.string.method_openvpn,
        emptyList(), budgetMs = 60_000, foreignExit = true,
    )

    /**
     * MS-SSTP to the same VPN Gate volunteers (v0.4.0): genuine
     * TLS/443, no OpenVPN fingerprint — the DPI-resistant foreign
     * exit. Probe = real connect (route owns its TUN), same gating
     * as OpenVPN in Auto.
     */
    val sstpGate = Candidate(
        "sstp_vpngate", CandidateKind.SSTP_VPNGATE, R.string.method_sstp,
        emptyList(), budgetMs = 60_000, foreignExit = true,
    )

    /**
     * SoftEther SSL-VPN to the same VPN Gate volunteers: the
     * network's native protocol (TLS + Ethernet frames, DHCP
     * lease inside). Third wire shape on the same servers, after
     * OpenVPN and SSTP; same gating and proof bar.
     */
    val softEtherGate = Candidate(
        "softether_vpngate", CandidateKind.SOFTETHER_VPNGATE,
        R.string.method_softether,
        emptyList(), budgetMs = 60_000, foreignExit = true,
    )

    /**
     * Tor via bridges + pluggable transports (phase 3). Slow by design:
     * last in the Auto ladder, probed only in ask-after-test mode or when
     * every faster route failed (or it is the learned fastest). Explicit
     * Tor location gets a larger budget (bridge fetch + bootstrap).
     */
    val tor = Candidate(
        "tor", CandidateKind.TOR, R.string.method_tor,
        // Field log: webtunnel stalled at 50%, obfs4 at 45% inside a
        // 150 s budget split three ways. Explicit Tor choice deserves
        // real patience per transport; stall-abort (45 s flat) keeps
        // dead bridge sets from eating it all.
        emptyList(), budgetMs = 180_000, foreignExit = true,
    )

    /**
     * Public V2Ray config via Xray core (config section, Farham's
     * order 2026-12-12). Never in auto ladders — only when the user
     * taps a config in the «کانفیگ‌ها» tab.
     */
    val xrayConfig = Candidate(
        "xray_config", CandidateKind.XRAY_CONFIG, R.string.method_xray,
        emptyList(), budgetMs = 30_000, foreignExit = true,
    )

    /**
     * «اتصال کانفیگ» first-class method (v0.6.4): best real-ping
     * public config of the picked country (or best overall),
     * direct. Budget covers fetch/check/real-ping selection plus
     * bounded connect tries; cached catalog makes it fast.
     * Also in the Auto/Foreign AUTO-mode ladders (ACTIONABLE
     * rank 1): its TCP/443 shapes (Reality/Vision, XHTTP,
     * WS-TLS — ranked first inside the config pool) run before
     * every UDP carrier; the ladder copies carry a shorter
     * budget so a cold catalog cannot stall Auto. The public-
     * config trust notice still shows when it wins.
     */
    val configDirect = Candidate(
        "config_direct", CandidateKind.XRAY_CONFIG, R.string.method_config_direct,
        emptyList(), budgetMs = 120_000, foreignExit = true,
    )

    /**
     * «پروکسی زنجیره‌ای» first-class method (v0.6.4): Aether
     * MASQUE first hop (h2/TCP -> WireGuard -> h3/QUIC last,
     * ACTIONABLE rank 1), then the picked country's best
     * config (TCP/443 shapes first) through it via Xray
     * dialerProxy. Exit must prove the config's country.
     * Explicit chain NEVER falls back to direct (Farham):
     * a dead MASQUE hop fails the method honestly; only
     * a chain candidate inside Auto/Foreign ladders may
     * degrade to config_direct, reported as such.
     */
    val configChain = Candidate(
        "config_chain", CandidateKind.XRAY_CHAIN, R.string.method_config_chain,
        emptyList(), budgetMs = 180_000, foreignExit = true,
    )

    /**
     * VPNBook free OpenVPN servers (v0.6.4): servers + shared
     * password + profile fetched at runtime from vpnbook.com,
     * never bundled. Anonymous operator — UI carries the trust
     * warning. TCP443 -> TCP80 -> UDP53 across servers.
     * EXPLICIT-ONLY (v0.6.5 trust): removed from the Auto and
     * Foreign ladders — an anonymous operator that logs IP +
     * connection time must never win a connect the user did
     * not specifically ask for. Own card only.
     */
    val vpnBook = Candidate(
        "vpnbook", CandidateKind.OPENVPN_VPNBOOK, R.string.method_vpnbook,
        emptyList(), budgetMs = 75_000, foreignExit = true,
    )

    /**
     * VPNBook WireGuard (2026-12-12): 10 servers, 5
     * countries, UDP incl. 443. Config generation on the
     * site is check-gated with no documented API, so the
     * user generates once in the browser (7-day config)
     * and pastes it in; the app never bypasses the check.
     * Explicit VPNBook ladder only, first (fastest).
     */
    val vpnBookWg = Candidate(
        "vpnbook_wg", CandidateKind.WG_VPNBOOK,
        R.string.method_vpnbook_wg,
        emptyList(), budgetMs = 60_000, foreignExit = true,
    )

    /**
     * VPNBook Outline (Shadowsocks keys, PL/CA): keys
     * fetched from the page at runtime like the OpenVPN
     * password, run through the Xray core. Explicit
     * VPNBook ladder only, after WireGuard.
     */
    val vpnBookOutline = Candidate(
        "vpnbook_outline", CandidateKind.OUTLINE_VPNBOOK,
        R.string.method_vpnbook_outline,
        emptyList(), budgetMs = 60_000, foreignExit = true,
    )

    /**
     * Bounded WARP endpoint scan (2026-12-12): up to 24
     * endpoints handshake-ranked in the core (kilobytes,
     * seconds), best cached per network for 7 days.
     * Rescue route in the WARP ladder after AmneziaWG —
     * when the default endpoints are blocked/slow on an
     * operator, a scanned one often answers.
     */
    val warpScan = Candidate(
        "warp_scan", CandidateKind.WARP_SCAN,
        R.string.method_warp_scan,
        emptyList(), budgetMs = 60_000,
    )

    /**
     * WARP-in-WARP (2026-12-12): two WARP device
     * registrations, inner tunnel inside the outer.
     * Exit proof is real (warp=on + country shown) but a
     * foreign exit is NOT guaranteed — explicit card
     * only, never in Foreign/Auto ladders.
     */
    val warpInWarp = Candidate(
        "warp_in_warp", CandidateKind.WARP_IN_WARP,
        R.string.method_warp2,
        emptyList(), budgetMs = 90_000,
    )

    // TCP-carrier routes first, UDP carriers after, Tor last
    // (carrierTier order; see the rank-1 note at the top).
    val all: List<Candidate> =
        listOf(
            masqueH2, masqueForeign, mimForeign, goolForeign,
            configDirect, configChain, sstpGate, softEtherGate,
            openVpnGate, vpnBookOutline, vpnBook,
            wireGuard, amneziaWg, warpScan, masqueH3,
            goolClassicForeign, vpnBookWg, warpInWarp, tor,
        )

    // xrayConfig is never in a ladder (not in [all]) but a
    // remembered tab-config win still needs its localized
    // name (v0.7.3: Settings showed the raw "xray_config").
    fun byId(id: String?): Candidate? =
        all.firstOrNull { it.id == id }
            ?: xrayConfig.takeIf { it.id == id }

    /**
     * Ordered candidate list for a location + manual mode (v0.6.3,
     * Farham's methods-list order). Mode filters the Aether part
     * only; OpenVPN/SSTP/Tor stay in Auto/Foreign ladders whatever
     * the mode. WARP location is nearest-only (never OpenVPN/SSTP/
     * Tor). Foreign order: foreign WARP hunt, nested exits, then
     * volunteer servers, then Tor — with tighter ladder budgets
     * (volunteers 60 s, config 120 s, Tor 180 s in Foreign) than
     * explicit locations (90 s / 240 s / 300 s). AUTO-mode
     * Auto/Foreign ladders are TCP/443-first (carrierTier):
     * MASQUE h2 + config Reality/Vision/XHTTP/WS-TLS +
     * SSTP/SoftEther/OpenVPN-TCP443 before MASQUE h3/WireGuard/
     * AmneziaWG/scan/gool-classic, Tor last. Manual WG/MASQUE
     * modes keep their chosen carrier first (the mode is the
     * user's explicit transport choice); inside MASQUE mode h3
     * still runs after every TCP route. Explicit VPN Gate/Tor
     * copies carry
     * foreignExit=false: the user picked that route/country, so an
     * IR volunteer/exit there is their choice, while Auto/Foreign
     * copies must prove a foreign exit.
     */
    fun forSelection(location: LocationKind, mode: WarpMode): List<Candidate> {
        val ladderOpenVpn = openVpnGate.copy(budgetMs = 60_000)
        val ladderSstp = sstpGate.copy(budgetMs = 60_000)
        val ladderSoftEther = softEtherGate.copy(budgetMs = 60_000)
        val ladderConfig = configDirect.copy(budgetMs = 120_000)
        val foreignTor = tor.copy(budgetMs = 180_000)
        return when (location) {
            LocationKind.FOREIGN -> when (mode) {
                // No VPNBook here (v0.6.5): explicit-only.
                WarpMode.WIREGUARD -> listOf(
                    goolClassicForeign, ladderSstp,
                    ladderSoftEther, ladderOpenVpn, foreignTor,
                )
                WarpMode.MASQUE -> listOf(
                    masqueForeign, mimForeign, goolForeign,
                    ladderSstp, ladderSoftEther, ladderOpenVpn,
                    foreignTor,
                )
                // TCP/443 first: h2 nested exits + config +
                // TLS volunteers before gool-classic (UDP
                // WG-in-WG); Tor last.
                WarpMode.AUTO -> listOf(
                    masqueForeign, mimForeign, goolForeign,
                    ladderConfig, ladderSstp, ladderSoftEther,
                    ladderOpenVpn, goolClassicForeign, foreignTor,
                )
            }
            // Explicit route locations ignore the WARP mode setting.
            LocationKind.VPNGATE -> listOf(
                openVpnGate.copy(foreignExit = false),
                sstpGate.copy(foreignExit = false),
                softEtherGate.copy(foreignExit = false),
            )
            LocationKind.TOR -> listOf(tor.copy(foreignExit = false))
            LocationKind.WARP -> when (mode) {
                WarpMode.WIREGUARD -> listOf(
                    wireGuard, amneziaWg, warpScan,
                )
                WarpMode.MASQUE -> listOf(masqueH2, masqueH3)
                // MASQUE first (h2, then h3), WG family
                // only after both MASQUE carriers fail.
                WarpMode.AUTO -> listOf(
                    masqueH2, masqueH3, wireGuard, amneziaWg,
                    warpScan,
                )
            }
            // Explicit AmneziaWG method: single route, mode
            // setting does not filter it.
            LocationKind.AMNEZIAWG -> listOf(amneziaWg)
            // WARP-in-WARP explicit only: foreign exit is
            // possible, not guaranteed, so it never joins
            // Foreign/Auto ladders.
            LocationKind.WARP2 -> listOf(warpInWarp)
            // No VPNBook in Auto either (v0.6.5): explicit-only.
            LocationKind.AUTO -> when (mode) {
                // warpScan rescue in Auto too (v0.7.32):
                // known endpoints blocked is exactly when
                // scan is needed, before slow OpenVPN/Tor.
                WarpMode.WIREGUARD -> listOf(
                    wireGuard, amneziaWg, warpScan,
                    ladderSstp, ladderSoftEther, ladderOpenVpn,
                    tor,
                )
                // MASQUE mode: plain h2/h3 first, foreign
                // MASQUE hunt next, volunteers after.
                WarpMode.MASQUE -> listOf(
                    masqueH2, masqueH3, masqueForeign,
                    ladderSstp, ladderSoftEther, ladderOpenVpn,
                    tor,
                )
                // MASQUE priority: plain h2/h3 (nearest,
                // IR exit acceptable in Auto), foreign
                // MASQUE hunt, then config/volunteers,
                // then the WG family, Tor last.
                WarpMode.AUTO -> listOf(
                    masqueH2, masqueH3, masqueForeign,
                    ladderConfig, ladderSstp, ladderSoftEther,
                    ladderOpenVpn, wireGuard, amneziaWg,
                    warpScan, tor,
                )
            }
            // Explicit config/chain/VPNBook methods: single route,
            // country comes from the picker (Prefs), exit proof is
            // enforced in the probe itself.
            LocationKind.CHAIN -> listOf(configChain)
            LocationKind.CONFIG -> listOf(configDirect)
            // VPNBook ladder (2026-12-12): WireGuard (if a
            // config is imported for the picked country),
            // then Outline keys (PL/CA), then OpenVPN.
            // Country filtering + exit proof live in the
            // probes; a route with no server for the picked
            // country skips fast. Explicit-only throughout.
            LocationKind.VPNBOOK -> listOf(
                vpnBookWg, vpnBookOutline,
                vpnBook.copy(foreignExit = false),
            )
            LocationKind.PSIPHON -> emptyList()
        }
    }

    /**
     * Target-country ladder (Home/Protocols country
     * pick): EVERY method that can exit in [country],
     * TCP/443 carriers first, Tor last; each copy is
     * pinned to the country (Aether --exit-loc, config/
     * Gate/Tor session pins set by the service) and
     * carries targetCountry so a proven exit anywhere
     * else is a failure, never a fallback. VPNBook is
     * excluded (explicit-only trust rule: picking a
     * country is not picking that operator); ByeDPI/
     * DNS-only cannot change exit country (IR only,
     * handled by the service gate). WarpMode still
     * filters the Aether carrier family.
     */
    fun forCountry(country: String, mode: WarpMode): List<Candidate> {
        // Central ExitPolicy gate (audit code 127):
        // pickers/Prefs already filter RU/CN, but the
        // ladder builder itself must never pin an
        // excluded or malformed country if a stale /
        // restored value reaches it — empty ladder,
        // and the service fails honestly instead of
        // hunting an RU/CN exit for minutes.
        val cc = ExitPolicy.normalize(country)
            ?.takeUnless { ExitPolicy.isExcluded(it) }
            ?: return emptyList()
        fun Candidate.pinned(
            exit: String? = exitLoc,
            foreign: Boolean = cc != "IR",
            budget: Long = budgetMs,
        ) = copy(
            exitLoc = exit, foreignExit = foreign,
            budgetMs = budget, targetCountry = cc,
        )
        if (cc == "IR") {
            // Nearest-exit methods only: WARP family with
            // --exit-loc IR, VPN Gate IR volunteers, Tor
            // IR exit. Config/chain pins reject IR by
            // design (foreign-exit methods).
            val warp = when (mode) {
                WarpMode.WIREGUARD -> listOf(
                    wireGuard.pinned(cc), amneziaWg.pinned(),
                    warpScan.pinned(),
                )
                WarpMode.MASQUE -> listOf(
                    masqueH2.pinned(cc), masqueH3.pinned(cc),
                )
                WarpMode.AUTO -> listOf(
                    masqueH2.pinned(cc), masqueH3.pinned(cc),
                    wireGuard.pinned(cc), amneziaWg.pinned(),
                    warpScan.pinned(),
                )
            }
            // MASQUE/WARP first for an IR pick too; Gate
            // volunteers and Tor after.
            return warp + listOf(
                sstpGate.pinned(budget = 60_000),
                softEtherGate.pinned(budget = 60_000),
                openVpnGate.pinned(budget = 60_000),
            ) + tor.pinned(budget = 180_000)
        }
        // v1.0.2 CA loop: gool exits only in its NAT64
        // countries (NL/GB/FI/US) — hunting CA through
        // it can never succeed, yet it burned two hunt
        // slices before routes that can actually exit
        // in the picked country. Omit it elsewhere.
        // Deterministic-country routes (config, chain
        // config, Gate volunteers) also run BEFORE the
        // random-exit nested hunts (mim/gool/classic):
        // MASQUE still leads via the parallel race with
        // config, but a random foreign exit must not
        // hold a picked-country connect for minutes.
        val goolPlausible = cc in setOf("NL", "GB", "FI", "US")
        val nested = when (mode) {
            WarpMode.WIREGUARD -> emptyList()
            else -> listOfNotNull(
                mimForeign.pinned(cc),
                goolForeign.pinned(cc).takeIf { goolPlausible },
            )
        }
        val aetherUdp = when (mode) {
            WarpMode.MASQUE -> emptyList()
            else -> listOf(goolClassicForeign.pinned(cc))
        }
        val masqueLead = when (mode) {
            WarpMode.WIREGUARD -> emptyList()
            // Chosen country tests every MASQUE carrier
            // offering it (1.1): h3 pinned hunts the same
            // exit with app proof, not only h2 foreign.
            else -> listOf(
                masqueForeign.pinned(cc),
                masqueH3.pinned(cc),
            )
        }
        return masqueLead + listOf(
            configDirect.pinned(budget = 120_000),
            configChain.pinned(budget = 180_000),
            sstpGate.pinned(budget = 60_000),
            softEtherGate.pinned(budget = 60_000),
            openVpnGate.pinned(budget = 60_000),
        ) + nested + aetherUdp + tor.pinned(budget = 180_000)
    }

    /**
     * Selected protocol + optional exit country (v1.0.3):
     * choosing a location NEVER changes the protocol.
     * Auto/Foreign are themselves multi-method ladders, so
     * a country only pins their existing ladder. Every
     * explicit protocol keeps exactly its own routes, each
     * pinned to the picked exit; no other protocol is
     * tested or substituted when it cannot exit there.
     */
    fun forSelectionAndCountry(
        location: LocationKind,
        mode: WarpMode,
        country: String?,
    ): List<Candidate> {
        if (country == null) {
            return forSelection(location, mode)
        }
        // Same central gate as forCountry: an
        // explicit protocol must not be pinned to
        // RU/CN (or a malformed code) either.
        val cc = ExitPolicy.normalize(country)
            ?.takeUnless { ExitPolicy.isExcluded(it) }
            ?: return emptyList()
        if (location == LocationKind.AUTO ||
            location == LocationKind.FOREIGN
        ) {
            return forCountry(cc, mode)
        }
        return forSelection(location, mode).map { candidate ->
            candidate.copy(
                // Aether routes hunt/cache by the picked
                // exit; other cores use their session pin
                // plus the central target-country proof.
                exitLoc = if (candidate.kind.isAether ||
                    candidate.kind ==
                    CandidateKind.WARP_IN_WARP
                ) {
                    cc
                } else {
                    candidate.exitLoc
                },
                foreignExit = cc != "IR",
                targetCountry = cc,
            )
        }
    }

    /**
     * Fallback ladder if the selected location's routes all fail.
     * Outside Iran falls back to WARP nearest (same manual mode); other
     * locations already are the nearest routes, so no second ladder.
     */
    fun fallbackFor(location: LocationKind, mode: WarpMode): List<Candidate> =
        if (location == LocationKind.FOREIGN) {
            // Every foreign route (incl. OpenVPN/Tor, already in the
            // primary ladder) failed -> WARP nearest only, with the
            // plain fell-back notice. No re-probing OpenVPN/Tor.
            when (mode) {
                WarpMode.WIREGUARD -> listOf(
                    wireGuard, amneziaWg, warpScan,
                )
                WarpMode.MASQUE -> listOf(
                    masqueH2, masqueH3,
                )
                WarpMode.AUTO -> listOf(
                    masqueH2, masqueH3, wireGuard, amneziaWg,
                    warpScan,
                )
            }
        } else emptyList()
}

data class ProbeResult(
    val candidate: Candidate,
    val success: Boolean,
    /** Median in-tunnel HTTPS real delay; MAX = unmeasured. */
    val latencyMs: Long = Long.MAX_VALUE,
    val pingMeasuredAtMs: Long = 0,
    val pingSamples: Int = 0,
    val throughputKbps: Long = 0,
    val exitCountry: String? = null,
    /** Proven exit IP (trace), for IP-risk ranking. */
    val exitIp: String? = null,
    /**
     * Exit-IP risk estimate 0..100 (lower = cleaner),
     * null = unknown. Filled from the same public-signal
     * estimate the Configs tab shows; never fabricated.
     */
    val ipRiskScore: Int? = null,
    /** True when this winner came from the fallback ladder. */
    val fellBack: Boolean = false,
    /** Wall time from route start to proven tunnel (learning memory). */
    val connectDurationMs: Long = 0,
    /** Short plain reason when this route failed (results sheet). */
    @StringRes val failureReasonRes: Int? = null,
    /**
     * Core identity tokens captured while this probe's
     * generation was still current (instant-switch audit):
     * cleanup stops ONLY these exact cores. A switch that
     * already started a successor core on the same shared
     * singleton can never be killed by this result's
     * deferred cleanup — the old check-stale-then-stop()
     * raced the successor's start and killed it. Null =
     * nothing captured (stale at capture / never started);
     * teardown's own token stops own that core then.
     */
    val aetherToken: Any? = null,
    /** Core validated its tunnel (SOCKS served) even
     *  though proof/exit failed: a fresh gateway retry
     *  is worthwhile. False = scan never landed, a
     *  same-method rescan only repeats it (v1.0.2). */
    val tunnelValidated: Boolean = false,
    /** Attempt aborted at peer-pick time: the core
     *  re-picked a gateway already proved wrong-exit
     *  for this policy (negative cache). The hunt
     *  rolls a fresh gateway instead of counting the
     *  slice as a dead scan. */
    val wrongExitRepeat: Boolean = false,
    val amneziaToken: Any? = null,
    val xrayToken: Int? = null,
    val routeToken: Int? = null,
) {
    /** Lower is better: latency dominates, throughput breaks ties. */
    val score: Double
        get() = if (!success) Double.MAX_VALUE
        else latencyMs.toDouble() - (throughputKbps / 1024.0) * 10.0
}

/**
 * Picked-country ranking (Farham 2026-12-13): every
 * protocol/core that can exit there is tested, then
 * best speed/ping wins (score = real delay minus
 * throughput bonus); ipin risk only breaks ties.
 */
fun List<ProbeResult>.sortedByLocationBest():
    List<ProbeResult> = sortedWith(
    compareBy<ProbeResult> { it.score }
        .thenBy { it.ipRiskScore ?: Int.MAX_VALUE }
        .thenBy { it.connectDurationMs },
)

fun List<ProbeResult>.sortedByLocationRisk():
    List<ProbeResult> = sortedWith(
    compareBy<ProbeResult> { r ->
        r.ipRiskScore ?: Int.MAX_VALUE
    }.thenBy { r -> r.latencyMs }
        .thenByDescending { r -> r.throughputKbps }
        .thenBy { r -> r.connectDurationMs },
)

/** Per-network memory + failover policy constants. */
object AutoBestPolicy {
    /** Remembered winner expires after 7 days. */
    const val MEMORY_EXPIRY_MS: Long = 7L * 24 * 60 * 60 * 1000

    /** Failover triggers: tunnel drop, or real ping above
     *  this for 3 samples. Calibrated for median HTTPS
     *  real delay, which runs well above the old TCP RTT
     *  (156 ms TCP vs ~575 ms real on the same tunnel). */
    const val FAILOVER_PING_MS: Long = 1_200
    const val FAILOVER_SAMPLES: Int = 3

    /** A success faster than this is accepted without probing the rest. */
    const val GOOD_ENOUGH_PING_MS: Long = 350

    /**
     * Budget for the remembered winner. v0.2.3 field regression: budgets
     * were fair-share divided (remaining/left) inside a 180 s total, so
     * on Outside-Iran the WARP-nearest fallback routes got ~17 s each —
     * too short for Aether registration/scan on Iranian mobile networks,
     * and every method "did not connect". Budgets are now per-method
     * full and never divided; totals are sized to the sum of budgets.
     */
    const val REMEMBERED_BUDGET_MS: Long = 45_000

    /** Default budget per fresh candidate (first connect incl. registration). */
    const val CANDIDATE_BUDGET_MS: Long = 40_000

    /**
     * Overall cap for one auto connect attempt, fallback ladder included.
     * Sized for the worst ladder at scan-realistic full budgets
     * (field log: balanced scan alone has a 120 s core deadline):
     * foreign 120+120 + nearest 75+75+60 = 450 s; auto location
     * 75+75+60 + OpenVPN 45 + Tor 150 = 405 s. First success wins
     * immediately in auto mode, so this cap is only reached when
     * everything is failing.
     */
    const val TOTAL_BUDGET_MS: Long = 150_000

    /**
     * Ask-after-test total cap: every method gets its full budget
     * (Aether 75+75+60 + OpenVPN 45 + Tor 150 = 405 s) plus winner
     * restart. Only reached when the user opted into testing everything.
     */
    const val ASK_TOTAL_BUDGET_MS: Long = 480_000

    /** Picked-country total cap (v1.0.2): instant
     *  connect — a proven picked-country exit wins
     *  immediately, random-exit hunts are short, and
     *  the whole ladder cannot loop for ~7 minutes. */
    const val TARGET_TOTAL_BUDGET_MS: Long = 300_000

    /**
     * Outside-Iran primary window: all foreign routes (nested WARP
     * 75 s ×4 + OpenVPN 90 s + Tor) get their chance to prove a
     * foreign exit within this long, then the WARP-nearest fallback
     * takes over with its own full budgets and a plain notice.
     * Learning puts the proven foreign route first, so the common
     * case connects in seconds, not at this cap.
     */
    const val FOREIGN_PRIMARY_BUDGET_MS: Long = 120_000
}
