# Data usage pass — 2026-12-12

Farham: «مصرف پروکسی چین انگار خیلی زیاده» + «مصرف اتر هم همینطور».
Field evidence: chain TUN up=102,681,985 down=93,234,215 bytes in
~4.5 min (≈380 KB/s up, ≈345 KB/s down sustained), screenshot
8.9 MB/s peak. All numbers below are labeled measured (code/field)
or estimate (header math). No phone measurement was possible here.

## What the counters count (measured, code)
- TUN payload bytes (Tun2Socks bytesUp/bytesDown; OpenVPN/SSTP/
  SoftEther core TUN counters). Retransmitted app payload counts
  again; tunnel overhead does NOT count. So 195 MB in 4.5 min is
  real app payload through the tunnel (other apps syncing/video/
  speed test), not encapsulation. Wire bytes are higher still.
- Own package is `addDisallowedApplication` in every Tun2Socks TUN
  (Aether/AmneziaWG/chain/config/Tor/ByeDPI/blocking/DNS-only), so
  app background traffic does not enter those counters — but it
  still burns mobile data directly. OpenVPN/SSTP/SoftEther winners
  keep the app IN the TUN (direct exit proof), so there own
  background traffic rides the tunnel and counts.

## Own background traffic inventory (estimate per event)
- Config catalog load: 5 sources (~100 KB–785 KB bodies, 2 MB cap
  each) ≈ 0.5–1.5 MB fetch + TCP check of ≤400 configs (SYN/RST,
  ~100 B each ≈ 40 KB) + ip-api batch (≤4×100 IPs, ~30 KB) +
  DoH resolves. First load / manual refresh only; cache 3 h.
- Country retry rounds (15 s + 60 s after load): re-resolve dead
  hosts + batch lookup, up to ~100–300 KB — landed inside live
  sessions. FIXED: deferred while CONNECTED (≤10 min).
- Real-ping-all (user button): one TLS trace per alive config
  (~5 KB × up to ~200) ≈ 1 MB. User-triggered, unchanged.
- VPN Gate feed: CSV ~1–2 MB, 12 h min interval, fail backoff
  30 min. Acceptable.
- Update check: manual only, few KB.
- Diagnostics run (user button): 4 cores probed + config checks,
  up to ~1–2 MB. User-triggered, unchanged (UI hint listed as gap).

## Monitor/probe cost while connected (estimate)
One trace = TLS handshake to 1.1.1.1 (ClientHello ~0.5–1.7 KB up,
cert chain ~3–6 KB down) ≈ 5–8 KB; through chain+MASQUE ≈ +15%.
- Before: xray chain/config timedTrace every 10 s (6/min) + full
  trace every 60 s ≈ 7 traces/min ≈ 35–55 KB/min ≈ 2–3 MB/h idle.
- After: xray trace every ~30 s + full trace every 120 s
  ≈ 2.5 traces/min ≈ 13–20 KB/min ≈ 0.8–1.2 MB/h idle.
  Core-death still checked every 10 s cycle; a failure re-arms
  the full trace immediately, so detection is not weakened.
- Aether/Tor/ByeDPI cheap cycle = SOCKS connect-RTT (~200 B),
  full trace now every 120 s: ≈ 3–5 KB/min. Was ≈ 6–9 KB/min.
- DNS-only monitor: probe every 30 s, ~200 B: negligible.
- Connect phase: awaitReady polled a full trace every 75 ms;
  now 350 ms (≈5× fewer probe bytes during scans, +~140 ms
  average readiness latency).

## Encapsulation overhead (estimate, header math)
Per 1400 B TUN packet (MTU 1400):
- Aether MASQUE h2: inner IP/TCP 40 B already in payload count;
  wire adds TLS record ~29 B + HTTP/2 DATA ~9 B + CONNECT-IP
  capsule ~10 B + outer TCP/IP 40 B ≈ 88 B ≈ +6% on full packets,
  but small packets (ACKs, DNS, chat) pay 88 B on ~60 B payload
  (>100%). MASQUE h3/QUIC similar (~70–90 B). WireGuard: 60 B
  (UDP/IP 28 + WG 32). AmneziaWG: same + junk packets only at
  handshake (Jc 3–6 × 40–64 B, negligible).
- Chain = config protocol inside MASQUE: VLESS/WS/TLS adds
  ~70–110 B/packet on top of MASQUE ≈ +12–16% on full packets,
  >200% on small packets. This is inherent to double
  encapsulation; fragment (--fragment) only splits the outer
  ClientHello once per connection — negligible, kept for DPI.
- Keepalives: Xray tcpKeepAlive 30 s idle/60 s, WG/MASQUE core
  keepalives — bytes/min scale, negligible.
- Gateway scan (turbo/verified): QUIC/TLS probes to many
  endpoints per connect attempt, estimate 0.2–2 MB when the
  quick-reconnect cache misses; cache hit ≈ one handshake.
  Reconnect/failover storms re-pay this — bounded by existing
  cooldowns/learned routes, not changed (Iran connectivity is
  proven with current scan modes; shrinking scan budgets risks
  the field-proven connect).

## Honest bottom line
Idle connected cost after this pass ≈ 1 MB/h worst case (chain),
≈0.3 MB/h (Aether). The 195 MB/4.5 min field number cannot be
explained by probes/overhead — it is app payload through the
tunnel (plus ~12–16% wire overhead on top). The new Home session
counter makes this visible live; if it climbs with no app in use,
the phone log + per-app Android data stats will name the app.
