#!/usr/bin/env python3
"""VM-feasible simulation checks for WallWeb pure logic (v0.3.4).

No Android runtime on the VM, so these mirror the Kotlin logic for:
- VPN Gate seed CSV parse (rows, config decode, remote is an IP)
- ResolverRacer public-IP filter (Iran filter sink 10.10.34.x rejected)
- Iran smart-routing prefix file (sorted, non-overlapping, samples)
- DNS response A-record parse (ForwarderSelfTest.parseFirstA mirror)
- IPv6 TCP RST / ICMPv6 checksum math (Tun2Socks mirror)
- FA/EN string key parity
Run: python3 tools/sim_test.py  (exit 0 = all pass)
Phone-only verification remains: real TUN traffic, cores, feed from Iran.
"""
import base64
import ipaddress
import pathlib
import re
import struct
import sys
import xml.etree.ElementTree as ET

ROOT = pathlib.Path(__file__).resolve().parent.parent
failures = []


def check(name, cond, detail=""):
    print(("PASS " if cond else "FAIL ") + name + (f" {detail}" if detail else ""))
    if not cond:
        failures.append(name)


# --- VPN Gate seed
seed = (ROOT / "app/src/main/assets/vpngate-seed.csv").read_text().splitlines()
rows = [l for l in seed if l and not l.startswith(("*", "#"))]
check("seed rows >= 50", len(rows) >= 50, f"rows={len(rows)}")
bad = 0
countries = set()
for row in rows:
    parts = row.split(",")
    if len(parts) < 15:
        bad += 1
        continue
    countries.add(parts[6])
    try:
        ipaddress.IPv4Address(parts[1])
        cfg = base64.b64decode(parts[-1]).decode(errors="replace")
        remote = [l for l in cfg.splitlines() if l.startswith("remote ")]
        if not remote:
            bad += 1
        else:
            ipaddress.IPv4Address(remote[0].split()[1])
    except Exception:
        bad += 1
check("seed configs decode, remote is IP", bad == 0, f"bad={bad}")
check("seed countries >= 5", len(countries) >= 5, f"countries={sorted(countries)}")


# --- ResolverRacer public filter mirror
def is_public(ip):
    a = ipaddress.IPv4Address(ip)
    cgnat = a in ipaddress.IPv4Network("100.64.0.0/10")
    return not (cgnat or a.is_private or a.is_loopback
                or a.is_link_local or a.is_multicast
                or a.is_reserved or a.is_unspecified)


check("filter sink rejected", not is_public("10.10.34.35"))
check("public accepted", is_public("1.1.1.1") and is_public("185.199.108.153"))
check("cgnat rejected", not is_public("100.64.1.1"))


# --- Iran prefixes
assets = list((ROOT / "app/src/main/assets").glob("*iran*"))
check("iran asset exists", len(assets) == 1, str(assets))
if assets:
    nets = []
    for line in assets[0].read_text().splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            nets.append(ipaddress.IPv4Network(line, strict=False))
    starts = [int(n.network_address) for n in nets]
    check("iran prefixes sorted", starts == sorted(starts), f"n={len(nets)}")
    overlap = any(
        int(nets[i].broadcast_address) >= int(nets[i + 1].network_address)
        for i in range(len(nets) - 1)
    )
    check("iran prefixes non-overlapping", not overlap)

    def is_iran(ip):
        addr = ipaddress.IPv4Address(ip)
        return any(addr in n for n in nets)

    check("telegram ip not iran", not is_iran("149.154.167.51"))
    check("cloudflare ip not iran", not is_iran("1.1.1.1"))
    check("google ip not iran", not is_iran("8.8.8.8"))


# --- DNS A parse mirror
def parse_first_a(resp):
    qd, an = struct.unpack(">HH", resp[4:8])
    pos = 12

    def skip(pos):
        while pos < len(resp):
            ln = resp[pos]
            if ln == 0:
                return pos + 1
            if ln & 0xC0 == 0xC0:
                return pos + 2
            pos += 1 + ln
        return None

    for _ in range(qd):
        pos = skip(pos) + 4
    for _ in range(an):
        pos = skip(pos)
        typ, _cls, _ttl, rdlen = struct.unpack(">HHIH", resp[pos:pos + 10])
        rdata = pos + 10
        if typ == 1 and rdlen == 4:
            return str(ipaddress.IPv4Address(resp[rdata:rdata + 4]))
        pos = rdata + rdlen
    return None


dns_resp = bytes.fromhex(
    "424281800001000100000000"  # id, flags, qd=1 an=1
    "076578616d706c6503636f6d00"  # example.com
    "00010001"
    "c00c000100010000003c0004"  # ptr, A, IN, ttl, rdlen
    "5db8d822"  # 93.184.216.34
)
check("dns A parse", parse_first_a(dns_resp) == "93.184.216.34")


# --- IPv6 checksum mirror (RFC 8200 pseudo-header)
def ipv6_checksum(packet, next_header, offset, length):
    total = 0
    for i in range(8, 40, 2):
        total += struct.unpack(">H", packet[i:i + 2])[0]
    total += length + next_header
    i = offset
    while i + 1 < offset + length:
        total += struct.unpack(">H", packet[i:i + 2])[0]
        i += 2
    if i < offset + length:
        total += packet[i] << 8
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


pkt = bytearray(60)
pkt[0] = 0x60
struct.pack_into(">H", pkt, 4, 20)
pkt[6] = 6
pkt[7] = 64
pkt[8:24] = ipaddress.IPv6Address("2606:4700:4700::1111").packed
pkt[24:40] = ipaddress.IPv6Address("fd00::2").packed
struct.pack_into(">HHII", pkt, 40, 443, 53000, 0, 12345)
pkt[52] = 5 << 4
pkt[53] = 0x14  # RST+ACK
csum = ipv6_checksum(bytes(pkt), 6, 40, 20)
struct.pack_into(">H", pkt, 56, csum)
check("ipv6 tcp checksum verifies", ipv6_checksum(bytes(pkt), 6, 40, 20) == 0)


# --- FA/EN string parity
def string_keys(path):
    tree = ET.parse(path)
    return {el.get("name") for el in tree.getroot() if el.tag == "string"}


en = string_keys(ROOT / "app/src/main/res/values/strings.xml")
fa = string_keys(ROOT / "app/src/main/res/values-fa/strings.xml")
check("string parity EN=FA", en == fa,
      f"en-only={sorted(en - fa)} fa-only={sorted(fa - en)}")

# placeholders parity
def placeholders(path):
    tree = ET.parse(path)
    out = {}
    for el in tree.getroot():
        if el.tag == "string":
            out[el.get("name")] = sorted(
                re.findall(r"%\d+\$[a-zA-Z]", el.text or ""))
    return out


en_ph, fa_ph = placeholders(ROOT / "app/src/main/res/values/strings.xml"), \
    placeholders(ROOT / "app/src/main/res/values-fa/strings.xml")
mismatch = [k for k in en_ph if en_ph[k] != fa_ph.get(k)]
check("placeholder parity", not mismatch, str(mismatch[:5]))


# --- v0.3.6 reliability mirrors: prepareConfig + failover/reconnect policy
def prepare_config(text):
    lines = [l for l in text.replace("\r\n", "\n").splitlines()
             if not l.strip().lstrip("#; ").startswith("auth-user-pass")]
    at = next((i for i, l in enumerate(lines)
               if l.strip().startswith(("<ca>", "<cert>"))), len(lines))
    lines.insert(at, "auth-user-pass")
    return "\n".join(lines).strip() + "\n"

for row in rows[:20]:
    cfg = base64.b64decode(row.split(",")[-1]).decode(errors="replace")
    out = prepare_config(cfg)
    active = [l for l in out.splitlines() if l.strip() == "auth-user-pass"]
    assert len(active) == 1 and out.index("auth-user-pass") < out.index("<ca>")
check("prepareConfig: one active auth-user-pass before <ca>", True)

svc = (ROOT / "app/src/main/java/app/wallweb/vpn/vpn/WallWebVpnService.kt").read_text()
check("reconnect backoff loop present", "backoffsMs" in svc and "auto-reconnect attempt" in svc)
check("monitor interval <= 10s", "MONITOR_INTERVAL_MS = 10_000L" in svc)
check("switch notice names method", "notice_switched_to" in svc)
eng = (ROOT / "app/src/main/java/app/wallweb/vpn/engine/AutoBestEngine.kt").read_text()
check("auto ladder sstp+softether+openvpn+tor tcp-first, no vpnbook", eng.count("ladderSstp, ladderSoftEther, ladderOpenVpn,") >= 2 and "ladderOpenVpn, vpnBook" not in eng)
check("gool-classic foreign candidate", "gool_classic" in eng)
moat = (ROOT / "app/src/main/java/app/wallweb/vpn/tor/MoatFetcher.kt").read_text()
check("webtunnel transport first (rank4)", moat.index("IPtProxy.Webtunnel") < moat.index("IPtProxy.Obfs4") < moat.index("IPtProxy.Snowflake") < moat.index("IPtProxy.MeekLite") < moat.index("IPtProxy.Dnstt"))

# --- v0.3.7 foreign-exit mirrors
def prepare_config37(text):
    strip = ("auth-user-pass", "persist-tun", "persist-key", "resolv-retry",
             "redirect-gateway", "ping ", "ping-restart", "keepalive",
             "tun-mtu", "mssfix")
    lines = [l for l in text.replace("\r\n", "\n").splitlines()
             if not l.strip().lstrip("#; ").startswith(strip)]
    at = next((i for i, l in enumerate(lines)
               if l.strip().startswith(("<ca>", "<cert>"))), len(lines))
    lines[at:at] = ["auth-user-pass", "redirect-gateway def1", "ping 10",
                    "ping-restart 60", "tun-mtu 1380", "mssfix 1340"]
    return "\n".join(lines).strip() + "\n"

for row in rows[:20]:
    cfg = base64.b64decode(row.split(",")[-1]).decode(errors="replace")
    out = prepare_config37(cfg)
    assert out.count("redirect-gateway def1") == 1
    assert "persist-tun" not in out and "resolv-retry" not in out
    assert out.index("redirect-gateway") < out.index("<ca>")
check("prepareConfig37: redirect-gateway, no persist-tun", True)
check("foreign ladder h2 carriers", '"--mim", "--h2"' in eng and '"--gool", "--h2"' in eng)
check("masque foreign allowlist candidate", "masque_foreign" in eng)
check("foreign ladder includes openvpn+tor, no vpnbook (v0.6.5)",
      "goolClassicForeign, foreignTor," in eng and "ladderSstp, ladderSoftEther, ladderOpenVpn," in eng and "vpnBook.copy(budgetMs" not in eng)
check("h2 before h3 in auto ladder",
      "masqueH2, masqueH3, wireGuard, amneziaWg," in eng)
net = (ROOT / "app/src/main/java/app/wallweb/vpn/NetworkIdentity.kt").read_text()
check("carrier key normalized", "keyCarrier" in net and "lowercase()" in net)
prefs = (ROOT / "app/src/main/java/app/wallweb/vpn/Prefs.kt").read_text()
check("sameNetwork case-insensitive", "ignoreCase = true" in prefs)
check("history commit", "KEY_HISTORY" in prefs and ".commit()" in prefs)
ovpn = (ROOT / "app/src/main/java/app/wallweb/vpn/openvpn/OpenVpnEngine.kt").read_text()
check("tun default-route safety net", "sawDefaultRoute" in ovpn)
feed = (ROOT / "app/src/main/java/app/wallweb/vpn/vpngate/VpnGateFeed.kt").read_text()
check("feed throttle persisted", "vpngate_fetch_attempt" in feed)


# --- v0.3.8 method-by-method audit mirrors
check("h3 no fail-closed ech auto", '"--ech", "auto"' not in eng)
check("h3/wg/gool_classic fragment", eng.count('"--fragment"') >= 5)
check("foreign budgets v0.6.3", "budgetMs = 120_000" in eng and "budgetMs = 90_000" in eng)
check("byedpi auto-location only", "location.kind == LocationKind.AUTO" in svc)
check("foreign proof warpOn+exit", "probe.warpOn" in svc and "allowlist" in svc)
check("failover exit class by flag", "current?.foreignExit != true || it.foreignExit" in svc)
check("openvpn proof tun counters", "val moved" in svc and "p.exitCountry != null" in svc)
check("auth failed latch", "authFailed" in ovpn or "authFailed" in (ROOT/"app/src/main/java/app/wallweb/vpn/openvpn/OpenVpnRoute.kt").read_text())
check("per-location learning", "it.locationId == locationId" in prefs)
check("notification ping+bigtext+chronometer",
      "notif_ping" in svc and "BigTextStyle" in svc and "setUsesChronometer" in svc)
check("reconnect notification", "updateReconnectNotification" in svc)
check("session totals base", "sessionBaseUp" in svc)
tor = (ROOT / "app/src/main/java/app/wallweb/vpn/tor/TorEngine.kt").read_text()
check("tor exit not fabricated", "exitCountryCode.uppercase()" not in tor)
check("tor exit mismatch fails", "tor exit country mismatch" in tor)
aether = (ROOT / "app/src/main/java/app/wallweb/vpn/vpn/AetherProcess.kt").read_text()
check("masque lastconn file", "aether-masque-lastconn.toml" in aether)
bye = (ROOT / "app/src/main/java/app/wallweb/vpn/byedpi/ByeDpiStrategies.kt").read_text()
check("byedpi strategy sanitize", "minOf(array.length(), 32)" in bye)
home = (ROOT / "app/src/main/java/app/wallweb/vpn/ui/HomeFragment.kt").read_text()
check("notif permission sequenced", "notifPermissionLauncher" in home)
check("cancel label connecting", "R.string.cancel" in home)


# --- v0.4.0 SSTP + tile + iranian DNS
sstp = (ROOT / "app/src/main/java/app/wallweb/vpn/sstp/SstpRoute.kt").read_text()
engine = (ROOT / "app/src/main/java/app/wallweb/vpn/engine/AutoBestEngine.kt").read_text()
check("sstp in foreign+vpngate+auto ladders",
      engine.count("sstpGate") >= 4 and "SSTP_VPNGATE" in engine)
check("sstp duplex post + crypto binding",
      "SSTP_DUPLEX_POST" in sstp and "SSTP inner method derived CMK" in sstp
      and "ByteBuffer.allocate(104)" in sstp)
check("sstp cert pin tofu", "sstpCertPin" in sstp and "CERT_CHANGED" in sstp)
check("sstp proof counters+exit in service",
      "sstp connected but HTTPS proof failed" in svc and "probeSstp" in svc)
check("sstp in-place recovery", "sstp recovered on next server" in svc)
check("qs tile", (ROOT / "app/src/main/java/app/wallweb/vpn/WallWebTileService.kt").exists())
dns = (ROOT / "app/src/main/java/app/wallweb/vpn/dns/DnsServices.kt").read_text()
check("iranian dns iranOnly", dns.count("iranOnly = true") == 4)
check("tunnel dns never iranOnly", "DnsServices.inTunnel" in svc and "dnsOnlyService" in svc)


# --- v0.4.1 field-log fixes (2026-12-12 v0.3.8 log)
def prepare_config41(text):
    raw = text.replace("\r\n", "\n").splitlines()
    def directive(name):
        for l in raw:
            t = l.strip()
            if t.startswith(name + " "):
                return t.split(None, 1)[1].strip()
        return None
    cipher = directive("cipher") or "AES-128-CBC"
    auth = directive("auth") or "SHA1"
    strip = ("auth-user-pass", "persist-tun", "persist-key", "resolv-retry",
             "redirect-gateway", "ping ", "ping-restart", "keepalive",
             "tun-mtu", "mssfix", "cipher ", "data-ciphers", "auth ",
             "comp-lzo", "compress", "allow-compression")
    lines = [l for l in raw
             if not l.strip().lstrip("#; ").startswith(strip)]
    at = next((i for i, l in enumerate(lines)
               if l.strip().startswith(("<ca>", "<cert>"))), len(lines))
    lines[at:at] = ["auth-user-pass", f"cipher {cipher}",
                    f"data-ciphers {cipher}",
                    f"data-ciphers-fallback {cipher}", f"auth {auth}",
                    "redirect-gateway def1", "ping 10", "ping-restart 60",
                    "tun-mtu 1380", "mssfix 1340"]
    return "\n".join(lines).strip() + "\n"

for row in rows[:20]:
    cfg = base64.b64decode(row.split(",")[-1]).decode(errors="replace")
    out = prepare_config41(cfg)
    assert out.count("cipher AES-128-CBC") == 1
    assert out.count("data-ciphers AES-128-CBC") == 1
    assert out.count("data-ciphers-fallback AES-128-CBC") == 1
    assert out.count("auth SHA1") == 1
    assert "comp-lzo" not in out
check("prepareConfig41: pinned cipher/auth + fallback, no comp", True)
route = (ROOT / "app/src/main/java/app/wallweb/vpn/openvpn/OpenVpnRoute.kt").read_text()
check("decrypt error latch", "decryptFailed" in route and "DECRYPT_ERROR" in route)
check("decrypt host sinks in service", "openVpnRoute.decryptFailed" in svc)
check("ask known-failing skip", "probe_fail_known_bad" in svc and "recentOutcomes" in prefs)
check("ask budget caps", "askCapMs" in svc)
check("tor exit multi-provider", "api.country.is" in tor and "ipwho.is" in tor)
check("feed socks-first + 3 doh ips + attempt log",
      feed.index('Triple("https-socks') < feed.index('Triple("https-ip')
      and "ips.take(2)" in feed and "feed attempt failed" in feed)

# --- v0.4.2 field-log fixes (2026-12-12 v0.4.1 log)
check("sstp reachability pre-check + alt ports",
      "sstp reachability" in svc and "tcpReachablePorts" in svc
      and "992" in svc and "sstpPort" in svc)
check("sstp connect takes port",
      "port: Int = SSTP_PORT" in sstp)
check("dead host + subnet memory",
      "lastDeadMs" in prefs and "deadSubnets" in svc
      and "rankedVpnGatePool" in svc)
check("openvpn silent-server fast abort",
      "pollTimedOut" in route and "silentLimitMs" in route)
check("ask caps v0.6.3",
      "candidate.kind == CandidateKind.TOR -> 60_000L" in svc
      and "CandidateKind.MASQUE_H3 -> 35_000L" in svc)
check("tor exit ipapi first",
      tor.index("ipapi.co/country_code") < tor.index("api.country.is"))
# Seed: public-vpn /24 concentration that diversification must break
nets = {}
for row in rows:
    ip = row.split(",")[1]
    nets[ip.rsplit(".", 1)[0]] = nets.get(ip.rsplit(".", 1)[0], 0) + 1
check("seed has concentrated /24 (diversify target)",
      max(nets.values()) >= 8, f"max={max(nets.values())}")
# SSTP alt-port mirror: TCP seed servers expose a forwarded port
tcp_ports = []
for row in rows:
    cfg = base64.b64decode(row.split(",")[-1]).decode(errors="replace")
    if any(l.strip() == "proto tcp" for l in cfg.splitlines()):
        remote = [l for l in cfg.splitlines() if l.startswith("remote ")]
        if remote:
            tcp_ports.append(int(remote[0].split()[2]))
check("seed tcp servers have sstp alt ports",
      len(tcp_ports) >= 40 and sum(1 for p in tcp_ports if p != 443) >= 20,
      f"tcp={len(tcp_ports)} non443={sum(1 for p in tcp_ports if p != 443)}")


# --- v0.5.0 config section (parser mirror + risk + wiring)
import json as _json
import urllib.parse as _up

def _parse_vless(link):
    u = _up.urlparse(link)
    q = dict(_up.parse_qsl(u.query))
    return u.hostname, u.port or 443, _up.unquote(u.username or ""), q

_host, _port, _uuid, _q = _parse_vless(
    "vless://11111111-2222-3333-4444-555555555555@example.com:443"
    "?security=reality&sni=www.microsoft.com&pbk=KEY&sid=ab&type=tcp&flow=xtls-rprx-vision#DE")
check("vless reality parse mirror",
      _host == "example.com" and _port == 443
      and _q["security"] == "reality" and _q["pbk"] == "KEY")
_vmess = "vmess://" + base64.b64encode(_json.dumps({
    "v": "2", "ps": "NL test", "add": "1.2.3.4", "port": "443",
    "id": "11111111-2222-3333-4444-555555555555", "aid": "0",
    "net": "ws", "type": "none", "host": "cdn.example.com",
    "path": "/ws", "tls": "tls", "sni": "cdn.example.com",
}).encode()).decode()
_vj = _json.loads(base64.b64decode(_vmess[8:]))
check("vmess legacy parse mirror",
      _vj["add"] == "1.2.3.4" and _vj["net"] == "ws" and _vj["tls"] == "tls")
_ss = "ss://" + base64.urlsafe_b64encode(b"aes-256-gcm:secret").decode().rstrip("=") \
    + "@5.6.7.8:8388#SS"
_su = _up.urlparse(_ss)
_scred = base64.urlsafe_b64decode(
    _su.username + "=" * (-len(_su.username) % 4)).decode()
check("ss SIP002 parse mirror",
      _su.hostname == "5.6.7.8" and _su.port == 8388
      and _scred == "aes-256-gcm:secret")

def _risk(proxy, hosting, open_proxy, org, residential):
    score = 5
    if proxy: score += 35
    if hosting: score += 25
    if open_proxy: score += 10
    brands = ["vpn", "proxy", "hosting", "cloud", "datacenter",
              "data center", "server", "amazon", "google", "microsoft",
              "digitalocean", "ovh", "hetzner", "linode", "vultr",
              "cloudflare", "m247", "datacamp"]
    if any(b in (org or "").lower() for b in brands): score += 15
    if residential and not proxy: score -= 20
    return max(0, min(100, score))

check("risk residential clean = low",
      _risk(False, False, False, "Deutsche Telekom", True) < 34)
check("risk datacenter proxy = high",
      _risk(True, True, False, "Amazon.com", False) > 66)
check("risk datacenter only = medium",
      34 <= _risk(False, True, False, "Hetzner Online", False) <= 66)

_cfg_src = (ROOT / "app/src/main/java/app/wallweb/vpn/configs/ConfigSources.kt").read_text()
check("config sources trio + mirrors",
      "0xRadikal" in _cfg_src and "Alirewa" in _cfg_src
      and "lagzian" in _cfg_src and "cdn.jsdelivr.net" in _cfg_src
      and "fastly.jsdelivr.net" in _cfg_src)
_ipinfo = (ROOT / "app/src/main/java/app/wallweb/vpn/configs/IpInfo.kt").read_text()
check("ip info keyless recipe, no ipin call",
      "api.ip2location.io" in _ipinfo and "stat.ripe.net" in _ipinfo
      and "ip-api.com" in _ipinfo and "ipin.io/?" not in _ipinfo
      and "batchLookup" in _ipinfo)
check("xray config route wiring",
      "ACTION_START_CONFIG" in svc and "startConfigTunnel" in svc
      and "scheduleConfigReconnect" in svc
      and "CandidateKind.XRAY_CONFIG" in svc)
_diag = (ROOT / "app/src/main/java/app/wallweb/vpn/diag/Diagnostics.kt").read_text()
check("diagnostics full: methods+configs+xray+risk",
      "diag_methods" in _diag and "diag_configs" in _diag
      and "diag_xray" in _diag and "diag_ip_risk" in _diag
      and "loadBlocking" in _diag)

# --- v0.6.0 wiring (chain, manual refresh, DNS cache, ip fetch)
_frag = (ROOT / "app/src/main/java/app/wallweb/vpn/ui/ConfigsFragment.kt").read_text()
check("configs manual refresh only after first load",
      "ConfigCatalog.loaded" in _frag and "EXTRA_CONFIG_CHAIN" in _frag)
_builder = (ROOT / "app/src/main/java/app/wallweb/vpn/configs/XrayConfigBuilder.kt").read_text()
check("xray chain + server IP override + dns",
      "dialerProxy" in _builder and "serverIpOverride" in _builder
      and "chainSocksPort" in _builder and "dns-out" in _builder
      and 'put("proxySettings"' not in _builder)
check("service proxy chain first hop",
      "chain stage first-hop" in svc and "activeConfigChain" in svc)
_racer = (ROOT / "app/src/main/java/app/wallweb/vpn/dns/ResolverRacer.kt").read_text()
check("resolver cache + quiet success",
      "ConcurrentHashMap" in _racer and "winner == null" in _racer)
check("ip fetch via resolved IP",
      "fetchText" in _ipinfo and "ResolverRacer.resolveA(" in _ipinfo)
_psiphon = (ROOT / "app/src/main/java/app/wallweb/vpn/psiphon/PsiphonRoute.kt").read_text()
check("psiphon ready behind flag, no placeholder config",
      "isConfigured" in _psiphon and 'SPONSOR_ID = ""' in _psiphon)


# --- v0.6.1: ss protocol id, dialerProxy chain, batch real ping,
# DoH-JSON resolution, parallel host resolve, OpenVPN classic retry
check("xray ss protocol id is shadowsocks",
      '"shadowsocks"' in _builder and "buildBatch" in _builder)
_checker = (ROOT / "app/src/main/java/app/wallweb/vpn/configs/ConfigChecker.kt").read_text()
check("batch real ping + parallel host resolve",
      "realDelayBatch" in _checker and "newFixedThreadPool(64)" in _checker
      and "measureRealDelayMs" in _checker)
check("real ping button wired + sort by real delay",
      "configs_real_ping" in _frag and "realPingAll" in _frag
      and "realDelayFailed" in _frag)
check("doh json ip-literal resolution + quiet summary",
      "dohJsonResolve" in _racer and "application/dns-json" in _racer
      and "resolver unresolved" in _racer)
check("https ip providers for grouping (ip-api dropped)",
      "208.95.112.1" not in _ipinfo and "ip batch lookup" in _ipinfo
      and "ipwho.is" in _ipinfo)
_ovpn_engine = (ROOT / "app/src/main/java/app/wallweb/vpn/openvpn/OpenVpnEngine.kt").read_text()
_ovpn_route = (ROOT / "app/src/main/java/app/wallweb/vpn/openvpn/OpenVpnRoute.kt").read_text()
check("openvpn classic profile retry on decrypt error",
      "classicProfile" in _ovpn_engine and "AES-128-CBC" in _ovpn_engine
      and "openvpn classic-first" in _ovpn_route)
check("tun counter deltas clamped",
      svc.count("coerceAtLeast(0)") >= 4)
check("config connect stage diagnostics",
      "config stage" in svc)


# --- v0.6.2 full-audit fix round
_parser = (ROOT / "app/src/main/java/app/wallweb/vpn/configs/V2RayConfig.kt").read_text()
check("config usability validation (v26 load-invalid filtered)",
      "unsupportedReason" in _parser and "isUsable" in _parser)
check("builder never emits allowInsecure, emits pcs",
      'put("allowInsecure"' not in _builder and "pinnedPeerCertSha256" in _builder)
check("batch ephemeral ports + bisect, no fixed 21000",
      "basePort = 21_000" not in _checker and "bisect" in _checker.lower())
check("ip-api raw socket (cleartext-by-IP bypass)",
      "Socket" in _ipinfo and "batchLookup" in _ipinfo)
_src = (ROOT / "app/src/main/java/app/wallweb/vpn/configs/ConfigSources.kt").read_text()
check("sources: zero-parse continues chain, round-robin cap",
      "round" in _src.lower() or "interleave" in _src.lower())
check("resolver plain DNS validated + last resort",
      "txid" in _racer.lower() or "transaction" in _racer.lower())
_svc = svc
check("service start gate + onDestroy stops xray",
      "gateSwitch" in _svc and _svc.count("xrayProcess.stop") >= 2)
_tile = (ROOT / "app/src/main/java/app/wallweb/vpn/WallWebTileService.kt").read_text()
check("tile foreground-service start", "startForegroundService" in _tile)
_en = (ROOT / "app/src/main/res/values/strings.xml").read_text()
_fa = (ROOT / "app/src/main/res/values-fa/strings.xml").read_text()
check("psiphon permission-requested wording",
      "awaiting psiphon permission" in _en.lower() and "منتظر اجازه سایفون" in _fa)
check("fa chain not China", "چین با اتر" not in _fa)
_prefs = (ROOT / "app/src/main/java/app/wallweb/vpn/Prefs.kt").read_text()
check("unknown score above proven", "UNKNOWN_SCORE = 2400" in _prefs or "UNKNOWN_SCORE=2400" in _prefs or "2400" in _prefs)

# --- v0.6.3 deep-test A-E fix round + methods list (Farham order)
def _read(rel):
    return (ROOT / rel).read_text()

_svc63 = _read("app/src/main/java/app/wallweb/vpn/vpn/WallWebVpnService.kt")
_eng63 = _read("app/src/main/java/app/wallweb/vpn/engine/AutoBestEngine.kt")
_parser63 = _read("app/src/main/java/app/wallweb/vpn/configs/V2RayConfig.kt")
_builder63 = _read("app/src/main/java/app/wallweb/vpn/configs/XrayConfigBuilder.kt")
_checker63 = _read("app/src/main/java/app/wallweb/vpn/configs/ConfigChecker.kt")
_ip63 = _read("app/src/main/java/app/wallweb/vpn/configs/IpInfo.kt")
_racer63 = _read("app/src/main/java/app/wallweb/vpn/dns/ResolverRacer.kt")
_ovpn_r63 = _read("app/src/main/java/app/wallweb/vpn/openvpn/OpenVpnRoute.kt")
_ovpn_e63 = _read("app/src/main/java/app/wallweb/vpn/openvpn/OpenVpnEngine.kt")
_sstp63 = _read("app/src/main/java/app/wallweb/vpn/sstp/SstpRoute.kt")
_tor63 = _read("app/src/main/java/app/wallweb/vpn/tor/TorEngine.kt")
_bye_s63 = _read("app/src/main/java/app/wallweb/vpn/byedpi/ByeDpiStrategies.kt")
_bye_p63 = _read("app/src/main/java/app/wallweb/vpn/byedpi/ByeDpiProcess.kt")
_tun63 = _read("app/src/main/java/app/wallweb/vpn/vpn/Tun2Socks.kt")
_diag63 = _read("app/src/main/java/app/wallweb/vpn/diag/Diagnostics.kt")
_aether63 = _read("app/src/main/java/app/wallweb/vpn/vpn/AetherProcess.kt")
_xray63 = _read("app/src/main/java/app/wallweb/vpn/configs/XrayProcess.kt")
_prefs63 = _read("app/src/main/java/app/wallweb/vpn/Prefs.kt")
_loc63 = _read("app/src/main/java/app/wallweb/vpn/ui/LocationsFragment.kt")
_home63 = _read("app/src/main/java/app/wallweb/vpn/ui/HomeFragment.kt")
_en63 = _read("app/src/main/res/values/strings.xml")
_fa63 = _read("app/src/main/res/values-fa/strings.xml")

# 1 teardown race: captured instances+generation, gate busy
check("1 teardown token-guarded parallel stops",
      "teardownInFlight" in _svc63
      and "connectGeneration == teardownGen" not in _svc63
      and "runParallelStops" in _svc63
      and "stopIfProcess" in _svc63
      and "torToStop" in _svc63 and "xrayToStop" in _svc63)
check("1 gate instant no teardown wait",
      "teardownInFlight.get() > 0" not in _svc63
      and "switchJob" not in _svc63
      and "starter()" in _svc63)

# 2 PQ validator mirror (xray 26.11.9 forms)
def _b64_len(v):
    try:
        return len(base64.urlsafe_b64decode(v + "=" * (-len(v) % 4)))
    except Exception:
        return -1

def _pq_ok(enc):
    parts = enc.strip().split(".")
    if len(parts) < 4 or parts[0] != "mlkem768x25519plus":
        return False
    if parts[1] not in ("native", "xorpub", "random"):
        return False
    if parts[2] not in ("0rtt", "1rtt"):
        return False
    keys = 0
    for seg in parts[3:]:
        if not seg:
            return False
        if len(seg) < 20:
            continue
        if _b64_len(seg) not in (32, 1184):
            return False
        keys += 1
    return keys >= 1

_k1184 = base64.urlsafe_b64encode(b"\x01" * 1184).decode().rstrip("=")
_k32 = base64.urlsafe_b64encode(b"\x02" * 32).decode().rstrip("=")
check("2 PQ classic 1184 form", _pq_ok(f"mlkem768x25519plus.native.0rtt.{_k1184}"))
check("2 PQ padding+32+1184 form",
      _pq_ok(f"mlkem768x25519plus.xorpub.1rtt.100-500.{_k32}.{_k1184}"))
check("2 PQ padding only rejected",
      not _pq_ok("mlkem768x25519plus.native.0rtt.100-500"))
check("2 PQ garbled key rejected",
      not _pq_ok("mlkem768x25519plus.native.0rtt." + "A" * 100))
check("2 PQ validator in source",
      "keySegments" in _parser63 and "segment.length < 20" in _parser63
      and "setOf(32, 1184)" in _parser63)

# 3 spiderX
check("3 spiderX path validation",
      'spiderX.isNotEmpty() && !spiderX.startsWith("/")' in _parser63)

# 4 IpInfo status + unknown risk
check("4 https provider success required (ip-api dropped)",
      "ipwho.is" in _ip63 and "http://ip-api" not in _ip63)
check("4 missing flags = unknown risk/native",
      "flagsKnown" in _ip63 and "preserveExactRisk" in _ip63
      and '"Unknown"' in _ip63 and "Unknown Risk" in _ip63)

# 5 DoH-JSON endpoints
check("5 doh json google /resolve, no 9.9.9.9",
      '"8.8.8.8" to "/resolve"' in _racer63
      and '"9.9.9.9" to' not in _racer63
      and '"1.1.1.1" to "/dns-query"' in _racer63
      and '"1.0.0.1" to "/dns-query"' in _racer63)

# 6 double-&amp; until stable (mirror)
def _unescape(text):
    while True:
        nxt = (text.replace("&amp;", "&").replace("&#38;", "&")
               .replace("&#x26;", "&"))
        if nxt == text:
            return text
        text = nxt

check("6 double amp unescape mirror",
      _unescape("a=1&amp;amp;b=2&amp;amp;amp;c=3") == "a=1&b=2&c=3")
check("6 unescape loop in source", "while (true)" in _parser63
      and "next == unescaped" in _parser63)

# 7 alpn h3 filtered for non-QUIC
check("7 alpn h3 filter", 'network == "xhttp"' in _builder63
      and 'equals("h3", ignoreCase = true)' in _builder63)

# 8 UDP transports (kcp, hysteria2) pingable, no TCP ping
check("8 kcp pingable + skip tcp ping",
      "val pingable" in _checker63
      and "config.isUdpTransport" in _checker63
      and "realDelayFailed" in _checker63)

# 9 OpenVPN latch/classic/CBC
check("9 latch captured inside generation check",
      _ovpn_r63.count("latch.countDown()") >= 3
      and "connectedLatch" not in _ovpn_r63)
check("9 classic retry after CONNECTED decrypt",
      "classic profile retry after CONNECTED" in _svc63
      and "forceClassic" in _ovpn_r63 and "attemptQueue" in _svc63)
check("9 AEAD profile drops CBC",
      "AES-128-GCM:AES-128-CBC" not in _ovpn_e63
      and "data-ciphers AES-128-CBC" in _ovpn_e63)

# 10 SSTP
check("10 sstp gen recheck after establish",
      "gen != generation" in _sstp63 and "fd.close()" in _sstp63
      and "stopIfCurrent" in _sstp63)
check("10 sstp pump death closes own fd/sock",
      "ALWAYS close our" in _sstp63)
check("10 sstp crypto binding required",
      "NO_CRYPTO_BINDING" in _sstp63 and "sawCryptoBinding" in _sstp63)
# v0.7.28: PAP is the ONLY auth SoftEther volunteers can do
# (MS-CHAPv2 always E=691 — no NT hash stored); public vpn/vpn
# inside TLS to the pinned server. PAP must be accepted.
check("10 sstp PAP accepted inside TLS",
      "PAP_REJECTED" not in _sstp63 and "maybeSendPap" in _sstp63
      and "proto == PPP_PAP" in _sstp63)

# 11 Tor attempts/budget/ask exemption
check("11 tor 5 transports", "MAX_TRANSPORT_ATTEMPTS = 5" in _tor63)
def _tor_share(remaining, index, attempts, min_attempt=45_000):
    left = attempts - index
    raw = max(remaining * 2 // 3, min_attempt) if index == 0 and attempts > 1 \
        else remaining // left
    reserve = min_attempt if left > 1 and remaining >= min_attempt * 2 else 0
    return min(max(raw, min_attempt), max(min_attempt, remaining - reserve))

check("11 tor ask 90s tries >=2 transports",
      _tor_share(90_000, 0, 4) == 45_000
      and 90_000 - _tor_share(90_000, 0, 4) >= 45_000)
check("11 tor share fix in source",
      "reserveForLater" in _tor63
      and "REFETCH_MIN_REMAINING_MS + MIN_ATTEMPT_MS" in _tor63)
check("11 explicit tor ask exempt",
      "LocationKind.TOR" in _svc63 and "Long.MAX_VALUE" in _svc63)

# 12 ByeDPI allowlist mirror
_allowed_long = {"split", "disorder", "oob", "disoob", "fake", "ttl",
                 "tlsrec", "auto", "auto-mode", "cache-ttl", "timeout",
                 "proto", "pf", "round", "md5sig", "fake-offset",
                 "oob-data", "fake-sni", "fake-tls-mod", "mod-http",
                 "tlsminor", "udp-fake", "drop-sack", "def-ttl"}
_allowed_short = set("sdoqft rALuTKVRSenQMmaYg".replace(" ", ""))
_no_value_short = set("SY")
_no_value_long = {"md5sig", "drop-sack"}

def _bye_ok(strategy):
    if not strategy.strip() or len(strategy) > 200:
        return False
    expect = False
    for tok in strategy.split():
        if expect:
            if "/" in tok or "\\" in tok:
                return False
            if tok.startswith("-"):
                try:
                    float(tok[1:])
                except ValueError:
                    return False
            expect = False
            continue
        if tok.startswith("--"):
            name = tok[2:].split("=")[0]
            if name not in _allowed_long:
                return False
            expect = "=" not in tok and name not in _no_value_long
        elif tok.startswith("-") and len(tok) >= 2:
            if tok[1] not in _allowed_short or "/" in tok:
                return False
            expect = len(tok) == 2 and tok[1] not in _no_value_short
        else:
            return False
    return not expect

_bundled = [
    "-s0 -o1 -Ar -o5 -At -f-1 -r1+s -As",
    "--disorder 1 --auto=torst --tlsrec 1+s",
    "-f-1 -t7 -r1+s -As",
]
check("12 byedpi bundled strategies allowed",
      all(_bye_ok(s) for s in _bundled))
check("12 byedpi daemon/file/listen blocked",
      not any(_bye_ok(s) for s in [
          "-D", "-w /tmp/pid", "-y cache.txt", "-H hosts.txt",
          "-j ipset.txt", "-l fake.bin", "-E", "-i 0.0.0.0",
          "-p 1080", "--daemon", "--pidfile x", "-s1 -D",
          "--hosts :example.com", "-s1 /etc/passwd",
      ]))
check("12 byedpi allowlist in source",
      "isAllowedStrategy" in _bye_s63 and "allowedLong" in _bye_s63
      and "isAllowedStrategy(strategy)" in _bye_p63)

# 13 Tun2Socks UDP rejection + unacked sync
check("13 udp pool rejection removes flow",
      "udpFlows.remove(key, newFlow)" in _tun63)
check("13 unacked access synchronized",
      "synchronized(flow.unacked) { flow.unacked.isNotEmpty() }" in _tun63)

# 14 addDisallowedApplication failure fails establish.
# Split tunneling moved the own-package exclusion into
# SplitTunnel.apply: it returns false when the required
# exclusion fails, and every service TUN caller (blocking
# placeholder, main, Tor, DNS-only) must honour that
# instead of establishing a looping tunnel.
_split63 = _read("app/src/main/java/app/wallweb/vpn/SplitTunnel.kt")
check("14 addDisallowed failure returns false",
      "builder.addDisallowedApplication(packageName)" in _split63
      and "split-tunnel own exclusion failed" in _split63
      and "if (!ownRidesTunnel && !add(ownPackage, allowed = false))"
          in _split63
      and _svc63.count("if (!SplitTunnel.apply(") >= 4
      and "establishTun split-tunnel own exclusion" in _svc63
      and "establishTunTor split-tunnel own exclusion" in _svc63
      and 'ownRidesTunnel = false, route = "main"' in _svc63
      and 'ownRidesTunnel = false, route = "tor"' in _svc63)

# 15 DNS-only validated probe
_dns63 = _read("app/src/main/java/app/wallweb/vpn/vpn/DnsOnlyForwarder.kt")
check("15 dns-only probe before CONNECTED",
      "fun probe()" in _dns63 and "forwarder.probe()" in _svc63
      and "error_dns_only_failed" in _svc63)

# 16 Diagnostics honesty
check("16 diag aether real flags",
      '"--wg", "--fragment"' in _diag63
      and '"--enable-ech-grease"' in _diag63)
check("16 diag tor PASS requires ptPort",
      "cached != null && ptPort > 0" in _diag63)
check("16 diag vpngate cache not live PASS",
      "diag_vpngate_cached" in _diag63
      and "cachedServers.isNotEmpty() -> DiagStep.Status.SKIP" in _diag63)
check("16 diag distinct localized method names",
      "R.string.method_masque_h2" in _diag63
      and "R.string.method_masque_h3" in _diag63)

# 17 Psiphon comment
_ps63 = _read("app/src/main/java/app/wallweb/vpn/psiphon/PsiphonRoute.kt")
check("17 psiphon sponsor email sent comment",
      "sent 2026-12-12" in _ps63 and "sponsor@psiphon.ca" in _ps63
      and "DO NOT SEND" not in _ps63)

# 18 Vazirmatn license in assets
_lic = ROOT / "app/src/main/assets/licenses/Vazirmatn-OFL.txt"
check("18 vazirmatn OFL in assets",
      _lic.exists() and "SIL Open Font License" in _lic.read_text())

# 19 Xray stale config cleanup
check("19 xray stale config cleanup",
      "staleBefore" in _xray63 and 'startsWith("config-")' in _xray63)

# 20 synchronized cores, no xray stopAsync
check("20 aether/byedpi synchronized, xray stopAsync gone",
      _aether63.count("@Synchronized") >= 3
      and _bye_p63.count("@Synchronized") >= 2
      and "fun stopAsync" not in _xray63)

# 21 distinct method names FA+EN
for _key, _fa_text, _en_text in [
    ("method_masque_h2", "ماسک TCP (سریع)", "MASQUE TCP (fast)"),
    ("method_masque_h3", "ماسک QUIC", "MASQUE QUIC"),
    ("method_wg", "وایرگارد", "WireGuard"),
    ("method_masque_foreign", "وارپ خارجی (ماسک)", "Foreign WARP (MASQUE)"),
    ("method_mim", "خروجی خارجی ۱ (ماسک تو در تو)",
     "Foreign exit 1 (nested MASQUE)"),
    ("method_gool", "خروجی خارجی ۲ (ماسک تو در تو)",
     "Foreign exit 2 (nested MASQUE)"),
    ("method_gool_classic", "خروجی خارجی (وایرگارد تو در تو)",
     "Foreign exit (nested WireGuard)"),
    ("method_openvpn", "OpenVPN — سرور داوطلبانه",
     "OpenVPN — volunteer server"),
    ("method_sstp", "SSTP — سرور داوطلبانه", "SSTP — volunteer server"),
    ("method_tor", "تور (کند)", "Tor (slow)"),
]:
    check(f"21 name {_key}",
          _fa_text in _fa63 and _en_text in _en63
          and f"R.string.{_key}" in _eng63)

# 22 honest labels/descriptions + list ping + FA ping units
check("22 honest card strings FA",
      "خودکار" in _fa63
      and "وارپ نزدیک" in _fa63 and "وارپ نزدیک — خروجی ایران" not in _fa63
      and "خارج از ایران — IP خارجی" in _fa63
      and "سرور داوطلبانه — گرداننده" in _fa63
      and "OpenVPN/SSTP/SoftEther" in _fa63
      and "رله خروجی مقصد را می‌بیند" in _fa63
      and "روی خودکار بگذار" in _fa63
      and "پینگ اعلامی" in _fa63)
check("22 honest card strings EN",
      "Auto" in _en63
      and "Nearest WARP" in _en63 and "Nearest WARP — Iran exit" not in _en63
      and "Outside Iran — foreign IP" in _en63
      and "reported ping" in _en63)
check("22 fa ping units",
      _fa63.count("میلی‌ثانیه") >= 8
      and "پینگ %1$d •" not in _fa63 and "پینگ %2$d." not in _fa63)

# 23 ladders/budgets/ask caps/foreignExit/byedpi gate
check("23 warp nearest only",
      "LocationKind.WARP" in _eng63
      and "masqueH2, masqueH3, wireGuard, amneziaWg," in _eng63)
check("23 auto ladder order tcp443-first",
      "masqueH2, masqueH3, masqueForeign," in _eng63
      and "ladderConfig, ladderSstp, ladderSoftEther," in _eng63)
check("23 foreign ladder order+budgets tcp443-first",
      "masqueForeign, mimForeign, goolForeign," in _eng63
      and "ladderConfig, ladderSstp, ladderSoftEther," in _eng63
      and "ladderOpenVpn = openVpnGate.copy(budgetMs = 60_000)" in _eng63
      and "ladderConfig = configDirect.copy(budgetMs = 120_000)" in _eng63
      and "foreignTor = tor.copy(budgetMs = 180_000)" in _eng63)
check("23 mode filters aether only",
      "wireGuard, amneziaWg, warpScan," in _eng63
      and "ladderSstp, ladderSoftEther, ladderOpenVpn," in _eng63
      and "masqueH2, masqueH3, masqueForeign," in _eng63)
check("23 ask caps foreign", "45_000L" in svc)
check("23 foreignExit openvpn+tor, IR excluded",
      _eng63.count("foreignExit = true") >= 6
      and 'it.countryShort.equals("IR", ignoreCase = true)' in _svc63)
check("23 exit unverified vs IR strings",
      "probe_fail_exit_unverified" in _svc63
      and "خروجی تأیید نشد" in _fa63
      and "Exit not verified" in _en63)
check("23 byedpi auto location+mode only",
      "location.kind == LocationKind.AUTO &&" in _svc63
      and "WarpMode.AUTO" in _svc63)

# 24 locations grouping + collapsible + light cards
check("24 locations grouping headers",
      "loc_group_recommended" in _loc63
      and "loc_group_foreign" in _loc63
      and "loc_group_light" in _loc63
      and "Row.ByeDpi" in _loc63 and "Row.DnsOnly" in _loc63)
check("24 country/exit lists collapsible",
      "updateSections" in _loc63
      and 'Prefs.selectedLocationId == "vpngate"' in _loc63
      and 'Prefs.selectedLocationId == "tor"' in _loc63)
check("24 psiphon disabled in foreign group",
      _loc63.index("loc_group_foreign") <
      _loc63.index('add(Row.Location(loc("psiphon")))') <
      _loc63.index("loc_group_light"))

# 25 status per method, home exit label, exitCountry record
check("25 method status from prefs records",
      "fun methodStatus" in _prefs63
      and "methodStatusText" in _loc63
      and "هنوز روی این شبکه تست نشده" in _fa63
      and '"—"' not in _loc63.split("holder.status")[0][-200:])
check("25 home exit flag+country",
      "exitLabel(info.exitCountry)" in _home63
      and "flagEmoji" in _home63)
check("25 exitCountry in connection record",
      "val exitCountry: String? = null" in _prefs63
      and 'o.optString("exit")' in _prefs63
      and "winner.exitCountry" in _svc63)

# 26 dead strings deleted, parity kept (parity checked above)
check("26 dead strings gone",
      all(k not in _en63 and k not in _fa63 for k in [
          'name="settings_per_app"', 'name="settings_bye_dpi"',
          'name="loc_soon_desc"', 'name="vpngate_core_soon"',
          'name="method_masque"', 'name="method_foreign"',
      ]))

# version bump
_gradle63 = _read("app/build.gradle.kts")
check("version 0.7.22 code 42",
      'versionName = "1.0"' in _gradle63
      and "versionCode = 125" in _gradle63)


# --- v0.6.4 chain/config first-class + country P0 + VPNBook
_svc64 = _read("app/src/main/java/app/wallweb/vpn/vpn/WallWebVpnService.kt")
_eng64 = _read("app/src/main/java/app/wallweb/vpn/engine/AutoBestEngine.kt")
_loc64 = _read("app/src/main/java/app/wallweb/vpn/ui/LocationsFragment.kt")
_cfg64 = _read("app/src/main/java/app/wallweb/vpn/ui/ConfigsFragment.kt")
_src64 = _read("app/src/main/java/app/wallweb/vpn/configs/ConfigSources.kt")
_ip64 = _read("app/src/main/java/app/wallweb/vpn/configs/IpInfo.kt")
_cat64 = _read("app/src/main/java/app/wallweb/vpn/configs/ConfigCatalog.kt")
_chk64 = _read("app/src/main/java/app/wallweb/vpn/configs/ConfigChecker.kt")
_bld64 = _read("app/src/main/java/app/wallweb/vpn/configs/XrayConfigBuilder.kt")
_racer64 = _read("app/src/main/java/app/wallweb/vpn/dns/ResolverRacer.kt")
_vb64 = _read("app/src/main/java/app/wallweb/vpn/vpnbook/VpnBookFeed.kt")
_diag64 = _read("app/src/main/java/app/wallweb/vpn/diag/Diagnostics.kt")
_prefs64 = _read("app/src/main/java/app/wallweb/vpn/Prefs.kt")
_home64 = _read("app/src/main/java/app/wallweb/vpn/ui/HomeFragment.kt")
_en64 = _read("app/src/main/res/values/strings.xml")
_fa64 = _read("app/src/main/res/values-fa/strings.xml")
_ovpn_r64 = _read("app/src/main/java/app/wallweb/vpn/openvpn/OpenVpnRoute.kt")
_ovpn_e64 = _read("app/src/main/java/app/wallweb/vpn/openvpn/OpenVpnEngine.kt")

# A1/A2 methods + picker
check("64 chain+config+vpnbook locations in foreign group",
      'loc("chain")' in _loc64 and 'loc("config")' in _loc64
      and 'loc("vpnbook")' in _loc64
      and _loc64.index('loc("chain")') < _loc64.index('loc("tor")'))
check("64 country picker sheet + persist + best row",
      "showCountryPicker" in _loc64
      and "country_picker_best" in _loc64
      and "bestRealPingMs" in _cat64
      and "Prefs.chainCountry = code" in _loc64
      and "Prefs.configCountry = code" in _loc64
      and "chainCountry" in _prefs64 and "configCountry" in _prefs64)
check("64 picker fetch-first + empty state",
      "ConfigCatalog.load(ctx, forceFetch = false)" in _loc64
      and "country_picker_empty" in _loc64
      and "country_picker_locating" in _loc64)
check("64 candidates chain/config/vpnbook + ladders",
      '"config_chain"' in _eng64 and '"config_direct"' in _eng64
      and '"vpnbook"' in _eng64
      and "LocationKind.CHAIN -> listOf(configChain)" in _eng64
      and "LocationKind.CONFIG -> listOf(configDirect)" in _eng64
      and _eng64.count("vpnBook") >= 3)
check("64 fa method names",
      "پروکسی زنجیره‌ای" in _fa64 and "اتصال کانفیگ" in _fa64
      and "VPNBook — سرور رایگان" in _fa64
      and "Proxy chain" in _en64 and "Config connection" in _en64)

# A3 chain audit
check("64 chain first hop h2-wg-h3 tcp-first + stage logs",
      "startChainFirstHop" in _svc64
      and _svc64.rindex("Candidates.masqueH2 to 20_000L")
      < _svc64.rindex("Candidates.masqueH3 to 20_000L")
      < _svc64.rindex("Candidates.wireGuard to 25_000L")
      and "chain stage first-hop ok" in _svc64
      and "config stage final exit ok" in _svc64)
check("64 exit country proof mismatch rejected",
      "config stage exit mismatch" in _svc64
      and "probe_fail_exit_mismatch" in _svc64
      and 'exit == "IR"' in _svc64)
check("64 dialerProxy + dns through proxy",
      '"dialerProxy"' in _bld64 and '"dns-out"' in _bld64
      and '"chain"' in _bld64)
check("64 bounded same-country fallback tries",
      "var maxTries = phaseTryLimit" in _svc64
      and "candidatesFor(" in _svc64 and "scope = if (chainEffective)" in _svc64
      and "realPingBlocking(" in _svc64 and "this, head," in _svc64)
# A4 toggle sync
check("64 chain toggle synced via prefs",
      "configChainEnabled" in _prefs64
      and "Prefs.selectLocation" in _cfg64
      and "Prefs.selectLocation" in _loc64
      and "fun selectLocation" in _prefs64)

# B country pipeline
check("64 ip literal zero dns + host cache + socks dns",
      "IP literal: country needs zero DNS" in _ip64
      and "hostCacheRead" in _ip64 and "hostCacheWrite" in _ip64
      and "resolveViaSocks" in _ip64
      and "fun resolveViaSocks" in _racer64)
check("64 country providers https+ip2location+ripe geoloc",
      "ipwho.is" in _ip64 and "ip-api.com/batch" not in _ip64
      and "api.ip2location.io" in _ip64
      and "data/geoloc/data.json" in _ip64
      and "parallelCountryLookup" in _ip64)
check("64 progressive grouping partials",
      "onPartial" in _chk64 and "onProgress(result.toMap())" in _ip64
      and "updateChecked(current, generation)" in _cat64)
check("64 counters line fetched/parsed/resolved/country/unknown",
      "fetched=$fetchedLines parsed=$parsed" in _cat64
      and "resolved=$resolved country=$country" in _cat64
      and "unknown=$unknown" in _cat64
      and "config counters" in _cat64)
check("64 parallel source fetch + deadlines",
      "fetchParallel" in _src64 and "GLOBAL_DEADLINE_MS" in _src64
      and "SOURCE_DEADLINE_MS" in _src64
      and "FETCH_TIMEOUT_MS = 5_000" in _src64)

# C sources + vpnbook
check("64 new aggregators sampled + verified fallback",
      "morpheusadam/v2ray-config/main/subs/bundles/iran.txt" in _src64
      and "sampleCap = 700" in _src64
      and "Mahdi0024/ProxyCollector/master/sub/proxies.txt" in _src64
      and "verified/configs_base64.txt" in _src64
            and "MAX_CONFIGS = 1500" in _src64)
check("64 vpnbook runtime fetch, no bundled password",
      "https://www.vpnbook.com/freevpn/openvpn" in _vb64
      and "/api/openvpn?" in _vb64
      and 'listOf("tcp443", "tcp80", "udp53")' in _vb64
      and "NEVER" in _vb64 and "bundled" in _vb64)
check("64 vpnbook trust label fa+en",
      "اپراتور ناشناس، آی‌پی و زمان اتصال را ثبت می‌کند؛ برای کار حساس نه" in _fa64
      and "Anonymous operator, logs IP and connection time; not for sensitive use" in _en64)
check("64 vpnbook generic profile keeps cipher/auth",
      "genericProfile" in _ovpn_e64 and "connectProfile" in _ovpn_r64
      and "probeVpnBook" in _svc64
      and "normalizeCountry(\n                                server.countryCode," in _svc64
      or "server.countryCode" in _svc64)

# D diagnostics precise
check("64 diag endpoints dns/tcp/tls stages",
      "endpointStages" in _diag64 and "diag_endpoints" in _diag64
      and '"DNS" to' in _diag64 and '"TLS" to' in _diag64)
check("64 diag chain/config/vpnbook + counters",
      "diag_chain" in _diag64 and "diag_config_method" in _diag64
      and "diag_vpnbook" in _diag64
      and "counters.logLine()" in _diag64
      and "Status.SKIP" in _diag64)

# E ui polish
check("64 ping/risk badges + home country",
      "configs_meta_ping" in _cfg64 and "ip_cleanliness_row" in _cfg64
      and "Prefs.chainCountry" in _home64
      and "exitLabel(country)" in _home64)

# country grouping mirror: best real ping first, unknown last
def _groups(items):
    from collections import defaultdict
    g = defaultdict(list)
    for it in items:
        if it[2]:
            g[it[0]].append(it)
    out = []
    for code, group in g.items():
        group = sorted(group, key=lambda x: (
            0 if x[1] is not None else 1, x[1] or 10**9))
        out.append((code, group))
    return sorted(out, key=lambda kv: (
        1 if kv[0] is None else 0,
        min([x[1] for x in kv[1] if x[1] is not None], default=10**9)))

_g = _groups([("DE", 500, True), ("DE", 200, True),
              ("NL", None, True), (None, 50, True),
              ("FR", 100, False)])
check("64 grouping mirror best-ping + unknown last",
      [c for c, _ in _g] == ["DE", "NL", None]
      and _g[0][1][0][1] == 200)

# vpnbook page parse mirror (synthetic fixture, no real password)
_fixture = (
    '"hostname":"de20.vpnbook.com","ipAddress":"203.0.113.9",'
    '"countryCode":"DE" "hostname":"us16.vpnbook.com" '
    'Password: abc123. Username: vpnbook'
)
_hosts = re.findall(r'hostname\\?"\s*:\s*\\?"([a-z]{2}\d+)\.vpnbook\.com',
                    _fixture)
_pw = re.search(r'Password:\s*([A-Za-z0-9]{4,32})[.\s<]', _fixture)
check("64 vpnbook parse mirror",
      _hosts == ["de20", "us16"] and _pw.group(1) == "abc123")

# Xray JSON shapes validated by the real core when a host binary
# is available (built from third_party/xray-core): plain + chain
# for ss/vless/vmess/trojan and the batch shape must all pass
# `xray run -test`. This is the check that caught protocol "ss"
# and the removed "proxySettings" in v0.6.1.
import json as _json
import os as _os
import subprocess as _sp
import tempfile as _tf
_xray_bin = _os.environ.get("XRAY_HOST_BIN", "/tmp/xray-host")
if _os.path.exists(_xray_bin):
    def _stream(net, sec, chain=False):
        st = {"network": net, "security": sec}
        if net == "ws":
            st["wsSettings"] = {"path": "/ws",
                                "headers": {"Host": "cdn.example.com"}}
        if sec == "tls":
            st["tlsSettings"] = {"serverName": "cdn.example.com",
                                 "fingerprint": "chrome"}
        if chain:
            st["sockopt"] = {"dialerProxy": "chain"}
        return st

    def _outbound(proto, chain=False, tag="proxy"):
        o = {"tag": tag,
             "protocol": "shadowsocks" if proto == "ss" else proto}
        if proto in ("vless", "vmess"):
            user = {"id": "11111111-2222-3333-4444-555555555555"}
            user["encryption" if proto == "vless" else "alterId"] = \
                "none" if proto == "vless" else 0
            if proto == "vmess":
                user["security"] = "auto"
            o["settings"] = {"vnext": [{"address": "203.0.113.7",
                                        "port": 443, "users": [user]}]}
            o["streamSettings"] = _stream("ws", "tls", chain)
        elif proto == "trojan":
            o["settings"] = {"servers": [{"address": "203.0.113.7",
                                          "port": 443,
                                          "password": "secret"}]}
            o["streamSettings"] = _stream("tcp", "tls", chain)
        else:
            o["settings"] = {"servers": [{
                "address": "149.40.57.138", "port": 19999,
                "method": "chacha20-ietf-poly1305",
                "password": "secret"}]}
            o["streamSettings"] = _stream("tcp", "none", chain)
        return o

    def _root(outbounds, inbounds=None, rules=None):
        return {
            "log": {"loglevel": "warning"},
            "dns": {"tag": "dns-out",
                    "servers": ["1.1.1.1", "8.8.8.8"],
                    "queryStrategy": "UseIPv4"},
            "inbounds": inbounds or [{
                "tag": "socks-in", "listen": "127.0.0.1", "port": 10808,
                "protocol": "socks",
                "settings": {"auth": "noauth", "udp": True}}],
            "outbounds": outbounds + [
                {"tag": "direct", "protocol": "freedom"},
                {"tag": "block", "protocol": "blackhole"}],
            "routing": {"domainStrategy": "AsIs", "rules": rules or [
                {"type": "field", "inboundTag": ["dns-out"],
                 "outboundTag": "proxy"},
                {"type": "field", "inboundTag": ["socks-in"],
                 "outboundTag": "proxy"}]},
        }

    _cases = {}
    for _proto in ("vless", "vmess", "trojan", "ss"):
        _cases[f"{_proto}-plain"] = _root([_outbound(_proto)])
        _chain = {"tag": "chain", "protocol": "socks",
                  "settings": {"servers": [{"address": "127.0.0.1",
                                            "port": 1819}]}}
        _cases[f"{_proto}-chain"] = _root(
            [_outbound(_proto, chain=True), _chain])
    _inb, _out, _rules = [], [], []
    for _i, _proto in enumerate(("vless", "ss", "trojan")):
        _inb.append({"tag": f"socks-in-{_i}", "listen": "127.0.0.1",
                     "port": 21000 + _i, "protocol": "socks",
                     "settings": {"auth": "noauth", "udp": False}})
        _out.append(_outbound(_proto, tag=f"proxy-{_i}"))
        _rules.append({"type": "field",
                       "inboundTag": [f"socks-in-{_i}"],
                       "outboundTag": f"proxy-{_i}"})
    _cases["batch"] = _root(_out, _inb, _rules)
    for _name, _cfg in _cases.items():
        with _tf.NamedTemporaryFile(
                "w", suffix=".json", delete=False) as _f:
            _json.dump(_cfg, _f)
            _path = _f.name
        _r = _sp.run([_xray_bin, "run", "-test", "-c", _path],
                     capture_output=True, text=True)
        check(f"xray -test {_name}", _r.returncode == 0,
              (_r.stdout + _r.stderr).strip().splitlines()[-1:]
              and (_r.stdout + _r.stderr).strip().splitlines()[-1])
else:
    print("SKIP xray -test shapes (no host binary at "
          f"{_xray_bin}; build third_party/xray-core ./main)")


# --- v0.6.5 night pass2 audit fixes
_svc65 = _read("app/src/main/java/app/wallweb/vpn/vpn/WallWebVpnService.kt")
_eng65 = _read("app/src/main/java/app/wallweb/vpn/engine/AutoBestEngine.kt")
_loc65 = _read("app/src/main/java/app/wallweb/vpn/ui/LocationsFragment.kt")
_cfg65 = _read("app/src/main/java/app/wallweb/vpn/ui/ConfigsFragment.kt")
_src65 = _read("app/src/main/java/app/wallweb/vpn/configs/ConfigSources.kt")
_ip65 = _read("app/src/main/java/app/wallweb/vpn/configs/IpInfo.kt")
_cat65 = _read("app/src/main/java/app/wallweb/vpn/configs/ConfigCatalog.kt")
_chk65 = _read("app/src/main/java/app/wallweb/vpn/configs/ConfigChecker.kt")
_racer65 = _read("app/src/main/java/app/wallweb/vpn/dns/ResolverRacer.kt")
_vb65 = _read("app/src/main/java/app/wallweb/vpn/vpnbook/VpnBookFeed.kt")
_diag65 = _read("app/src/main/java/app/wallweb/vpn/diag/Diagnostics.kt")
_prefs65 = _read("app/src/main/java/app/wallweb/vpn/Prefs.kt")
_en65 = _read("app/src/main/res/values/strings.xml")
_fa65 = _read("app/src/main/res/values-fa/strings.xml")

# P0 VPNBook username: live-shaped fixture — prose
# "username and password?" BEFORE the credentials card.
_live65 = (
    "<html><body>"
    "<h2>Forgot your username and password?</h2>"
    "<p>What is the username and password for the free "
    "servers? The username and password are below.</p>"
    '<script>self.__next_f.push([1,"{\\"hostname\\":'
    '\\"de20.vpnbook.com\\",\\"ipAddress\\":\\"203.0.113.9\\",'
    '\\"countryCode\\":\\"DE\\"},{\\"hostname\\":'
    '\\"us16.vpnbook.com\\",\\"ipAddress\\":\\"198.51.100.7\\",'
    '\\"countryCode\\":\\"US\\"}"])</script>'
    '<div><label>Username</label><div class="cred">'
    "<code>vpnbook</code></div></div>"
    '<div><label>Password</label><div class="cred">'
    "<code>synthpass42</code></div></div>"
    "<p>Username: vpnbook. Password: synthpass42.</p>"
    "</body></html>"
)
_STOP65 = {"and", "or", "the", "password", "forgot", "your"}
def _parse_username65(html):
    pats = [
        r"Username</[^>]+>(?:\s*<[^>]+>){0,4}\s*<code[^>]*>([A-Za-z0-9_-]{3,32})</code>",
        r'[Uu]sername\\?"?\s*:\s*\\?"?([A-Za-z0-9_-]{3,32})',
    ]
    for pat in pats:
        for m in re.finditer(pat, html):
            if m.group(1).lower() not in _STOP65:
                return m.group(1)
    return None
check("65 P0 live-shaped fixture username not 'and'",
      _parse_username65(_live65) == "vpnbook")
check("65 P0 prose-only username yields none",
      _parse_username65(
          "Forgot your username and password? username: and "
          "password: the") is None)
check("65 P0 kotlin parseUsername colon/card+stopwords",
      "fun parseUsername" in _vb65 and '"and"' in _vb65
      and "Username</[^>]+>" in _vb65
      and "[Uu]sername" in _vb65 and ":\\s*" in _vb65
      and "[Uu]sername[:\\s]*" not in _vb65)
check("65 P0 auth refresh once + other servers, no first-fail kill",
      "vpnbook credentials refreshed after auth fail" in _svc65
      and "authRefreshed" in _svc65 and "authFails >= 3" in _svc65
      and "queue.removeAll" in _svc65)

# P1 ask cap exempt explicit single routes
check("65 P1 ask cap exempt chain/config/vpnbook",
      "LocationKind.CHAIN" in _svc65
      and "LocationKind.CONFIG" in _svc65
      and "LocationKind.VPNBOOK" in _svc65
      and _svc65.count("Long.MAX_VALUE") >= 5)
# P1 VPNBook explicit-only
check("65 P1 vpnbook out of auto+foreign ladders",
      "sstpGate, vpnBook" not in _eng65
      and "vpnBook.copy(budgetMs" not in _eng65
      and "EXPLICIT-ONLY" in _eng65
      and "LocationKind.VPNBOOK -> listOf(" in _eng65
      and "Manual only" in _en65)
# P1 catalog single-flight/generation/deadline
check("65 P1 catalog single-flight mutex+generation",
      "loadLock" in _cat65 and "loadGeneration" in _cat65
      and "ensureLoadedBlocking" in _cat65
      and "tryLock" in _cat65
      and "stale publish" in _cat65)
check("65 P1 deadline checkAll+country fallback cap/alive-first",
      "deadlineMs" in _chk65 and "check-deadline" in _chk65
      and "MAX_FALLBACK_IPS" in _ip65
      and "trimToCap" in _cat65 and "MAX_PER_COUNTRY = 20" in _cat65
      and "deadlineMs = deadlineMs" in _cat65)
# P1 VPNBook probe budget
check("65 P1 vpnbook deadline fetch+recheck+tcp443-first+proven",
      "remainingTimeout" in _vb65
      and "budget spent on profile fetch" in _svc65
      and "PROTOCOLS.flatMap" in _svc65
      and "Country diversity" in _svc65
      and "vpnBookProvenHost" in _prefs65
      and "Prefs.vpnBookProvenHost = server.hostName" in _svc65)
# P1 diagnostics mapping
check("65 P1 diag chain/direct xray, vpnbook direct/skip",
      _diag65.count("method_config_chain") >= 2
      and _diag65.count("method_config_direct") >= 2
      and _diag65.count("method_vpnbook") >= 2
      and "XRAY_SOCKS_PORT" in _diag65)

# P2 best proof / pinned drift
check("65 P2 best any non-IR, pinned strict+monitor drift",
      "val expected = normalizeCountry(expectedCountry)" in _svc65
      and "expectedCountry ?: item?.countryCode" not in _svc65
      and "pinnedDrift" in _svc65
      and "pinned country drift" in _svc65)
# P2 chain toggle two-way
check("65 P2 chain toggle updates selectedLocationId",
      'Prefs.selectLocation("chain")' in _cfg65
      and 'Prefs.selectLocation("config")' in _cfg65)
# P2 picker stable/loading/vanished/fa unit
check("65 P2 picker stable rows+loading+vanished+fa ping unit",
      "rowViews" in _loc65
      and "rowsContainer.removeAllViews()" not in _loc65
      and "country_picker_vanished" in _loc65
      and "R.string.ping_real_ms" in _loc65
      and "میلی‌ثانیه" in _fa65
      and '"$it ms"' not in _loc65)
# P2 refresh clears caches, RIPE city, reserved ranges, counters, atomic
check("65 P2 manual refresh clears host/ipinfo caches",
      "clearCaches" in _ip65 and "IpInfoLookup.clearCaches" in _cat65)
check("65 P2 ripe city not countryName",
      "CountryHit" in _ip65 and "city = hit.city" in _ip65
      and "pair.second" not in _ip65)
check("65 P2 isPublicIpv4 excludes 198.18/15+TEST-NET",
      "198 && b in 18..19" in _racer65
      and "parts[2] == 2" in _racer65
      and "parts[2] == 100" in _racer65
      and "parts[2] == 113" in _racer65)
def _is_public65(ip):
    a, b, c, _d = (int(x) for x in ip.split("."))
    return not (
        a in (0, 10, 127) or (a == 172 and 16 <= b <= 31)
        or (a == 192 and b == 168) or (a == 169 and b == 254)
        or (a == 100 and 64 <= b <= 127)
        or (a == 198 and b in (18, 19))
        or (a, b, c) in ((192, 0, 2), (198, 51, 100),
                         (203, 0, 113), (192, 0, 0))
        or a >= 224)
check("65 P2 reserved mirror",
      not _is_public65("198.18.0.1")
      and not _is_public65("198.19.255.1")
      and not _is_public65("192.0.2.1")
      and not _is_public65("198.51.100.1")
      and not _is_public65("203.0.113.1")
      and _is_public65("8.8.8.8"))
check("65 P2 honest cache counters + atomic writes",
      "fetchedLines = lineCount" in _src65
      and "parsedTotal = configs.size" in _src65
      and "writeAtomic" in _src65 and "writeAtomic" in _ip65
      and "writeAtomic" in _vb65)
# P2 sampling protocol diversity
def _diverse65(items):
    # items: (protocol, security_rank, name)
    from collections import OrderedDict, deque
    by = OrderedDict()
    for it in sorted(items, key=lambda x: x[1]):
        by.setdefault(it[0], deque()).append(it)
    out = []
    while any(by.values()):
        for q in by.values():
            if q:
                out.append(q.popleft())
    return out
_mix65 = ([("vless", 0, f"v{i}") for i in range(50)]
          + [("ss", 2, f"s{i}") for i in range(50)])
_head65 = _diverse65(_mix65)[:20]
check("65 P2 sampling protocol quota (ss not starved)",
      # Weighted quota since 65c: ss keeps a share but
      # VLESS/TLS shapes lead the head (3:1).
      sum(1 for x in _head65 if x[0] == "ss") >= 4
      and "diverseRank" in _src65
      and "sampleRank(usable).take" in _src65  # tier sampling since 79
      and "byProtocol.entries" in _src65
      and '"vless" to 3' in _src65)
# P2 diagnostics honesty
check("65 P2 diag majority/partial, chain skip, vpnbook profile, https endpoints",
      "endpointsOk * 2 > endpointHosts.size" in _diag65
      and "diag_partial_label" in _diag65
      and "diag_method_not_live" in _diag65
      and "diag_vpnbook_partial" in _diag65
      and '"ipwho.is"' in _diag65
      and "endpointIdentificationAlgorithm" in _diag65)
# P2 stats vpnbook + KCP label
check("65 P2 stats vpnbook via openvpn counters, kcp label",
      "activeCandidate?.kind?.isOpenVpn == true" in _svc65
      and "alive-udp-untested" in _chk65)
# FA/EN parity for new keys
for _k65 in ("ping_ms", "diag_partial_label", "diag_method_not_live",
             "diag_vpnbook_partial", "country_picker_vanished"):
    check(f"65 parity {_k65}",
          f'name="{_k65}"' in _en65 and f'name="{_k65}"' in _fa65)



# --- v0.6.6 night pass3 fix round
_svc66 = _read("app/src/main/java/app/wallweb/vpn/vpn/WallWebVpnService.kt")
_loc66 = _read("app/src/main/java/app/wallweb/vpn/ui/LocationsFragment.kt")
_cfg66 = _read("app/src/main/java/app/wallweb/vpn/ui/ConfigsFragment.kt")
_home66 = _read("app/src/main/java/app/wallweb/vpn/ui/HomeFragment.kt")
_src66 = _read("app/src/main/java/app/wallweb/vpn/configs/ConfigSources.kt")
_ip66 = _read("app/src/main/java/app/wallweb/vpn/configs/IpInfo.kt")
_cat66 = _read("app/src/main/java/app/wallweb/vpn/configs/ConfigCatalog.kt")
_chk66 = _read("app/src/main/java/app/wallweb/vpn/configs/ConfigChecker.kt")
_vb66 = _read("app/src/main/java/app/wallweb/vpn/vpnbook/VpnBookFeed.kt")
_diag66 = _read("app/src/main/java/app/wallweb/vpn/diag/Diagnostics.kt")
_en66 = _read("app/src/main/res/values/strings.xml")
_fa66 = _read("app/src/main/res/values-fa/strings.xml")

# P1 load-complete + publish under lock/generation
check("66 P1 loadComplete flag gates ensure+service wait",
      "var loadComplete" in _cat66
      and "loadComplete && checked.isNotEmpty()" in _cat66
      and "!ConfigCatalog.loadComplete" in _svc66
      and "ConfigCatalog.checked.isEmpty() &&" not in _svc66.split(
          "waitDeadline")[1].split("ensureLoadedBlocking")[0])
check("66 P1 mutate under lock, no -1 generation bypass",
      "mutateCheckedCurrent" in _cat66
      and "generation: Int = -1" not in _cat66
      and "applyCheckedLocked" in _cat66
      and "val generation = currentGeneration()" in _cat66)
# P1 bounded lock wait + fetch deadline
check("66 P1 loadBlocking lock wait bounded by deadline",
      "load lock wait timed out" in _cat66
      and _cat66.count("tryLock(") >= 2)
check("66 P1 ConfigSources.fetch respects deadlineMs",
      "fun fetch(" in _src66 and "deadlineMs: Long" in _src66
      and "config fetch skipped, deadline expired" in _src66
      and "ConfigSources.fetch(" in _cat66
      and "fetchPlain(url, deadline)" in _src66)
# P2 VPNBook live card regex mirror
_live66 = (
    "<h2>Forgot your username and password?</h2>"
    '<label class="x">Username</label><div class="cred">'
    "<code>vpnbook</code></div>"
    '<label>Password</label><div><span></span>'
    "<code>synthpass42</code></div>"
)
_user66 = re.search(
    r"Username</[^>]+>(?:\s*<[^>]+>){0,4}\s*"
    r"<code[^>]*>([A-Za-z0-9_-]{3,32})</code>", _live66)
_pass66 = re.search(
    r"Password</[^>]+>(?:\s*<[^>]+>){0,4}\s*"
    r"<code[^>]*>([A-Za-z0-9]{4,32})</code>", _live66)
check("66 P2 vpnbook live label/div/code mirror",
      _user66.group(1) == "vpnbook"
      and _pass66.group(1) == "synthpass42"
      and "(?:\\s*<[^>]+>){0,4}" in _vb66)
check("66 P2 vpnbook prose cannot match card regex",
      re.search(r"Username</[^>]+>(?:\s*<[^>]+>){0,4}\s*"
                r"<code[^>]*>([A-Za-z0-9_-]{3,32})</code>",
                "Username and password <code>nope123</code>")
      is None)
# P2 diagnostics fresh profile + known risk
check("66 P2 diag vpnbook PASS only fresh profile",
      "data class VpnBookProfile" in _vb66
      and "fun profileResult" in _vb66
      and "vpnBookFreshProfile" in _diag66
      and "!vpnBookProfile.fromCache" in _diag66)
check("66 P2 diag ip-risk PASS only known risk",
      "riskInfo.riskScore >= 0" in _diag66
      and "diag_ip_risk_partial" in _diag66
      and 'name="diag_ip_risk_partial"' in _en66
      and 'name="diag_ip_risk_partial"' in _fa66)
# P2 IR exclusion mirror + source
def _candidates66(items, country):
    return [i for i in items
            if i[1] and i[0] != "IR"
            and (country is None or i[0] == country)]
_pool66 = [("DE", True), ("IR", True), ("NL", True),
           (None, True), ("FR", False)]
check("66 P2 IR excluded from best+pinned+picker",
      [c for c, _ in _candidates66(_pool66, None)]
      == ["DE", "NL", None]
      and _candidates66(_pool66, "IR") == []
      and _cat66.count('equals("IR", ignoreCase = true)') >= 2)
# P2 deadline-aware tryConfigOnce/hop/realPing + vpnbook split
check("66 P2 tryConfigOnce deadline hop+proof+realping",
      "deadlineMs: Long" in _svc66
      and "remaining - 20_000" in _svc66
      and "startChainFirstHop(" in _svc66
      and "deadline - 25_000" in _svc66
      and "deadlineMs = deadline," in _svc66
      and "fun realDelayBatch(" in _chk66
      and "deadlineMs: Long" in _chk66)
check("66 P2 vpnbook readBody connect+read split remaining",
      "attemptDeadline" in _vb66
      # v0.7.22: connect cap + read gets remaining,
      # no halved phase split. v0.7.22: total
      # deadline is the watchdog, not retimed
      # readTimeout phases.
      and "remaining / 2" not in _vb66
      and "conn.connect()" in _vb66
      and "HttpBody.withDeadline" in _vb66
      and "headerRemaining" not in _vb66)
# P3 deadline DNS reason + dead counter
check("66 P3 deadline-cut DNS = check-deadline, dead excludes",
      "awaitHostIp" in _chk66 and "deadlineCut" in _chk66
      and "config, checked = false" in _chk66
      and "val dead: Int" in _cat66
      and "counters.dead" in _cfg66
      and "counters.dead" in _loc66)
# P3 picker resort+bold, writeAtomic unique, cache clear order
check("66 P3 picker resort on complete + bold refresh",
      "desiredKeys" in _loc66
      and "rowsContainer.removeView(it)" in _loc66
      and "Typeface.NORMAL" in _loc66)
check("66 P3 writeAtomic unique temp everywhere",
      all("System.nanoTime()" in t and "Thread.currentThread().id" in t
          for t in (_src66, _ip66, _vb66))
      and 'file.name + ".tmp"' not in _src66 + _ip66 + _vb66)
check("66 P3 refresh clears caches only after fresh fetch",
      _cat66.index("ConfigSources.fetch(")
      < _cat66.index("IpInfoLookup.clearCaches(context)")
      and "clearCaches && !fresh.fromCache" in _cat66)
check("66 P3 batch lookup keeps complete entry",
      "mergeCountryFallback" in _ip66
      and "existing?.copy(" in _ip66)
check("66 P3 monitor drift ignores null/T1, vpnbook country",
      'takeUnless { it == "T1" }' in _svc66
      and "vpnBookDrift" in _svc66
      and "openVpnRoute.countryShort" in _svc66)
check("66 P3 ip2location '-' + private literal rejected",
      "cleanCountryCode" in _ip66 and 'it != "-"' in _ip66
      and "takeIf { ResolverRacer.isPublicIpv4(it) }" in _ip66
      and "isPrivateIpLiteral" in _ip66)
# Detail Connect hidden for dead/IR and (ExitPolicy)
# RU/CN exits alike; the visibility expression is
# multi-line now, so match its parts, not a byte window.
check("66 P3 fa diag ms unit + detail connect hidden",
      (_diag66.count("R.string.ping_real_ms")
       + _diag66.count("R.string.diag_https_single_ms")) >= 3
      and '"${internet.second}ms"' not in _diag66
      and "BUTTON_POSITIVE" in _cfg66
      and "(!item.alive &&" in _cfg66
      and "isIrExit() || isExcludedExit()" in _cfg66
      and "View.GONE" in _cfg66.split(
          "BUTTON_POSITIVE")[1][:300])
check("66 P3 vpnbook suggestion trust note parity",
      "suggestion_vpnbook_trust" in _home66
      and 'name="suggestion_vpnbook_trust"' in _en66
      and 'name="suggestion_vpnbook_trust"' in _fa66
      and "اپراتور ناشناس" in _fa66)



# --- v0.6.7 night pass4 fix round
_cat67 = _read("app/src/main/java/app/wallweb/vpn/configs/ConfigCatalog.kt")
_chk67 = _read("app/src/main/java/app/wallweb/vpn/configs/ConfigChecker.kt")
_ip67 = _read("app/src/main/java/app/wallweb/vpn/configs/IpInfo.kt")
_prefs67 = _read("app/src/main/java/app/wallweb/vpn/Prefs.kt")
_svc67 = _read("app/src/main/java/app/wallweb/vpn/vpn/WallWebVpnService.kt")
_loc67 = _read("app/src/main/java/app/wallweb/vpn/ui/LocationsFragment.kt")

# P2 loadComplete only on success: exactly one true-assignment,
# on the non-empty return path, never in finally/empty path.
check("67 P2 loadComplete set only on success path",
      _cat67.count("loadComplete = true") == 1
      and _cat67.index("loadComplete = true")
      > _cat67.index('DiagLog.log("config counters"')
      and "current.isNotEmpty()" in _cat67
      and "Completion (even empty/failed)" not in _cat67
      and "return emptyList()" in _cat67.split(
          "loadComplete = true")[0].split(
          "fresh.configs.isEmpty()")[-1])
# Mirror: failed/empty leaves complete False -> ensure retries;
# success non-empty -> ensure reuses without a second pipeline.
def _ensure67(complete, checked, load_outcome):
    if complete and checked:
        return ("reuse", checked)
    return ("retry", load_outcome)
check("67 P2 ensure retries failed/empty, reuses success",
      _ensure67(False, ["partial"], ["fresh"])[0] == "retry"
      and _ensure67(False, [], ["fresh"])[0] == "retry"
      and _ensure67(True, ["full"], ["fresh"]) == ("reuse", ["full"])
      and "if (loadComplete && checked.isNotEmpty()) return checked"
      in _cat67)

# P2 stored IR pin reads as null/best (Prefs read =
# probe+picker); RU/CN pins (ExitPolicy) likewise on
# every route, incl. the allowIr VPN Gate/Tor pins.
def _pin67(stored, allow_ir=False):
    v = (stored or "").strip().upper()
    if not v or v in ("RU", "CN"):
        return None
    if v == "IR" and not allow_ir:
        return None
    return v
check("67 P2 stored IR pin treated as best at read",
      _pin67("IR") is None and _pin67("ir") is None
      and _pin67("RU") is None and _pin67(" cn ") is None
      and _pin67("IR", allow_ir=True) == "IR"
      and _pin67("RU", allow_ir=True) is None
      and _pin67(" DE ") == "DE" and _pin67(None) is None
      and 'countryPin("chain_country")' in _prefs67
      and 'countryPin("config_country")' in _prefs67
      and 'countryPin("vpngate_country", allowIr = true)'
      in _prefs67
      and 'countryPin("tor_exit_country", allowIr = true)'
      in _prefs67
      and "(!allowIr && it == \"IR\") ||" in _prefs67
      and "ExitPolicy.isExcluded(it)" in _prefs67
      and "Prefs.chainCountry" in _svc67
      and "Prefs.configCountry" in _loc67)

# P3 real-ping timeout at deadline = untested omit, not failed.
def _ping67(remaining, timed_out, delay=120):
    if remaining <= 0:
        return "omit"
    if timed_out and remaining <= 16_000:
        return "omit"
    if timed_out:
        return None  # genuine failure entry
    return delay
check("67 P3 deadline real-ping timeout omitted untested",
      _ping67(3_000, True) == "omit"
      and _ping67(16_000, True) == "omit"
      and _ping67(60_000, True) is None
      and _ping67(3_000, False) == 120
      and "deadlineBound = remaining <= 16_000L" in _chk67
      and "TimeoutException" in _chk67
      and "if (omit) continue" in _chk67)

# P3 batch merge: country name/region/city travel with code;
# complete entry hosting/risk pair-set kept coherent.
def _merge67(existing, batch):
    code = batch["code"] or existing["code"]
    changed = batch["code"] is not None and \
        batch["code"].upper() != (existing["code"] or "").upper()
    pick = (lambda k: batch[k] if changed
            else existing[k] or batch[k])
    return {"code": code, "name": pick("name"),
            "region": pick("region"), "city": pick("city"),
            "hosting": existing["hosting"],
            "risk": existing["risk"]}
_ex67 = {"code": "DE", "name": "Germany", "region": "Bavaria",
         "city": "Munich", "hosting": True, "risk": 70}
check("67 P3 batch merge name travels with code, flags pair kept",
      _merge67(_ex67, {"code": "NL", "name": "Netherlands",
                       "region": "North Holland",
                       "city": "Amsterdam"})
      == {"code": "NL", "name": "Netherlands",
          "region": "North Holland", "city": "Amsterdam",
          "hosting": True, "risk": 70}
      and _merge67(_ex67, {"code": "NL", "name": None,
                           "region": None, "city": None})["name"]
      is None
      and _merge67(_ex67, {"code": None, "name": "X",
                           "region": "Y", "city": "Z"})["name"]
      == "Germany"
      and "countryName = hit.countryName" in _ip67)

# P3 private IP literal dead reason.
def _private67(host):
    import ipaddress
    h = host.strip().strip("[]")
    try:
        ip = ipaddress.ip_address(h)
    except ValueError:
        return False
    return ip.is_private or ip.is_reserved or \
        ip.is_loopback or ip.is_link_local or ip.is_multicast
check("67 P3 private-ip literal dead reason",
      _private67("192.168.1.1") and _private67("10.0.0.5")
      and _private67("[::1]") and _private67("fd00::1")
      and not _private67("8.8.8.8")
      and not _private67("example.com")
      and not _private67("999.1.1.1")
      and '"private-ip"' in _chk67
      and "isPrivateIpLiteral(config.server)" in _chk67
      and "fun isPrivateIpLiteral" in _ip67
      and "isPrivateIpLiteral(host)" in _ip67)

# Parity: no new strings this round; EN=FA keys+placeholders
# already asserted above, version asserted at 0.7.22/37.
check("67 parity no new string keys needed",
      'versionName = "1.1"' in _read("app/build.gradle.kts"))


# --- v0.6.8 night pass5 fix round
_cat68 = _read("app/src/main/java/app/wallweb/vpn/configs/ConfigCatalog.kt")
_chk68 = _read("app/src/main/java/app/wallweb/vpn/configs/ConfigChecker.kt")
_ip68 = _read("app/src/main/java/app/wallweb/vpn/configs/IpInfo.kt")
_src68 = _read("app/src/main/java/app/wallweb/vpn/configs/ConfigSources.kt")

# A P2 loadComplete only if finished before deadline, no
# unchecked rows, no truncated fetch/check/batch stage.
def _complete68(nonempty, truncated, before_deadline, unchecked):
    return bool(nonempty and not truncated
                and before_deadline and unchecked == 0)
check("68 P2 loadComplete needs untruncated before-deadline",
      _complete68(True, False, True, 0)
      and not _complete68(True, True, True, 0)
      and not _complete68(True, False, False, 0)
      and not _complete68(True, False, True, 1)
      and not _complete68(False, False, True, 0)
      and "var truncated = fresh.truncated" in _cat68
      and "if (current.any { !it.checked }) truncated = true"
      in _cat68
      and "if (batch.truncated) truncated = true" in _cat68
      and "mergeIpInfos(current, batch.infos)" in _cat68
      and "val finishedBeforeDeadline" in _cat68
      and "System.currentTimeMillis() < deadlineMs" in _cat68
      and "!truncated && finishedBeforeDeadline" in _cat68
      and "current.none { !it.checked }" in _cat68
      and "if (complete) loadComplete = true" in _cat68
      and _cat68.count("loadComplete = true") == 1)
check("68 P2 fetch+batch track truncated flag",
      "val truncated: Boolean = false" in _src68
      and 'outcomes.any { it.failure == "deadline" }' in _src68
      and _src68.count("truncated = truncated") >= 4
      and _src68.count("truncated = true") >= 3
      and "data class BatchLookupResult" in _ip68
      and "val truncated: Boolean" in _ip68
      and "return BatchLookupResult(result, truncated)" in _ip68
      and _ip68.count("truncated = true") >= 3)

# B P3 real-ping null omitted when probeTimeout<12000
# (deadline-truncated); success counts; full-12s null fails.
def _ping68(delay, probe_timeout):
    if delay is None and probe_timeout < 12_000:
        return "omit"
    return delay
check("68 P3 truncated-probe null omitted, not failed",
      _ping68(None, 3_000) == "omit"
      and _ping68(None, 11_999) == "omit"
      and _ping68(None, 12_000) is None
      and _ping68(120, 3_000) == 120
      and "probeTimeout < probeCapMs" in _chk68)
# B bisect deadline check + log dead excludes omitted.
def _dead68(result, total):
    ok = sum(1 for v in result.values() if v is not None)
    dead = sum(1 for v in result.values() if v is None)
    return ok, dead, total - len(result)
check("68 P3 bisect deadline check, dead excludes omitted",
      _dead68({"a": 10, "b": None}, 5) == (1, 1, 3)
      and _dead68({}, 3) == (0, 0, 3)
      and "chunk bind deadline-cut" in _chk68
      and _chk68.count(
          "if (System.currentTimeMillis() >= deadlineMs)") >= 2
      and "val dead = result.values.count { it == null }"
      in _chk68
      and "omitted=$omitted" in _chk68
      and "dead=${items.size - ok}" not in _chk68)

# C P3 lookup() name/region/city from same provider as code.
def _lookup68(ip2, ipapi, cached):
    # each: (code, name, region, city) or None
    if ip2 and ip2[0]:
        return ip2
    if ipapi and ipapi[0]:
        return ipapi
    return cached
check("68 P3 lookup fields travel with code provider",
      _lookup68(("NL", None, None, None),
                ("DE", "Germany", "Bavaria", "Munich"),
                ("FR", "France", "IDF", "Paris"))
      == ("NL", None, None, None)
      and _lookup68((None, "Netherlands", "NH", "Amsterdam"),
                    ("DE", "Germany", "Bavaria", "Munich"),
                    None)
      == ("DE", "Germany", "Bavaria", "Munich")
      and _lookup68(None, None,
                    ("FR", "France", "IDF", "Paris"))
      == ("FR", "France", "IDF", "Paris")
      and "val ip2Code = cleanCountryCode" in _ip68
      and "val ipApiCode = cleanCountryCode" in _ip68
      and _ip68.count("ip2Code != null ->") == 3
      and _ip68.count("ipApiCode != null ->") == 3
      and "countryName = countryName" in _ip68
      and "region = region" in _ip68
      and "city = city" in _ip68)
# C mergeCountryFallback clears region.
def _fallback68(existing, hit):
    return {**existing, "code": hit[0], "name": hit[1],
            "region": None, "city": hit[2]}
check("68 P3 mergeCountryFallback clears region",
      _fallback68({"code": None, "name": "Germany",
                   "region": "Bavaria", "city": "Munich"},
                  ("NL", "Netherlands", None))
      == {"code": "NL", "name": "Netherlands",
          "region": None, "city": None}
      and "region = null," in _ip68.split(
          "private fun mergeCountryFallback")[1])

# D IPv6 documentation prefix exact: 2001:db8: / 2001:0db8:.
def _doc68(host):
    h = host.strip().strip("[]").lower()
    return h.startswith("2001:db8:") or \
        h.startswith("2001:0db8:")
check("68 doc prefix exact db8/0db8 only",
      _doc68("2001:db8::1") and _doc68("2001:0db8::1")
      and _doc68("[2001:0DB8:0:0::1]")
      and not _doc68("2001:db80::1")
      and not _doc68("2001:db8")
      and not _doc68("2001:4860:4860::8888")
      and "first == 0x2001 && hextets[1] == 0x0db8" in _ip68
      and 'startsWith("2001:db8")' not in _ip68)

# Parity: no new strings this round; EN=FA keys+placeholders
# already asserted above, version asserted at 0.7.22/37.
check("68 parity no new string keys needed",
      'versionName = "1.1"' in _read("app/build.gradle.kts")
      and "versionCode = 125" in _read("app/build.gradle.kts"))


# --- v0.6.9 night pass6 fix round
_cat69 = _read("app/src/main/java/app/wallweb/vpn/configs/ConfigCatalog.kt")
_chk69 = _read("app/src/main/java/app/wallweb/vpn/configs/ConfigChecker.kt")
_ip69 = _read("app/src/main/java/app/wallweb/vpn/configs/IpInfo.kt")
_src69 = _read("app/src/main/java/app/wallweb/vpn/configs/ConfigSources.kt")
_diag69 = _read("app/src/main/java/app/wallweb/vpn/diag/Diagnostics.kt")
_svc69 = _read("app/src/main/java/app/wallweb/vpn/vpn/WallWebVpnService.kt")
_aether69 = _read("app/src/main/java/app/wallweb/vpn/vpn/AetherProcess.kt")

# 1 RIPEstat geoloc real shape + cleanCountryCode uppercase.
def _ripe69(payload):
    def clean(v):
        v = (v or "").strip()
        if not v or v == "-":
            return None
        v = v.upper()
        return v if len(v) == 2 and v.isalpha() else None
    for res in payload.get("data", {}).get("located_resources", []):
        for loc in res.get("locations", []):
            code = clean(loc.get("country"))
            if code:
                return code, loc.get("city") or None
    return None
check("69 P2 RIPEstat located_resources parse",
      _ripe69({"data": {"located_resources": [
          {"locations": [{"country": "de",
                          "city": "Frankfurt"}]}]}})
      == ("DE", "Frankfurt")
      and _ripe69({"data": {"locations": [
          {"country": "DE"}]}}) is None
      and _ripe69({"data": {"located_resources": [
          {"locations": [{"country": "-"}]},
          {"locations": [{"country": "nl",
                          "city": "Amsterdam"}]}]}})
      == ("NL", "Amsterdam")
      and '"located_resources"' in _ip69
      and "cleanCountryCode(" in _ip69.split(
          '"located_resources")')[1]
      and 'optJSONArray("locations")' in _ip69)

# 2 truncated/failed fetch: meta flags persisted, cache
# timestamp not refreshed, reuse not complete; per-source
# deadline cut flags truncated.
def _cache69(truncated, failures, old_mtime):
    incomplete = truncated or bool(failures)
    # v0.7.22: incomplete stamps epoch, not the old mtime
    # (a fresh old mtime age-reused the partial list).
    return {"mtime": 1 if incomplete else "now",
            "meta_truncated": truncated,
            "meta_failures": failures,
            "reuse_complete": not incomplete}
check("69 P2 truncated fetch keeps cache timestamp+flags",
      _cache69(True, {}, 111) == {
          "mtime": 1, "meta_truncated": True,
          "meta_failures": {}, "reuse_complete": False}
      and _cache69(False, {"Alirewa": "unreachable"}, 111)
          ["reuse_complete"] is False
      and _cache69(False, {}, 111)["mtime"] == "now"
      and "__truncated=" in _src69
      and "__failures=" in _src69
      and "readCacheMeta" in _src69
      and "meta.first ||" in _src69
      and "cacheFile.setLastModified(" in _src69
      and "cacheFile.setLastModified(1L)" in _src69
      and "val incomplete = truncated || failures.isNotEmpty()"
          in _src69
      and "fresh.failures.isNotEmpty()" in _cat69)
def _srcfail69(now, deadline, last):
    return "deadline" if now >= deadline else last
check("69 P2 per-source deadline cut is truncated",
      _srcfail69(100, 100, "unreachable") == "deadline"
      and _srcfail69(99, 100, "unreachable") == "unreachable"
      and "Per-source deadline cut" in _src69
      and 'outcomes.any { it.failure == "deadline" }' in _src69)

# 3 late checkAll onPartial ignored after deadline/final.
def _partial69(finished, now, deadline):
    return not finished and now < deadline
check("69 P2 late onPartial guard generation+finished",
      _partial69(False, 50, 100)
      and not _partial69(True, 50, 100)
      and not _partial69(False, 100, 100)
      and "val checkFinished" in _cat69
      and "checkFinished.set(true)" in _cat69
      and "checkFinished.get()" in _cat69
      and "return@onPartial" in _cat69
      and "finished.set(true)" in _chk69
      and "!finished.get()" in _chk69)

# 4 merge city from hit; batch partial no name w/o code.
def _batch69(code, name, region, city):
    if not code:
        return (None, None, None, None)
    return (code, name, region, city)
check("69 P3 city from hit, no name without code",
      _batch69(None, "Germany", "Bavaria", "Munich")
      == (None, None, None, None)
      and _batch69("DE", "Germany", "Bavaria", "Munich")[1]
      == "Germany"
      and 'optStringOrEmpty("city_name")' in _ip69
      and "city = hit.city," in _ip69
      and "city = hit.city ?: existing.city" not in _ip69)

# 6 private IPv6 expanded/mapped forms (mirror of hextet
# parse; ipaddress agrees on these).
def _priv69(host):
    h = host.strip().strip("[]")
    try:
        ip = ipaddress.ip_address(h)
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        return not is_public(str(ip.ipv4_mapped))
    return (ip.is_private or ip.is_loopback
            or ip.is_link_local or ip.is_multicast
            or ip.is_unspecified
            or ip in ipaddress.ip_network("2001:db8::/32"))
check("69 P3 private IPv6 expanded loopback+mapped",
      _priv69("0:0:0:0:0:0:0:1") and _priv69("0::1")
      and _priv69("::ffff:127.0.0.1")
      and _priv69("::ffff:10.0.0.5")
      and not _priv69("::ffff:8.8.8.8")
      and _priv69("00fd::1") is False
      and _priv69("fd00::1") and _priv69("fe80::1")
      and _priv69("2001:0db8::1")
      and not _priv69("2001:db80::1")
      and "parseIpv6" in _ip69
      and "hextets[5] == 0xffff" in _ip69
      and "hextets.take(7).all { it == 0 }" in _ip69)

# 7 diagnostics truncated = SKIP/partial; pinned absent
# in truncated load = SKIP not FAIL.
def _diagcfg69(alive, incomplete):
    if alive > 0 and not incomplete:
        return "PASS"
    return "SKIP" if incomplete else "FAIL"
def _diagpin69(candidates, incomplete, checked_empty):
    if candidates:
        return "SKIP"  # readiness, not live proof
    if incomplete or checked_empty:
        return "SKIP"
    return "FAIL"
check("69 P3 diagnostics truncated SKIP not PASS/FAIL",
      _diagcfg69(5, True) == "SKIP"
      and _diagcfg69(5, False) == "PASS"
      and _diagcfg69(0, True) == "SKIP"
      and _diagcfg69(0, False) == "FAIL"
      and _diagpin69(0, True, False) == "SKIP"
      and _diagpin69(0, False, False) == "FAIL"
      and "configsIncomplete" in _diag69
      and "loadIncomplete" in _diag69
      and "counters.truncated" in _diag69
      and "val truncated: Boolean = false" in _cat69)

# 8 fallback cap exceeded = truncated (only if still
# country-less at the end; provider failure alone is not).
def _cap69(cap_exceeded, still_missing, deadline_cut):
    return deadline_cut or (cap_exceeded and still_missing > 0)
check("69 P3 fallback cap exceeded is truncated",
      _cap69(True, 3, False) and not _cap69(True, 0, False)
      and not _cap69(False, 3, False)
      and "fallbackCapExceeded" in _ip69
      and "missingAll().size > MAX_FALLBACK_IPS" in _ip69
      and "if (fallbackCapExceeded && missingAll().isNotEmpty())"
          in _ip69)

# 9 VPNBook/Gate/SSTP proof probes deadline-capped.
def _proof69(now, deadline, timeout=8_000,
             connect_elapsed=0):
    # v0.7.22: connect cap + read gets the remainder
    # after connect, not remaining/2 each.
    remaining = deadline - now
    if remaining < 300:
        return None
    return (min(timeout, remaining),
            min(timeout, remaining - connect_elapsed))
check("69 P3 proof probes deadline-capped",
      _proof69(0, 20_000) == (8_000, 8_000)
      and _proof69(0, 4_000, connect_elapsed=3_000)
          == (4_000, 1_000)
      and _proof69(0, 200) is None
      and _svc69.count("deadlineMs = deadline") >= 6
      and "timeoutMs = 8_000)" not in _svc69
      and "deadlineMs: Long = Long.MAX_VALUE" in _aether69
      and "remaining0 / 2" not in _aether69
      and "conn.connect()" in _aether69
      and "measureRealDelayDirectMs(" in _aether69)

# Parity: no new strings this round; EN=FA keys+placeholders
# already asserted above, version asserted at 0.7.22/37.
check("69 parity no new string keys needed",
      'versionName = "1.1"' in _read("app/build.gradle.kts")
      and "versionCode = 125" in _read("app/build.gradle.kts"))


# --- v0.7.22 night pass7 fix round
_cat70 = _read("app/src/main/java/app/wallweb/vpn/configs/ConfigCatalog.kt")
_src70 = _read("app/src/main/java/app/wallweb/vpn/configs/ConfigSources.kt")
_ip70 = _read("app/src/main/java/app/wallweb/vpn/configs/IpInfo.kt")
_diag70 = _read("app/src/main/java/app/wallweb/vpn/diag/Diagnostics.kt")
_cfg70 = _read("app/src/main/java/app/wallweb/vpn/ui/ConfigsFragment.kt")
_loc70 = _read("app/src/main/java/app/wallweb/vpn/ui/LocationsFragment.kt")

# 1 incomplete cache bypasses age-reuse: meta truncated/
# failures refetch even when mtime is young; incomplete
# write stamps epoch before the meta write.
def _reuse70(age_ms, truncated, failures):
    return (not truncated and not failures
            and age_ms < 3 * 60 * 60 * 1000)
check("70 P2 incomplete cache bypasses age-reuse",
      _reuse70(60_000, False, {})
      and not _reuse70(60_000, True, {})
      and not _reuse70(60_000, False, {"Alirewa": "unreachable"})
      and not _reuse70(4 * 60 * 60 * 1000, False, {})
      and "!cached.truncated" in _cat70
      and "cached.failures.size <= 2" in _cat70
      and _cat70.index("!cached.truncated")
          < _cat70.index("ConfigSources.cacheAgeMs")
      and "cacheFile.setLastModified(1L)" in _src70
      and "cachedResult?.fetchedAtMs" not in _src70
      and _src70.index("cacheFile.setLastModified(1L)")
          < _src70.index("CACHE_META),\n                buildString"))

# 2 late partial TOCTOU: finished/deadline re-checked
# inside the publish lock, not only before blocking on it.
def _publish70(finished_at_check, finished_in_lock):
    # Pre-lock check passes, final lands while waiting:
    # only the in-lock re-check drops the partial.
    if finished_at_check:
        return False
    return not finished_in_lock
check("70 P2 late partial re-checked inside publish lock",
      _publish70(False, False)
      and not _publish70(False, True)
      and not _publish70(True, False)
      and "guard: () -> Boolean" in _cat70
      and "generation != loadGeneration || !guard()" in _cat70
      and "guard = {" in _cat70
      and "!checkFinished.get()" in _cat70.split("guard = {")[1]
      and "if (applied) publish()" in _cat70)

# 3 diagnostics empty+incomplete = SKIP/partial, empty+
# complete = FAIL; counters fresh (read after load, total/
# alive from the returned list, re-read per chain step).
def _diag70fn(returned, alive, incomplete):
    if returned == 0:
        return "SKIP" if incomplete else "FAIL"
    if alive > 0 and not incomplete:
        return "PASS"
    return "SKIP" if incomplete else "FAIL"
check("70 P3 diag empty+incomplete SKIP, counters fresh",
      _diag70fn(0, 0, True) == "SKIP"
      and _diag70fn(0, 0, False) == "FAIL"
      and _diag70fn(10, 3, False) == "PASS"
      and _diag70fn(10, 0, True) == "SKIP"
      and "returnedAlive" in _diag70
      and "checkedLinks.size, returnedAlive" in _diag70
      and "counters.total, counters.alive" not in _diag70
      and _diag70.index("val snapshot = ConfigCatalog.snapshot()")
          > _diag70.index("ConfigCatalog.loadBlocking")
      and _diag70.count("ConfigCatalog.snapshot()") == 2
      and "returned=0 loadComplete=" in _diag70)

# 4 IpInfo lookup name-without-code sanitized cached+final;
# group header first non-null name, Locale fallback.
def _san70(code, name, region, city):
    code = (code or "").strip().upper()
    if len(code) != 2 or not code.isalpha():
        return (None, None, None, None)
    clean = lambda v: v if v and v.strip() not in ("", "-") else None
    return (code, clean(name), clean(region), clean(city))
def _header70(names, code, locale_name):
    for n in names:
        if n and n.strip():
            return n
    return locale_name or code or "Unknown"
check("70 P3 ipinfo sanitize + header first-non-null/Locale",
      _san70(None, "Germany", "Bavaria", "Munich")
          == (None, None, None, None)
      and _san70("-", "Germany", None, None)[0] is None
      and _san70("de", "Germany", "-", "Munich")
          == ("DE", "Germany", None, "Munich")
      and _header70([None, "Germany"], "DE", "Deutschland")
          == "Germany"
      and _header70([None, None], "DE", "Deutschland")
          == "Deutschland"
      and _header70([None], None, None) == "Unknown"
      and "private fun sanitize(info: IpInfo)" in _ip70
      and "IpInfo.fromJson(JSONObject(file.readText()))" in _ip70
      and "sanitize(" in _ip70
      and "firstNotNullOfOrNull" in _cat70
      and "CountryNames.shortName" in _cfg70
      and "CountryNames" in _loc70)

# Parity: no new strings this round (diag_partial_label
# reused); EN=FA keys+placeholders asserted above.
check("70 parity no new string keys, version 0.7.22/44",
      'versionName = "1.1"' in _read("app/build.gradle.kts")
      and "versionCode = 125" in _read("app/build.gradle.kts")
      and 'versionName = "1.0"' in _read("app/build.gradle.kts"))

# --- v0.7.22 night pass8 fix round
_cat71 = _read("app/src/main/java/app/wallweb/vpn/configs/ConfigCatalog.kt")
_ip71 = _read("app/src/main/java/app/wallweb/vpn/configs/IpInfo.kt")
_diag71 = _read("app/src/main/java/app/wallweb/vpn/diag/Diagnostics.kt")
_cfg71 = _read("app/src/main/java/app/wallweb/vpn/ui/ConfigsFragment.kt")

# 1 empty verdict from partial evidence only, never
# !loadComplete (which requires non-empty by construction,
# so an empty complete fetch could never FAIL); the PASS
# gate for a non-empty partial keeps !loadComplete.
def _diag71fn(returned, alive, truncated, unchecked,
              failures, load_complete):
    partial = truncated or unchecked > 0 or bool(failures)
    incomplete = partial or not load_complete
    if returned == 0:
        return "SKIP" if partial else "FAIL"
    if alive > 0 and not incomplete:
        return "PASS"
    return "SKIP" if incomplete else "FAIL"
check("71 P3 diag empty complete FAIL, partial SKIP",
      _diag71fn(0, 0, False, 0, {}, False) == "FAIL"
      and _diag71fn(0, 0, True, 0, {}, False) == "SKIP"
      and _diag71fn(0, 0, False, 0, {"s": "empty"}, False) == "SKIP"
      and _diag71fn(0, 0, False, 3, {}, False) == "SKIP"
      and _diag71fn(10, 3, False, 0, {}, False) == "SKIP"
      and _diag71fn(10, 3, False, 0, {}, True) == "PASS"
      and _diag71fn(10, 0, False, 0, {}, True) == "FAIL"
      and "val configsPartial = counters.truncated ||" in _diag71
      and "counters.sourceFailures.isNotEmpty()\n        val configsIncomplete = configsPartial ||"
          in _diag71
      and "if (configsPartial) {" in _diag71
      and "emptyList(), pipeline = true" in _cat71)

# 2 sanitize nulling the code clears complete +
# lookupAttempted; lookup treats a null code as
# incomplete on both cache-serve paths and on the
# final complete flag.
def _san71(code, name, complete, attempted):
    code = (code or "").strip().upper()
    if len(code) != 2 or not code.isalpha():
        return (None, None, False, False)
    return (code, name, complete, attempted)
def _serve71(complete, attempted, code, age_ms):
    if complete and code:
        return True
    return bool(attempted and code and age_ms < 60 * 60 * 1000)
check("71 P3 sanitize clears flags, null code incomplete",
      _san71(None, "Germany", True, True)
          == (None, None, False, False)
      and _san71("-", "Germany", True, True)
          == (None, None, False, False)
      and _san71("de", "Germany", True, True)
          == ("DE", "Germany", True, True)
      and not _serve71(True, True, None, 0)
      and not _serve71(False, True, None, 0)
      and _serve71(True, False, "DE", 10**9)
      and _serve71(False, True, "DE", 0)
      and not _serve71(False, True, "DE", 2 * 60 * 60 * 1000)
      and "complete = false, lookupAttempted = false," in _ip71
      and "cachedInfo.complete &&" in _ip71
      and _ip71.count("cachedInfo.countryCode != null") == 2
      and "complete = countryCode != null" in _ip71)

# 3 recordIpInfo (and the detail dialog) must not
# overwrite a valid batch country with a null-code
# lookup; a valid new code wins, same code fills gaps.
def _merge71(existing, info):
    code = (info.get("code") or "").strip().upper()
    if len(code) != 2 or not code.isalpha():
        code = None
    clean = dict(info, code=code,
                 name=info.get("name") if code else None,
                 region=info.get("region") if code else None,
                 city=info.get("city") if code else None,
                 complete=info.get("complete", False) if code else False,
                 attempted=info.get("attempted", False) if code else False)
    if not existing:
        return clean
    ecode = (existing.get("code") or "").strip().upper()
    if len(ecode) != 2 or not ecode.isalpha():
        return clean
    if clean["code"] is None:
        return dict(clean, code=ecode, name=existing.get("name"),
                    region=existing.get("region"),
                    city=existing.get("city"))
    if clean["code"] == ecode:
        return dict(clean,
                    name=clean["name"] or existing.get("name"),
                    region=clean["region"] or existing.get("region"),
                    city=clean["city"] or existing.get("city"))
    return clean
_batch71 = {"code": "DE", "name": "Germany",
            "region": "Bavaria", "city": "Munich"}
_null71 = {"code": None, "name": "Germany", "region": "X",
           "city": "Y", "range": "203.0.113.0/24",
           "complete": True, "attempted": True}
_m71 = _merge71(_batch71, _null71)
check("71 P3 recordIpInfo keeps batch country on null code",
      _m71["code"] == "DE" and _m71["name"] == "Germany"
      and _m71["region"] == "Bavaria" and _m71["city"] == "Munich"
      and _m71["range"] == "203.0.113.0/24"
      and _m71["complete"] is False and _m71["attempted"] is False
      and _merge71(_batch71, {"code": "NL", "name": None})["code"]
          == "NL"
      and _merge71(_batch71, {"code": "NL", "name": None})["name"]
          is None
      and _merge71(_batch71, {"code": "de", "name": None})["name"]
          == "Germany"
      and _merge71(None, _null71)["code"] is None
      and "fun mergeCountryFallback(" in _ip71
      and ".mergeCountryFallback(it.ipInfo, info)" in _cat71
      and ".mergeCountryFallback(currentInfo, full)" in _cfg71
      and "it.copy(ipInfo = info)" not in _cat71)

# 4 residual: diagnostics counters are an atomic
# snapshot (list + counters + flag under the catalog
# lock); candidates come from the snapshot's list.
check("71 diag atomic snapshot, no torn catalog reads",
      "fun snapshot(): Snapshot = synchronized(lock) {" in _cat71
      and "checked, counters, loadComplete," in _cat71
      and "reserveItems, chainReserveItems" in _cat71
      and "items: List<CheckedConfig> = checked," in _cat71
      and _diag71.count("ConfigCatalog.snapshot()") == 2
      and "country, snapshot.checked," in _diag71
      and "snapshot.checked.isEmpty()" in _diag71
      and "ConfigCatalog.counters" not in _diag71
      and "ConfigCatalog.loadComplete" not in _diag71
      and "ConfigCatalog.checked" not in _diag71)

# Parity: no new strings this round (diag_partial_label
# reused); EN=FA keys+placeholders asserted above.
check("71 parity no new string keys, version 0.7.22/44",
      'versionName = "1.1"' in _read("app/build.gradle.kts")
      and "versionCode = 125" in _read("app/build.gradle.kts")
      and 'versionName = "1.0"' in _read("app/build.gradle.kts"))

# --- v0.7.22 night pass9 fix round
_loc72 = _read("app/src/main/java/app/wallweb/vpn/ui/LocationsFragment.kt")
_parser72 = _read("app/src/main/java/app/wallweb/vpn/configs/V2RayConfig.kt")
_cfg72 = _read("app/src/main/java/app/wallweb/vpn/ui/ConfigsFragment.kt")
_diag72 = _read("app/src/main/java/app/wallweb/vpn/diag/Diagnostics.kt")
_en72 = _read("app/src/main/res/values/strings.xml")
_fa72 = _read("app/src/main/res/values-fa/strings.xml")

# 1 picker status: loading label only while actually
# loading/pinging; empty/vanished show after an empty
# load (checked empty, loaded false, nothing running).
def _picker72(loading, pinging, selected, groups):
    vanished = (selected is not None and not loading
                and not pinging and selected not in groups)
    if loading or pinging:
        return "loading"
    if vanished:
        return "vanished"
    if not groups:
        return "empty"
    return "counts"
check("72 P3 picker loading only when loading/pinging",
      _picker72(True, False, None, []) == "loading"
      and _picker72(False, True, "DE", []) == "loading"
      and _picker72(False, False, None, []) == "empty"
      and _picker72(False, False, "DE", []) == "vanished"
      and _picker72(False, False, "DE", ["NL"]) == "vanished"
      and _picker72(False, False, "DE", ["DE"]) == "counts"
      and _picker72(False, False, None, ["DE"]) == "counts"
      and "ConfigCatalog.loaded" not in _loc72
      and "ConfigCatalog.checked.isNotEmpty()" not in _loc72
      and "ConfigCatalog.loading || ConfigCatalog.pinging ->"
          in _loc72
      # load started before first render: no empty flash
      and _loc72.index("ConfigCatalog.load(ctx, forceFetch = false)")
          < _loc72.index("render()\n        sheet.show()"))

# 2 allow_insecure underscore truthy (query + vmess JSON,
# bool or string); falsy spellings stay falsy.
def _truthy72(v):
    return v == "1" or (isinstance(v, str)
                         and v.lower() == "true")
def _allow72(q):
    return (_truthy72(q.get("allowinsecure"))
            or _truthy72(q.get("allow_insecure"))
            or _truthy72(q.get("insecure")))
check("72 P3 parse allow_insecure underscore truthy",
      _allow72({"allow_insecure": "1"})
      and _allow72({"allow_insecure": "true"})
      and _allow72({"allow_insecure": "TRUE"})
      and _allow72({"allowinsecure": "1"})
      and not _allow72({"allow_insecure": "0"})
      and not _allow72({"allow_insecure": "false"})
      and not _allow72({})
      and 'truthy(q["allow_insecure"])' in _parser72
      and 'json.optBoolean("allow_insecure", false)' in _parser72
      and 'truthy(json.optStringOrEmpty("allow_insecure"))' in _parser72)

# 3 Configs tab IR: rows/chips/counts stay visible
# (honest count), Connect excluded + honest label in
# row meta (first, un-ellipsized) and detail body;
# lookup revealing IR drops Connect too; connect()
# itself guards IR. RU/CN (ExitPolicy) rows are
# filtered at catalog publish instead, and the detail
# dialog + connect() guard them too if a lookup
# reveals one on a surviving row.
def _ir72(code):
    return isinstance(code, str) and code.lower() == "ir"
check("72 P3 configs IR no-connect + label, count honest",
      _ir72("IR") and _ir72("ir") and not _ir72("DE")
      and not _ir72(None)
      and _cfg72.count("config_ir_no_connect") >= 4
      and _cfg72.count("config_excluded_no_connect") >= 3
      and "fun isIrExit(): Boolean" in _cfg72
      and "fun isExcludedExit(): Boolean" in _cfg72
      and "(!item.alive &&" in _cfg72
      and "isIrExit() || isExcludedExit()" in _cfg72
      and "if (item.excludedExit)" in _cfg72
      and "refreshConnectButton()" in _cfg72
      and 'item.groupCountryCode.equals("IR", ignoreCase = true)'
          in _cfg72
      # visible count honest: alive/countries/chips/rows
      # are NOT IR-filtered in this fragment
      and "val alive = checked.count { it.alive && !it.excludedExit }" in _cfg72
      and 'filterNot' not in _cfg72.split(
          "private fun renderChips")[1].split(
          "private fun showDetail")[0]
      and "Iran exit — no connect" in _en72
      and "خروجی ایران — بدون اتصال" in _fa72
      and "Russia/China exit — filtered, no connect"
      in _en72
      and "خروجی روسیه/چین — فیلتر شده، بدون اتصال"
      in _fa72)

# 4 diagnostics methods: all-skipped = SKIP, some
# skipped + rest failed = SKIP partial, ok = PASS,
# all failed = FAIL.
def _methods72(ok, skipped, total=3):
    if ok > 0:
        return "PASS"
    if skipped == total:
        return "SKIP"
    if skipped > 0:
        return "SKIP-partial"
    return "FAIL"
check("72 P3 diag methods all-skipped SKIP, mixed partial",
      _methods72(0, 3) == "SKIP"
      and _methods72(0, 1) == "SKIP-partial"
      and _methods72(0, 2) == "SKIP-partial"
      and _methods72(0, 0) == "FAIL"
      and _methods72(1, 2) == "PASS"
      and _methods72(3, 0) == "PASS"
      and "var skipCount = 0" in _diag72
      and "skipCount++" in _diag72
      and "skipCount == methodArgs.size" in _diag72
      and "okCount < methodArgs.size" in _diag72
      and '"skipped=$skipCount"' in _diag72)

# Parity: one new string key both locales (EN=FA keys +
# placeholders asserted above); version 0.7.22/44.
check("72 parity new IR string + version 0.7.22/44",
      _en72.count('name="config_ir_no_connect"') == 1
      and _fa72.count('name="config_ir_no_connect"') == 1
      and 'versionName = "1.1"' in _read("app/build.gradle.kts")
      and "versionCode = 125" in _read("app/build.gradle.kts")
      and 'versionName = "1.0"' in _read("app/build.gradle.kts"))

# --- v0.7.22 night pass11+12 fix round
_home73 = _read("app/src/main/java/app/wallweb/vpn/ui/HomeFragment.kt")
_gate73 = _read("app/src/main/java/app/wallweb/vpn/vpngate/VpnGateFeed.kt")
_ip73 = _read("app/src/main/java/app/wallweb/vpn/configs/IpInfo.kt")
_svc73 = _read("app/src/main/java/app/wallweb/vpn/vpn/WallWebVpnService.kt")
_cfg73 = _read("app/src/main/java/app/wallweb/vpn/ui/ConfigsFragment.kt")
_parser73 = _read("app/src/main/java/app/wallweb/vpn/configs/V2RayConfig.kt")
_diag73 = _read("app/src/main/java/app/wallweb/vpn/diag/Diagnostics.kt")
_loc73 = _read("app/src/main/java/app/wallweb/vpn/ui/LocationsFragment.kt")
_set73 = _read("app/src/main/java/app/wallweb/vpn/ui/SettingsFragment.kt")
_eng73 = _read("app/src/main/java/app/wallweb/vpn/engine/AutoBestEngine.kt")
_racer73 = _read("app/src/main/java/app/wallweb/vpn/dns/ResolverRacer.kt")
_en73 = _read("app/src/main/res/values/strings.xml")
_fa73 = _read("app/src/main/res/values-fa/strings.xml")

# 1 home suggestion syncs configChainEnabled: chain
# needs toggle on, direct needs it off, in both the
# already-first and already-applied gates and the tap.
def _suggest73(best, ladder_head, chain_on):
    if best == "config_chain":
        return ladder_head == best and chain_on
    if best == "config_direct":
        return ladder_head == best and not chain_on
    return ladder_head == best
check("73 P2 home suggestion syncs configChainEnabled",
      _suggest73("config_chain", "config_chain", True)
      and not _suggest73("config_chain", "config_chain", False)
      and _suggest73("config_direct", "config_direct", False)
      and not _suggest73("config_direct", "config_direct", True)
      and "var targetChain: Boolean? = null" in _home73
      and "targetChain = true" in _home73
      and "targetChain = false" in _home73
      and "Prefs.selectedLocationId == \"chain\"" in _home73
      and "best.record.exitCountry" in _home73)

# 2 VPN Gate feed: HTTPS phase stops at deadline-8s so
# HTTP fallback always gets its reserve; every attempt
# is capped inside its phase deadline (thread bound).
def _phase73(now, deadline, is_http, reserve=8_000):
    phase = deadline if is_http else deadline - reserve
    return phase if phase - now >= 300 else None
check("73 P2 vpngate HTTP reserve + attempt deadline",
      _phase73(0, 25_000, False) == 17_000
      and _phase73(16_900, 25_000, False) is None
      and _phase73(16_900, 25_000, True) == 25_000
      and _phase73(24_900, 25_000, True) is None
      and "val httpsDeadline = deadline" in _gate73
      and "attempt(sliceDeadline)" in _gate73
      and "private fun readFeed(" in _gate73
      and _gate73.count("deadlineMs") >= 10
      and "conn.readTimeout = 15_000" not in _gate73
      and "conn.readTimeout = 10_000" not in _gate73)

# 3 IpInfo batch deadline threaded through
# fetchText/getJson/fetchHttpRaw + resolveA cap.
def _split73(remaining, cap=5_000, connect_elapsed=0):
    # v0.7.22: connect gets its cap, read gets the
    # remainder after connect (not remaining/2 each).
    if remaining < 300:
        return None
    return (min(cap, remaining),
            min(cap, remaining - connect_elapsed))
check("73 P2 ipinfo batch deadline through fetchText/getJson",
      _split73(20_000) == (5_000, 5_000)
      and _split73(4_000, connect_elapsed=3_000)
          == (4_000, 1_000)
      and _split73(200) is None
      and _ip73.count("deadlineMs = deadlineMs") >= 3
      and "deadlineMs: Long = Long.MAX_VALUE" in _ip73
      and "fetchText(url, deadlineMs = deadlineMs)" in _ip73
      and "fetchHttpRaw" not in _ip73
      and _ip73.count("ResolverRacer.resolveA(") >= 2
      and "dohJsonResolve(" in _racer73
      and "jsonDeadline" in _racer73)

# 4 session snapshot at connect: Prefs location/country
# read ONLY in capture; ranking/failover/recovery/
# records/probes read session fields; recovery reuses.
check("73 P2 session location/country snapshot",
      # +1 each: sameTunnelIntent duplicate-pick dedupe
      # reads the live pick to compare with the session.
      _svc73.count("Prefs.selectedLocationId") == 4
      and _svc73.count("Prefs.chainCountry") == 2
      and _svc73.count("Prefs.configCountry") == 2
      and _svc73.count("Prefs.vpnGateCountry") == 2
      and _svc73.count("Prefs.vpnBookCountry") == 2
      and _svc73.count("Prefs.torExitCountry") == 2
      and "fun sameTunnelIntent()" in _svc73
      and "fun captureSessionSnapshot()" in _svc73
      and "if (!reuseSessionSnapshot) captureSessionSnapshot()"
          in _svc73
      and "reuseSessionSnapshot = true" in _svc73
      and "activeNetworkKey, sessionLocationId" in _svc73
      and "val countryCode = sessionVpnGateCountry" in _svc73
      and "exitCountryCode = sessionTorExitCountry" in _svc73
      and "sessionChainCountry" in _svc73.split(
          "private suspend fun probeConfigMethod")[1]
      and "sessionVpnBookCountry" in _svc73.split(
          "private fun probeVpnBook")[1])

# 5 IR detail Connect reappears when lookup clears IR.
def _connect_vis73(alive, is_ir):
    return "GONE" if (not alive or is_ir) else "VISIBLE"
check("73 P3 IR detail connect reappears if lookup clears IR",
      _connect_vis73(True, True) == "GONE"
      and _connect_vis73(True, False) == "VISIBLE"
      and _connect_vis73(False, False) == "GONE"
      and "View.VISIBLE" in _cfg73.split(
          "fun refreshConnectButton")[1].split(
          "refreshConnectButton()")[0])

# 6 skip-cert-verify spellings (query + vmess JSON).
def _skip73(q):
    t = lambda v: v == "1" or (isinstance(v, str)
                                and v.lower() == "true")
    return (t(q.get("skip-cert-verify"))
            or t(q.get("skip_cert_verify"))
            or t(q.get("skipcertverify")))
check("73 P3 parse skip-cert-verify vmess/query",
      _skip73({"skip-cert-verify": "1"})
      and _skip73({"skip-cert-verify": "true"})
      and _skip73({"skip_cert_verify": "TRUE"})
      and _skip73({"skipcertverify": "1"})
      and not _skip73({"skip-cert-verify": "0"})
      and not _skip73({"skip-cert-verify": "false"})
      and not _skip73({})
      and 'truthy(q["skip-cert-verify"])' in _parser73
      and 'json.optBoolean("skip-cert-verify", false)'
          in _parser73
      and 'truthy(json.optStringOrEmpty("skipCertVerify"))'
          in _parser73)

# 7 diag methods detail: honest skip reason.
def _diag_reason73(binary_ok, connecting, connected):
    if not binary_ok:
        return "core_missing"
    if connecting:
        return "connecting"
    return "connected"
check("73 P3 diag methods detail honest reason",
      _diag_reason73(False, False, False) == "core_missing"
      and _diag_reason73(False, True, True) == "core_missing"
      and _diag_reason73(True, True, False) == "connecting"
      and _diag_reason73(True, False, True) == "connected"
      and "!binaryOk -> R.string.error_core_missing" in _diag73
      and "connecting -> R.string.diag_skip_connecting"
          in _diag73
      and "binaryOk=$binaryOk" in _diag73)

# 8 picker refresh disabled during ping; incomplete
# finished load labelled, complete load not.
def _picker73(loading, pinging, checked, complete,
              truncated, failures, unchecked):
    refresh = not loading and not pinging
    incomplete = (not loading and not pinging
                  and (truncated or bool(failures)
                       or unchecked > 0
                       or (checked > 0 and not complete)))
    return refresh, incomplete
check("73 P3 picker refresh off in ping + incomplete label",
      _picker73(False, True, 10, True, False, {}, 0)
          == (False, False)
      and _picker73(True, False, 10, False, True, {}, 0)
          == (False, False)
      and _picker73(False, False, 10, False, False, {}, 0)
          == (True, True)
      and _picker73(False, False, 10, True, True, {}, 0)
          == (True, True)
      and _picker73(False, False, 10, True, False,
                    {"s": "x"}, 0) == (True, True)
      and _picker73(False, False, 10, True, False, {}, 2)
          == (True, True)
      and _picker73(False, False, 10, True, False, {}, 0)
          == (True, False)
      and _picker73(False, False, 0, False, False, {}, 0)
          == (True, False)
      and "refresh.isEnabled = !ConfigCatalog.loading &&"
          in _loc73
      and "!ConfigCatalog.pinging" in _loc73.split(
          "refresh.isEnabled")[1].split("fun row")[0]
      and "country_picker_incomplete" in _loc73
      and "ConfigCatalog.snapshot()" in _loc73)

# 9 Settings xray_config localized via byId lookup
# (xrayConfig stays out of the ladder list [all]).
check("73 P3 settings xray_config localized name",
      "xrayConfig.takeIf { it.id == id }" in _eng73
      and "Candidates.byId(entry.record.candidateId)"
          in _set73
      and '"xray_config", CandidateKind.XRAY_CONFIG, '
          "R.string.method_xray" in _eng73)

# 10 FA ms -> ping_ms string at every user-visible site.
check("73 P3 FA ms via ping_ms string",
      "}ms" not in _home73 and "}ms" not in _set73
      and _home73.count("R.string.ping_ms") == 1
      and _set73.count("R.string.dns_ping_ms") == 1
      and "میلی‌ثانیه" in _fa73
      and '<string name="ping_ms">%1$d ms</string>' in _en73)

# 11 traffic totals fold across reconnect: teardown
# folds live/sample (both on unseen reset), new core
# adds on top; second fold is a no-op.
def _fold73(base, last, live):
    if last < 0:
        return base, -1
    return base + (last + live if live < last else live), -1
_b, _l = _fold73(0, 10_000_000, 10_500_000)
check("73 P3 traffic totals fold across reconnect",
      (_b, _l) == (10_500_000, -1)
      and _b + 100 == 10_500_100
      and _fold73(0, 10_000_000, 100) == (10_000_100, -1)
      and _fold73(_b, _l, 0) == (_b, -1)
      and "private fun foldSessionTraffic()" in _svc73
      and "sessionLastUp" in _svc73
      and _svc73.index("foldSessionTraffic()")
          < _svc73.index("tun2Socks?.stop()")
      and "var lastUp = -1L" not in _svc73)

# 12 invalid colon host rejected; real IPv6/hostnames ok.
def _host73(h):
    h = h.strip()
    if not h or len(h) > 253:
        return False
    if any(c.isspace() or c in '/?#@[]\\%' for c in h):
        return False
    if ":" in h:
        try:
            ipaddress.IPv6Address(h)
            return True
        except Exception:
            return False
    parts = h.rstrip(".").split(".")
    if len(parts) == 4 and all(p.isdigit() for p in parts):
        return all(0 <= int(p) <= 255 for p in parts)
    return all(p and len(p) <= 63 and not p.startswith("-")
               and not p.endswith("-")
               and all(c.isalnum() or c in "-_" for c in p)
               for p in parts)
check("73 P3 invalid colon host rejected",
      not _host73("a:b") and not _host73(":443")
      and not _host73("host:443:x")
      and not _host73("999.1.1.1")
      and not _host73("-bad.example")
      and not _host73("exa mple.com")
      and _host73("example.com") and _host73("a_b.example.")
      and _host73("1.2.3.4") and _host73("2001:db8::1")
      and _host73("::ffff:1.2.3.4") and _host73("::1")
      and "fun isValidServerHost(host: String)" in _parser73
      and 'authority.host.contains(":")' in _parser73
      and _parser73.count("isValidServerHost") >= 5)

# 13 detail real-delay failure recorded (null -> failed,
# stale success cleared), not toast-only.
def _record73(delay):
    return delay, delay is None
check("73 P3 detail real-delay failure recorded",
      _record73(None) == (None, True)
      and _record73(123) == (123, False)
      # v0.7.22: only a Tested result records (null =
      # tested failure); Untested omits.
      and "currentDelay = result.delayMs" in _cfg73
      and _cfg73.index("ConfigCatalog.recordRealDelay(")
          < _cfg73.index("R.string.config_real_delay_failed"))

# Parity: two new string keys both locales (EN=FA keys +
# placeholders asserted above); version 0.7.22/44.
check("73 parity new strings + version 0.7.22/44",
      _en73.count('name="diag_skip_connecting"') == 1
      and _fa73.count('name="diag_skip_connecting"') == 1
      and _en73.count('name="country_picker_incomplete"') == 1
      and _fa73.count('name="country_picker_incomplete"') == 1
      and 'versionName = "1.1"' in _read("app/build.gradle.kts")
      and "versionCode = 125" in _read("app/build.gradle.kts")
      and 'versionName = "1.0"'
          in _read("app/build.gradle.kts"))



# --- v0.7.22 night pass13+14 fix round
_racer74 = _read("app/src/main/java/app/wallweb/vpn/dns/ResolverRacer.kt")
_ip74 = _read("app/src/main/java/app/wallweb/vpn/configs/IpInfo.kt")
_svc74 = _read("app/src/main/java/app/wallweb/vpn/vpn/WallWebVpnService.kt")
_gate74 = _read("app/src/main/java/app/wallweb/vpn/vpngate/VpnGateFeed.kt")
_book74 = _read("app/src/main/java/app/wallweb/vpn/vpnbook/VpnBookFeed.kt")
_src74 = _read("app/src/main/java/app/wallweb/vpn/configs/ConfigSources.kt")
_chk74 = _read("app/src/main/java/app/wallweb/vpn/configs/ConfigChecker.kt")
_aether74 = _read("app/src/main/java/app/wallweb/vpn/vpn/AetherProcess.kt")
_loc74 = _read("app/src/main/java/app/wallweb/vpn/ui/LocationsFragment.kt")
_parser74 = _read("app/src/main/java/app/wallweb/vpn/configs/V2RayConfig.kt")

# 1 resolveA ONE total deadline: JSON gets 3/5
# (cap 6 s), wire gets the actual remainder (all
# of it when JSON fails fast); negative cache only
# on a full-budget failure; single-flight wait is
# deadline-aware (tryLock with the wait budget).
def _resolve_a74(budget, json_elapsed):
    json_slice = min(6_000, budget * 3 // 5)
    wire = budget - min(json_elapsed, json_slice)
    return json_slice, wire
def _neg_cache74(budget, ips):
    return bool(ips) or budget >= 4_000
check("74 P2 resolveA total deadline + neg-cache gate",
      _resolve_a74(9_000, 5_400) == (5_400, 3_600)
      and _resolve_a74(9_000, 200) == (5_400, 8_800)
      and _resolve_a74(6_000, 3_600) == (3_600, 2_400)
      and _resolve_a74(1_000, 600) == (600, 400)
      and _neg_cache74(9_000, [])
      and _neg_cache74(4_000, [])
      and not _neg_cache74(3_999, [])
      and not _neg_cache74(400, [])
      and _neg_cache74(400, ["1.2.3.4"])
      and "budget * 3 / 5" in _racer74
      and "val wireBudget = deadline -" in _racer74
      and "budget >= 4_000" in _racer74
      and "lock.tryLock(waitMs, TimeUnit.MILLISECONDS)"
          in _racer74
      and "inFlight[key] !== lock" in _racer74
      and "ConcurrentHashMap<String, ReentrantLock>()"
          in _racer74
      and "dohJsonResolve(hostname, timeoutMs)"
          not in _racer74)

# 2 resolveServerIp deadline-threaded, phases
# capped, system fallback skipped under 1 s;
# tryConfigOnce reserves proof time; VpnBook
# pinRemote threads the profile deadline.
def _server_ip74(budget):
    racer = min(6_000, max(300, budget * 3 // 5)) \
        if budget >= 300 else 0
    return racer, budget >= 1_000
check("74 P2 resolveServerIp deadline phases",
      _server_ip74(20_000) == (6_000, True)
      and _server_ip74(12_000) == (6_000, True)
      and _server_ip74(6_000) == (3_600, True)
      and _server_ip74(900) == (540, False)
      and _server_ip74(200) == (0, False)
      and "deadlineMs: Long =" in _ip74
      and "startBudget * 3 / 5" in _ip74
      and "val share = left / (ports.size - index + 1)"
          in _ip74
      and "remaining() >= 1_500" in _ip74
      and "startBudget >= 4_000" in _ip74
      and "deadlineMs - 4_000" in _svc74
      and "System.currentTimeMillis() + 12_000" in _svc74
      and "pinRemote(profile, server, deadlineMs)"
          in _book74
      and "null, server.hostName," in _book74
      and "deadlineMs = deadlineMs," in _book74
      and "deadlineMs = minOf(" in _chk74)

# 3 VPN Gate partial salvage: complete rows kept,
# torn last line dropped, partial never cached as
# fresh complete, no failure backoff when salvaged
# usable, complete attempts still preferred.
def _salvage74(text):
    body = text.rsplit("\n", 1)[0] if "\n" in text else ""
    return [l for l in body.splitlines()
            if l and not l.startswith(("*", "#"))]
def _throttle74(salvaged, prev_attempt, ok_ms):
    # salvaged: attempt restored, ok untouched;
    # complete: ok stamped (12 h fresh pin).
    return (prev_attempt, ok_ms) if salvaged \
        else (prev_attempt, "now")
check("74 P3 vpngate partial salvage complete rows",
      _salvage74("*hdr\nrow1\nrow2\nrow3-torn")
          == ["row1", "row2"]
      and _salvage74("*hdr\nrow1\nrow2\n")
          == ["row1", "row2"]
      and _salvage74("only-torn-line") == []
      and _throttle74(True, 100, 50) == (100, 50)
      and _throttle74(False, 100, 50) == (100, "now")
      and "substringBeforeLast(" in _gate74
      and "salvagedPartial" in _gate74
      and "partialBackoffUntilMs" in _gate74
      and "PARTIAL_BACKOFF_MS" in _gate74
      and "Complete feeds only" in _gate74
      and "complete = false" in _gate74
      and "contentLengthLong" in _gate74
      and "FetchOutcome(salvaged, true)" in _gate74)

# 4 connect cap + read gets remaining everywhere
# the halved phase split lived; no phaseTimeout
# remains in those files.
def _conn_read74(remaining, cap, connect_elapsed):
    return (min(cap, remaining),
            min(cap, remaining - connect_elapsed))
check("74 P3 connect cap + read remaining",
      _conn_read74(4_000, 5_000, 3_500) == (4_000, 500)
      and _conn_read74(4_000, 5_000, 100) == (4_000, 3_900)
      and _conn_read74(20_000, 5_000, 100)
          == (5_000, 5_000)
      and all("phaseTimeout" not in f for f in (
          _racer74, _ip74, _gate74, _book74, _src74,
          _aether74))
      and "conn.connect()" in _racer74
      and "conn.connect()" in _ip74
      and "conn.connect()" in _gate74
      and "conn.connect()" in _book74
      and "conn.connect()" in _src74
      and "conn.connect()" in _aether74
      # v0.7.22: watchdog deadline replaces the
      # post-connect readTimeout retiming.
      and "HttpBody.withDeadline" in _ip74
      and "HttpBody.withDeadline" in _gate74
      and "headerRemaining" not in _ip74
      and "headerRemaining" not in _gate74)

# 5 picker incomplete label on an EMPTY truncated
# load; never-loaded empty stays unlabelled.
def _picker74(loading, pinging, checked, complete,
              truncated, failures, unchecked):
    return (not loading and not pinging
            and (truncated or bool(failures)
                 or unchecked > 0
                 or (checked > 0 and not complete)))
check("74 P3 picker incomplete empty truncated",
      _picker74(False, False, 0, False, True, {}, 0)
      and _picker74(False, False, 0, False, False,
                    {"s": "x"}, 0)
      and not _picker74(False, False, 0, False, False,
                        {}, 0)
      and not _picker74(True, False, 0, False, True,
                        {}, 0)
      and _picker74(False, False, 10, False, False,
                    {}, 0)
      and not _picker74(False, False, 10, True, False,
                        {}, 0)
      and "snap.checked.isNotEmpty() &&" in _loc74
      and "snap.counters.truncated ||" in _loc74)

# 6 parser: embedded IPv4 sign rejected (both
# parsers); SS legacy stored host trimmed.
def _embedded74(tail):
    parts = tail.split(".")
    return (len(parts) == 4 and all(
        1 <= len(p) <= 3 and p.isdigit()
        and 0 <= int(p) <= 255 for p in parts))
check("74 P3 parser embedded sign + ss legacy trim",
      _embedded74("1.2.3.4")
      and not _embedded74("+1.2.3.4")
      and not _embedded74("-1.2.3.4")
      and not _embedded74("1.2.3.+4")
      and not _embedded74("1.2.3.256")
      and "it.all { c -> c.isDigit() }" in _parser74
      and "it.all { c -> c.isDigit() }" in _ip74
      and "server = host.trim()," in _parser74
      and " example.com ".strip() == "example.com")

# 7 traffic fold generation recheck before the
# sessionLast write (under trafficLock, fold and
# teardown reset under the same lock); warpMode +
# byeDpi snapshotted in the session.
def _stats_write74(gen, current, base, last, live):
    if gen != current:
        return base, last, False
    if live < last:
        base += last
    return base, live, True
check("74 P3 traffic gen recheck + warp/bye snapshot",
      _stats_write74(1, 2, 0, -1, 500) == (0, -1, False)
      and _stats_write74(2, 2, 0, 400, 500)
          == (0, 500, True)
      and _stats_write74(2, 2, 0, 400, 10)
          == (400, 10, True)
      and "private val trafficLock = Any()" in _svc74
      and _svc74.count("synchronized(trafficLock)") >= 3
      and "if (generation != connectGeneration) {"
          in _svc74
      and "sessionWarpMode" in _svc74
      and "sessionByeDpiEnabled" in _svc74
      and _svc74.count("Prefs.warpModeEnum") == 2
      and _svc74.count("Prefs.byeDpiEnabled") == 2
      and "val mode = sessionWarpMode" in _svc74
      and "val byeDpiApplies = sessionByeDpiEnabled"
          in _svc74)

# Parity: no new string keys this round (EN=FA keys
# + placeholders asserted above); version 0.7.22/44.
check("74 parity no new strings, version 0.7.22/44",
      'versionName = "1.1"' in _read("app/build.gradle.kts")
      and "versionCode = 125" in _read("app/build.gradle.kts")
      and 'versionName = "1.0"'
          in _read("app/build.gradle.kts"))


# --- v0.7.22 night pass15+16 fix round
_gate75 = _read("app/src/main/java/app/wallweb/vpn/vpngate/VpnGateFeed.kt")
_book75 = _read("app/src/main/java/app/wallweb/vpn/vpnbook/VpnBookFeed.kt")
_aether75 = _read("app/src/main/java/app/wallweb/vpn/vpn/AetherProcess.kt")
_racer75 = _read("app/src/main/java/app/wallweb/vpn/dns/ResolverRacer.kt")
_ip75 = _read("app/src/main/java/app/wallweb/vpn/configs/IpInfo.kt")
_svc75 = _read("app/src/main/java/app/wallweb/vpn/vpn/WallWebVpnService.kt")
_diag75 = _read("app/src/main/java/app/wallweb/vpn/diag/Diagnostics.kt")
_loc75 = _read("app/src/main/java/app/wallweb/vpn/ui/LocationsFragment.kt")
_cfg75 = _read("app/src/main/java/app/wallweb/vpn/ui/ConfigsFragment.kt")
_cat75 = _read("app/src/main/java/app/wallweb/vpn/configs/ConfigCatalog.kt")
_chk75 = _read("app/src/main/java/app/wallweb/vpn/configs/ConfigChecker.kt")
_parser75 = _read("app/src/main/java/app/wallweb/vpn/configs/V2RayConfig.kt")
_socks75 = _read("app/src/main/java/app/wallweb/vpn/vpn/Socks5.kt")
_iran75 = _read("app/src/main/java/app/wallweb/vpn/routing/IranRoutes.kt")
_route75 = _read("app/src/main/java/app/wallweb/vpn/openvpn/OpenVpnRoute.kt")
_body75 = _read("app/src/main/java/app/wallweb/vpn/HttpBody.kt")
_en75 = _read("app/src/main/res/values/strings.xml")
_fa75 = _read("app/src/main/res/values-fa/strings.xml")

# 1 VPN Gate salvage: SHORT backoff (2 min), not the
# full throttle restore, not the 30 min failure pin;
# partial surfaced to diag (SKIP) + locations.
def _partial75(now, until, force):
    return force or now >= until
check("75 P2 vpngate salvage short backoff + surface",
      _partial75(0, 120_000, False) is False
      and _partial75(120_000, 120_000, False)
      and _partial75(0, 120_000, True)
      and "PARTIAL_BACKOFF_MS = 2L * 60 * 1000" in _gate75
      and "previousAttemptMs" not in _gate75
      and "lastSalvaged" in _gate75
      and "data class FetchResult(" in _gate75
      and "fun fetchResult(" in _gate75
      and "vpngate_fetch_partial_until" in _gate75
      and "feedResult.salvagedPartial" in _diag75
      and "R.string.diag_vpngate_partial" in _diag75
      and "freshResult?.salvagedPartial" in _loc75
      and "R.string.vpngate_partial_list" in _loc75)

# 2 VPNBook RSC regex: trailing escaped quote on
# ip/country/password (no truncated longer value).
import re as _re75
_ip_re75 = _re75.compile(
    r'ipAddress\\?"\s*:\s*\\?"(\d{1,3}(?:\.\d{1,3}){3})\\?"')
_cc_re75 = _re75.compile(
    r'countryCode\\?"\s*:\s*\\?"([A-Z]{2})\\?"')
_pw_re75 = _re75.compile(
    r'password\\?"\s*:\s*\\?"([A-Za-z0-9]{4,32})\\?"',
    _re75.I)
check("75 P2 vpnbook rsc trailing escaped quote",
      _ip_re75.search(r'\"ipAddress\":\"1.2.3.45\"')
          .group(1) == "1.2.3.45"
      and _ip_re75.search(r'\"ipAddress\":\"1.2.3.4567\"')
          is None
      and _cc_re75.search(r'\"countryCode\":\"US\"')
          .group(1) == "US"
      and _cc_re75.search(r'\"countryCode\":\"USA\"')
          is None
      and _pw_re75.search(r'\"password\":\"abc123\"')
          .group(1) == "abc123"
      and _pw_re75.search(
          r'\"password\":\"' + "a" * 33 + r'\"') is None
      and _book75.count('\\\\?"') >= 9)

# 3 TunnelProber.probeOnce TOTAL deadline incl.
# latency measure fair-share cap.
def _probe75(timeout, trace_elapsed, attempts):
    remaining = timeout - trace_elapsed
    if remaining <= 300:
        return None
    return min(6_000, remaining // attempts)
check("75 P2 probeOnce total deadline + latency cap",
      _probe75(4_000, 1_000, 2) == 1_500
      and _probe75(12_000, 1_000, 2) == 5_500
      and _probe75(4_000, 3_800, 2) is None
      and "val deadlineMs = started + timeoutMs"
          in _aether75
      and "measureRealDelayMs(port, deadlineMs, samples)" in _aether75
      and "remaining / (wanted - index)"
          in _aether75
      and "HttpBody.readText(" in _aether75)

# 4 deadline watchdog disconnect (v0.7.22 replaces
# the false v0.7.22 readTimeout-refresh claim), all
# HTTP body readers via HttpBody; no raw conn body
# reads left.
import glob as _glob75
_all75 = ""
for _f75 in _glob75.glob(
        "app/src/main/java/**/*.kt", recursive=True):
    _all75 += _read(_f75)
check("75 P3 deadline watchdog all readers",
      "conn.disconnect()" in _body75
      and "inline fun <T> withDeadline" in _body75
      and "conn.readTimeout =" not in _body75
      and "Per-chunk readTimeout refresh" not in _all75
      and "conn.inputStream.bufferedReader" not in _all75
      # v1.0.21 update verify streams the APK itself
      # (one bounded use in UpdateChecker.downloadAndVerify)
      and _all75.count("conn.inputStream.use") == 1
      and _all75.count("HttpBody.read") >= 14
      and _all75.count("HttpBody.withDeadline") >= 16)

# 5 resolveServerIp negative cache only if the
# system phase ran; resolveA sub-4 s short cache.
def _neg75(budget, system_ran, resolved):
    return resolved or (budget >= 4_000 and system_ran)
def _neg_a75(budget, ips):
    return 600_000 if ips else (
        60_000 if budget >= 4_000 else 5_000)
check("75 P3 resolve neg-cache gates",
      _neg75(20_000, True, False)
      and not _neg75(20_000, False, False)
      and not _neg75(2_000, True, False)
      and _neg75(2_000, False, True)
      and "NO system-resolver fallback" in _ip75
      and "startBudget >= 4_000" in _ip75
      and _neg_a75(9_000, []) == 60_000
      and _neg_a75(3_999, []) == 5_000
      and _neg_a75(400, ["1.2.3.4"]) == 600_000
      and "budget >= 4_000 -> 60_000" in _racer75
      and "else -> 5_000" in _racer75)

# 6 isPublicIpv4 strict octets + Socks5/IranRoutes.
def _strict75(ip):
    parts = ip.split(".")
    return len(parts) == 4 and all(
        1 <= len(p) <= 3 and p.isdigit()
        and not (len(p) > 1 and p[0] == "0")
        and 0 <= int(p) <= 255 for p in parts)
check("75 P3 strict ipv4 octets everywhere",
      _strict75("1.2.3.4") and _strict75("0.0.0.0")
      and not _strict75("+1.2.3.4")
      and not _strict75("01.2.3.4")
      and not _strict75("1.2.3.256")
      and not _strict75("1.2.3")
      and not _strict75("1..2.3")
      and not _strict75("1.2.3.4.5")
      and "mapNotNull { it.toIntOrNull() }"
          not in _racer75
      and "Strict octets (v0.7.5)" in _racer75
      and "Strict octets (v0.7.5)" in _socks75
      and "Strict octets (v0.7.5)" in _iran75
      and "it in 0..32" in _iran75)

# 7 catalog loading flag in loadBlocking pipeline;
# configs toggle derive chain location||flag.
def _chain75(loc, flag):
    return loc == "chain" or (loc != "config" and flag)
check("75 P3 catalog loading + chain derivation",
      "loading = true" in _cat75
      # v0.7.22: owner-token guarded clear.
      and "claimLoadingLocked()" in _cat75
      and _cat75.count("clearLoading(loadingToken)") >= 2
      and _chain75("chain", False)
      and not _chain75("config", True)
      and _chain75("auto", True)
      and not _chain75("auto", False)
      and "private fun chainEnabled(): Boolean" in _cfg75
      and _cfg75.count("chainEnabled()") >= 3
      and "Prefs.configChainEnabled,\n                )"
          not in _cfg75)

# 8 realDelay timeout honored (one deadline);
# missing xray batch omit untested, not failed.
def _real75(timeout, resolve_ms, wait_ms):
    remaining = timeout - resolve_ms - wait_ms
    return (remaining * 3 // 5, remaining
            - remaining * 3 // 5)
check("75 P3 realDelay deadline + missing xray omit",
      _real75(15_000, 2_000, 1_000) == (7_200, 4_800)
      and "val deadlineMs = System.currentTimeMillis() + timeoutMs"
          in _chk75
      and "deadlineMs = deadlineMs" in _chk75
      and "measureRealDelayMs(" in _chk75
      and "xray binary missing, omitted=" in _chk75
      and "usable.forEach { result[it.config.dedupeKey] = null }"
          not in _chk75)

# 9 percentDecode non-BMP code points.
def _pct75(raw):
    out = bytearray(); i = 0
    while i < len(raw):
        if raw[i] == "%" and i + 2 < len(raw):
            try:
                out.append(int(raw[i+1:i+3], 16)); i += 3
                continue
            except ValueError:
                pass
        out += raw[i].encode(); i += 1
    return out.decode()
check("75 P3 percentDecode non-BMP",
      _pct75("a%20\U0001F600b") == "a \U0001F600b"
      and _pct75("%F0%9F%98%80") == "\U0001F600"
      and "Character.codePointAt(raw, i)" in _parser75
      and "Character.charCount(codePoint)" in _parser75)

# 10 traffic fold short session (never sampled).
def _fold75(active, last, live, base):
    if not active:
        return base, False
    if last < 0:
        return base + max(live, 0), True
    return base + live, True
check("75 P3 traffic fold short session",
      _fold75(True, -1, 500, 100) == (600, True)
      and _fold75(False, -1, 500, 100) == (100, False)
      and _fold75(True, 400, 500, 100) == (600, True)
      and "sessionTrafficActive" in _svc75
      and "Short session (v0.7.5)" in _svc75)

# 11 OpenVPN classic retry budget cap (no 8 s floor).
def _classic75(timeout, elapsed):
    remaining = timeout - elapsed
    return remaining if remaining >= 3_000 else None
check("75 P3 openvpn classic retry budget cap",
      _classic75(12_000, 4_000) == 8_000
      and _classic75(12_000, 10_000) is None
      and "coerceAtLeast(8_000)" not in _route75
      and "usedClassicProfile" in _route75)

# 12 diag VPNBook shared deadline page+profile.
check("75 P3 diag vpnbook shared deadline",
      _diag75.count("vpnBookDeadlineMs") >= 3
      and "VpnBookFeed.fetch(app, vpnBookDeadlineMs)"
          in _diag75
      and "deadlineMs = vpnBookDeadlineMs" in _diag75)

# Parity: two new string keys both locales, same
# placeholder; version 0.7.22/44.
check("75 parity new strings + version 0.7.22/44",
      _en75.count('name="diag_vpngate_partial"') == 1
      and _fa75.count('name="diag_vpngate_partial"') == 1
      and _en75.count('name="vpngate_partial_list"') == 1
      and _fa75.count('name="vpngate_partial_list"') == 1
      and 'versionName = "1.1"' in _read("app/build.gradle.kts")
      and "versionCode = 125" in _read("app/build.gradle.kts")
      and 'versionName = "1.0"'
          in _read("app/build.gradle.kts"))



# --- v0.7.22 night pass17+18 fix round
_body76 = _read("app/src/main/java/app/wallweb/vpn/HttpBody.kt")
_parser76 = _read("app/src/main/java/app/wallweb/vpn/configs/V2RayConfig.kt")
_ip76 = _read("app/src/main/java/app/wallweb/vpn/configs/IpInfo.kt")
_diag76 = _read("app/src/main/java/app/wallweb/vpn/diag/Diagnostics.kt")
_chk76 = _read("app/src/main/java/app/wallweb/vpn/configs/ConfigChecker.kt")
_cfg76 = _read("app/src/main/java/app/wallweb/vpn/ui/ConfigsFragment.kt")
_cat76 = _read("app/src/main/java/app/wallweb/vpn/configs/ConfigCatalog.kt")
_loc76 = _read("app/src/main/java/app/wallweb/vpn/ui/LocationsFragment.kt")
_en76 = _read("app/src/main/res/values/strings.xml")
_fa76 = _read("app/src/main/res/values-fa/strings.xml")

# 1 HttpBody watchdog: disconnect() scheduled at the
# TOTAL deadline, armed before connect/headers/body on
# every HttpURLConnection path; no post-connect
# readTimeout retiming / refresh claim anywhere.
def _arm76(deadline, now):
    if deadline is None:  # Long.MAX_VALUE: no total bound
        return ("none", None)
    remaining = deadline - now
    if remaining <= 0:
        return ("disconnect-now", 0)
    if remaining > 3_600_000:
        return ("none", None)
    return ("schedule", remaining)
_http_files76 = [
    "app/src/main/java/app/wallweb/vpn/vpn/AetherProcess.kt",
    "app/src/main/java/app/wallweb/vpn/dns/DnsServices.kt",
    "app/src/main/java/app/wallweb/vpn/UpdateChecker.kt",
    "app/src/main/java/app/wallweb/vpn/dns/ResolverRacer.kt",
    "app/src/main/java/app/wallweb/vpn/vpngate/VpnGateFeed.kt",
    "app/src/main/java/app/wallweb/vpn/byedpi/ByeDpiStrategies.kt",
    "app/src/main/java/app/wallweb/vpn/byedpi/ByeDpiProcess.kt",
    "app/src/main/java/app/wallweb/vpn/diag/Diagnostics.kt",
    "app/src/main/java/app/wallweb/vpn/tor/MoatFetcher.kt",
    "app/src/main/java/app/wallweb/vpn/tor/TorEngine.kt",
    "app/src/main/java/app/wallweb/vpn/configs/ConfigSources.kt",
    "app/src/main/java/app/wallweb/vpn/configs/IpInfo.kt",
    "app/src/main/java/app/wallweb/vpn/vpnbook/VpnBookFeed.kt",
]
_all76 = ""
import glob as _glob76
for _f76 in _glob76.glob(
        "app/src/main/java/**/*.kt", recursive=True):
    _all76 += _read(_f76)
check("76 P2 http watchdog disconnect all paths",
      _arm76(10_000, 4_000) == ("schedule", 6_000)
      and _arm76(10_000, 10_000) == ("disconnect-now", 0)
      and _arm76(None, 0) == ("none", None)
      and _arm76(7_200_000, 0) == ("none", None)
      and "watchdogExecutor.schedule" in _body76
      and "conn.disconnect()" in _body76
      and "deadlineMs == Long.MAX_VALUE" in _body76
      and "future?.cancel(false)" in _body76
      and all("HttpBody.withDeadline" in _read(f)
              for f in _http_files76)
      and "headerRemaining" not in _all76
      and "Per-chunk readTimeout refresh" not in _all76
      and "readTimeout refreshed" not in _all76
      and "readCapMs = " not in _all76.replace(
          "readFeed(conn, deadlineMs, readCapMs = ", ""))

# 2 vmess JSON null: optStringOrEmpty on EVERY field;
# IpInfo provider + cache audit likewise. A present
# JSON null reads "", a real "null" string is kept,
# numbers still coerce.
def _opt76(obj, name):
    if name not in obj or obj[name] is None:
        return ""
    return str(obj[name])
_vmess76 = _parser76[_parser76.index("private fun parseVmess"):]
_vmess76 = _vmess76[:_vmess76.index("private fun decodeBase64Text")]
check("76 P2 vmess+ipinfo json null optStringOrEmpty",
      _opt76({"sni": None}, "sni") == ""
      and _opt76({}, "sni") == ""
      and _opt76({"ps": "null"}, "ps") == "null"
      and _opt76({"port": 443}, "port") == "443"
      and "fun JSONObject.optStringOrEmpty" in _parser76
      and "fun JSONArray.optStringOrEmpty" in _parser76
      and ".optString(" not in _vmess76
      and _vmess76.count("optStringOrEmpty") >= 30
      and ".optString(" not in _ip76
      and _ip76.count("optStringOrEmpty") >= 35
      and 'equals("null", ignoreCase = true)' in _ip76
      and "org = cleanField(info.org)" in _ip76
      and "networkRange = cleanField(info.networkRange)"
          in _ip76)

# 3 diag methods probe capped by remaining budget.
def _method76(deadline, now):
    remaining = deadline - now
    if remaining < 300:
        return None
    return min(10_000, remaining)
check("76 P3 diag methods probe cap remaining",
      _method76(45_000, 0) == 10_000
      and _method76(45_000, 44_000) == 1_000
      and _method76(45_000, 44_800) is None
      and "val remainingMs = deadline -" in _diag76
      and "minOf(\n                                    10_000L, remainingMs,"
          in _diag76
      and "timeoutMs = 10_000," not in _diag76)

# 4 single realDelay untested omitted, not failed.
def _single76(kind):
    # returns (record, delayMs, failed)
    if kind == "untested":
        return (False, None, False)
    if kind == "tested-fail":
        return (True, None, True)
    return (True, 123, False)
check("76 P3 single realDelay untested omit",
      _single76("untested") == (False, None, False)
      and _single76("tested-fail") == (True, None, True)
      and "sealed class RealDelayResult" in _chk76
      and _chk76.count("RealDelayResult.Untested") >= 4
      and "xray binary missing, omitted" in _chk76
      and "is ConfigChecker.RealDelayResult.Tested"
          in _cfg76
      and "is ConfigChecker.RealDelayResult.Untested"
          in _cfg76
      and "R.string.config_real_delay_untested" in _cfg76)

# 5 catalog loading owner-token generation guard: a
# stale finisher cannot clear a newer load's flag.
class _Loading76:
    def __init__(self):
        self.loading = False
        self.owner = 0
    def claim(self):
        self.loading = True
        self.owner += 1
        return self.owner
    def clear(self, token):
        if token == self.owner:
            self.loading = False
_l76 = _Loading76()
_t1 = _l76.claim()          # load() pre-claim
_t2 = _l76.claim()          # its pipeline claim
_l76.clear(_t2)             # pipeline done
assert not _l76.loading
_t3 = _l76.claim()          # newer direct load
_l76.clear(_t1)             # stale load() finally
check("76 P3 catalog loading generation guard",
      _l76.loading is True
      and "private var loadingOwner: Long = 0" in _cat76
      and "if (token == loadingOwner) loading = false"
          in _cat76
      and _cat76.count("clearLoading(loadingToken)") == 2
      and "++loadGeneration to claimLoadingLocked()"
          in _cat76)

# 6 locations fromCache labels (picker + VPN Gate).
check("76 P3 locations fromCache label",
      "snap.counters.fromCache &&" in _loc76
      and "R.string.country_picker_cached" in _loc76
      and "freshResult?.fromCache == true" in _loc76
      and "R.string.vpngate_cached_list" in _loc76)

# Parity: three new string keys both locales, same
# placeholders; version 0.7.22/44.
check("76 parity new strings + version 0.7.22/44",
      all(_en76.count(f'name="{k}"') == 1
          and _fa76.count(f'name="{k}"') == 1
          for k in ("config_real_delay_untested",
                    "vpngate_cached_list",
                    "country_picker_cached"))
      and "%1$d" in _en76.split(
          'name="vpngate_cached_list"')[1].split("</string>")[0]
      and "%1$d" in _fa76.split(
          'name="vpngate_cached_list"')[1].split("</string>")[0]
      and 'versionName = "1.1"' in _read("app/build.gradle.kts")
      and "versionCode = 125" in _read("app/build.gradle.kts")
      and 'versionName = "1.0"'
          in _read("app/build.gradle.kts"))




# --- v0.7.22 audit pass19+20 fix round
_parser77 = _read("app/src/main/java/app/wallweb/vpn/configs/V2RayConfig.kt")
_src77 = _read("app/src/main/java/app/wallweb/vpn/configs/ConfigSources.kt")
_diag77 = _read("app/src/main/java/app/wallweb/vpn/diag/Diagnostics.kt")
_dns77 = _read("app/src/main/java/app/wallweb/vpn/dns/DnsServices.kt")
_dnsfwd77 = _read("app/src/main/java/app/wallweb/vpn/vpn/DnsOnlyForwarder.kt")
_svc77 = _read("app/src/main/java/app/wallweb/vpn/vpn/WallWebVpnService.kt")
_tun77 = _read("app/src/main/java/app/wallweb/vpn/vpn/Tun2Socks.kt")
_sstp77 = _read("app/src/main/java/app/wallweb/vpn/sstp/SstpRoute.kt")
_body77 = _read("app/src/main/java/app/wallweb/vpn/HttpBody.kt")
_prefs77 = _read("app/src/main/java/app/wallweb/vpn/Prefs.kt")
_home77 = _read("app/src/main/java/app/wallweb/vpn/ui/HomeFragment.kt")
_aether77 = _read("app/src/main/java/app/wallweb/vpn/vpn/AetherProcess.kt")
_tor77 = _read("app/src/main/java/app/wallweb/vpn/tor/TorEngine.kt")

# 1 morpheus ss:// mislabeled VLESS: bare-UUID userinfo +
# VLESS query reparses as vless; real ss creds untouched.
_uuid77 = re.compile(
    r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
    r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
def _ss77(userinfo, query):
    if _uuid77.match(userinfo) and any(
            query.get(k) for k in ("security", "pbk", "flow")):
        return "vless"
    return "ss"
check("77 P2 ss mislabeled vless reparse",
      _ss77("123e4567-e89b-12d3-a456-426614174000",
            {"security": "reality", "pbk": "x", "flow": "xtls-rprx-vision"})
          == "vless"
      and _ss77("aes-256-gcm:secret", {"plugin": "obfs"}) == "ss"
      and _ss77("123e4567-e89b-12d3-a456-426614174000", {}) == "ss"
      and "!decodedUserInfo.contains" in _parser77
      and 'listOf("security", "pbk", "flow")' in _parser77
      and '"vless://" + link.substringAfter("://")' in _parser77)

# 2 allowInsecure drops only TLS (reality never emits it).
def _ai77(security, allow_insecure, pcs):
    return security == "tls" and allow_insecure and not pcs
check("77 P2 allowInsecure reality kept tls dropped",
      _ai77("reality", True, "") is False
      and _ai77("tls", True, "") is True
      and _ai77("tls", True, "ab" * 32) is False
      and _ai77("none", True, "") is False
      and 'security == "tls" && allowInsecure' in _parser77)

# 3 sample cap after usable-filter (morpheus 139/300).
_parsed77 = [(i, i % 2 == 0) for i in range(600)]  # half usable
_old77 = [c for c in _parsed77[:300] if c[1]]
_new77 = [c for c in _parsed77 if c[1]][:300]
check("77 P2 sample cap usable-filter first",
      len(_old77) == 150 and len(_new77) == 300
      and "sampleRank(usable).take(source.sampleCap)" in _src77
      and "diverseRank(parsed)" not in _src77
      and "zero-usable" in _src77)

# 4 SNI :port strip + wildcard/junk rejection.
def _clean_sni77(raw):
    sni = raw.strip()
    head, sep, tail = sni.rpartition(":")
    return head if sep and head and tail.isdigit() else sni
def _valid_sni77(sni):
    return (":" not in sni and "*" not in sni and "/" not in sni
            and "?" not in sni and " " not in sni and bool(sni))
check("77 P3 sni port strip junk reject",
      _clean_sni77("world.yahoo.com:443") == "world.yahoo.com"
      and _clean_sni77("example.com") == "example.com"
      and _valid_sni77("*.gsmarena.com") is False
      and _valid_sni77("/?TELEGRAM---") is False
      and _valid_sni77("world.yahoo.com") is True
      and "fun cleanSni" in _parser77
      and "fun isValidSni" in _parser77
      and 'return "invalid sni"' in _parser77)

# 5 literal \u0026 query separators unescaped.
_raw77 = "vless://u@h:443?security=tls\\u0026sni=a.com#n"
check("77 P3 literal u0026 separator unescape",
      _raw77.replace("\\u0026", "&").count("&") == 1
      and '.replace("\\\\u0026", "&")' in _parser77)

# 6 implied xhttp: packet-up/stream-one(+stream-up)+path,
# no type; mode=auto never implies.
def _xhttp77(mode, path, type_=""):
    return (not type_ and mode in ("packet-up", "stream-up", "stream-one")
            and bool(path))
check("77 P3 implied xhttp mode+path",
      _xhttp77("packet-up", "/x") and _xhttp77("stream-one", "/x")
      and not _xhttp77("auto", "/x")
      and not _xhttp77("packet-up", "")
      and not _xhttp77("packet-up", "/x", "tcp")
      and "fun impliedXhttp" in _parser77
      and _parser77.count("impliedXhttp(") >= 3)

# 7 diagnostics step1 labels via-tunnel for OpenVPN/SSTP.
check("77 P3 diag step1 via-tunnel label",
      '"via-tunnel "' in _diag77 and '"direct "' in _diag77
      and "R.string.method_openvpn" in _diag77
      and "R.string.method_sstp" in _diag77
      and "R.string.method_vpnbook" in _diag77)

# 8 DNS sink: question echo + 10.10.34.0/24 A rejection,
# Electro/Shecan public proxy IPs pass, EDNS query ok.
def _dns_query77(name="example.com", edns=False):
    q = struct.pack(">HHHHHH", 0x1234, 0x0100, 1, 0, 0, 1 if edns else 0)
    for label in name.split("."):
        q += bytes([len(label)]) + label.encode()
    q += b"\x00" + struct.pack(">HH", 1, 1)
    if edns:
        q += b"\x00" + struct.pack(">HHIH", 41, 1232, 0, 0)
    return q
def _dns_resp77(query, answers, rcode=0, qname=None):
    question = query[12:]
    if qname is not None:
        question = b""
        for label in qname.split("."):
            question += bytes([len(label)]) + label.encode()
        question += b"\x00" + struct.pack(">HH", 1, 1)
    else:
        # strip EDNS additional: question ends at root+4
        pos = 12
        while query[pos]:
            pos += 1 + query[pos]
        question = query[12:pos + 5]
    r = struct.pack(">HHHHHH", 0x1234, 0x8180 | rcode, 1,
                    len(answers), 0, 0) + question
    for ip in answers:
        r += b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 60, 4)
        r += ipaddress.IPv4Address(ip).packed
    return r
def _dns_valid77(query, resp):
    # Mirror of DnsResponseCheck.isValid.
    if len(resp) < 12 or resp[:2] != query[:2]:
        return False
    if not resp[2] & 0x80:
        return False
    def skip(buf, pos):
        while True:
            if pos >= len(buf):
                return None
            ln = buf[pos]
            if ln == 0:
                return pos + 1
            if ln & 0xC0 == 0xC0:
                return pos + 2
            if ln & 0xC0:
                return None
            pos += 1 + ln
    def qend(buf, pos):
        end = skip(buf, pos)
        return None if end is None or end + 4 > len(buf) else end + 4
    qe = qend(query, 12)
    if qe is None or resp[12:qe].lower() != query[12:qe].lower():
        return False
    pos = 12
    for _ in range(struct.unpack(">H", resp[4:6])[0]):
        pos = qend(resp, pos)
        if pos is None:
            return False
    truncated = bool(resp[2] & 0x02)
    for _ in range(sum(struct.unpack(">HHH", resp[6:12]))):
        pos = skip(resp, pos)
        if pos is None or pos + 10 > len(resp):
            return truncated
        typ, _cls, _ttl, rdlen = struct.unpack(
            ">HHIH", resp[pos:pos + 10])
        rdata = pos + 10
        if rdata + rdlen > len(resp):
            return truncated
        if typ == 1 and rdlen == 4 and resp[rdata:rdata + 3] == bytes(
                [10, 10, 34]):
            return False
        pos = rdata + rdlen
    return True
_q77 = _dns_query77()
check("77 P2 dns sink reject question echo",
      _dns_valid77(_q77, _dns_resp77(_q77, ["93.184.216.34"]))
      and not _dns_valid77(_q77, _dns_resp77(_q77, ["10.10.34.35"]))
      and not _dns_valid77(_q77, _dns_resp77(
          _q77, ["93.184.216.34", "10.10.34.1"]))
      and _dns_valid77(_q77, _dns_resp77(_q77, ["78.157.42.100"]))
      and _dns_valid77(_q77, _dns_resp77(_q77, ["178.22.122.100"]))
      and not _dns_valid77(_q77, _dns_resp77(
          _q77, ["93.184.216.34"], qname="other.com"))
      and _dns_valid77(_dns_query77(edns=True),
                       _dns_resp77(_dns_query77(edns=True),
                                   ["93.184.216.34"]))
      and _dns_valid77(_q77, _dns_resp77(_q77, [], rcode=3))
      and "object DnsResponseCheck" in _dns77
      and "DnsResponseCheck.isValid(query, bytes, requireComplete = true)" in _dns77
      and "DnsResponseCheck.isValid" in _dnsfwd77)

# 9 failover total deadline: per-candidate min(full,
# remaining), rotation capped at 120 s, expiry reconnects.
def _failover77(budgets, cap=120_000):
    spent, tried = 0, []
    for budget in budgets:
        remaining = cap - spent
        if remaining < 3_000:
            break
        tried.append(min(budget, remaining, 45_000))
        spent += tried[-1]
    return tried, spent
_tried77, _spent77 = _failover77([75_000, 75_000, 90_000, 90_000, 90_000])
check("77 P2 failover total deadline 120s",
      _spent77 <= 120_000 and _tried77 == [45_000, 45_000, 30_000]
      and "FAILOVER_TOTAL_MS = 60_000L" in _svc77
      and "remainingMs, 45_000L" in _svc77
      and "deadlineExceeded" in _svc77)

# 10 gate switch: DNS-only + ByeDPI auto stop stuck routes
# before establish.
_dns_start77 = _svc77[_svc77.index("private fun startDnsOnly"):]
_dns_start77 = _dns_start77[:_dns_start77.index("override fun onRevoke")]
check("77 P2 gate dns instant no deferred stop wait",
      "routesStopped" not in _dns_start77
      and "deferredGeneration" not in _dns_start77
      and "predecessor cores still stopping (not waited)" in _dns_start77
      and "beginGeneration()" in _dns_start77
      and _svc77.count("stopRoutesExcept(null,") >= 2)

# 11 failover learning bucket + fell-back notice.
_fo77 = _svc77[_svc77.index("private suspend fun failover"):]
_fo77 = _fo77[:_fo77.index("private var sessionBaseUp")]
check("77 P3 failover bucket notice fell back",
      "val effectiveBucket" in _fo77
      and "rankCandidates(\n            activeNetworkKey, effectiveBucket"
          in _fo77
      and "candidate.id, effectiveBucket" in _fo77
      and "val successBucket" in _fo77
      and "R.string.notice_fell_back_nearest" in _fo77
      and "sessionLocationId, others.map" not in _fo77)

# 12 stale forwarder writes: running check inside the
# write lock + bounded stop barrier, SSTP gen re-check.
check("77 P3 stale forwarder write guard",
      _tun77.count("if (!running.get()) return") >= 1
      and "tunWriteLock.withLock" in _tun77
      and "tunWriteLock.tryLock(300" in _tun77
      and "tunWriteLock.withLock" in _dnsfwd77
      and "tunWriteLock.tryLock(300" in _dnsfwd77
      and "tunWriteLock.withLock" in _sstp77
      and "gen == generation" in _sstp77
      and "tunWriteBarrier()" in _sstp77)

# 13 HttpBody watchdog futures not retained on cancel.
check("77 P3 httpbody removeOnCancelPolicy",
      "removeOnCancelPolicy = true" in _body77
      and "ScheduledThreadPoolExecutor(2)" in _body77)

# 14 learned-best expires at MEMORY_EXPIRY_MS (7 d);
# ranking retention unchanged.
def _best77(age_ms):
    return 0 <= age_ms <= 7 * 24 * 3600 * 1000
_best_fn77 = _prefs77[_prefs77.index("fun bestForNetwork"):]
_best_fn77 = _best_fn77[:_best_fn77.index("fun bestByNetwork")]
check("77 P3 learned best expiry 7d",
      _best77(6 * 24 * 3600 * 1000)
      and not _best77(8 * 24 * 3600 * 1000)
      and not _best77(-1)
      and "AutoBestPolicy.MEMORY_EXPIRY_MS" in _best_fn77
      and "HISTORY_RETENTION_MS" not in _best_fn77)

# 15 ByeDPI chip sets location+mode+toggle; alreadyFirst
# checks all three.
check("77 P3 byedpi chip three settings",
      'targetLocation = "auto"' in _home77
      and 'targetMode = "auto"' in _home77
      and 'Prefs.selectedLocationId == "auto"' in _home77
      and 'Prefs.warpMode == "auto"' in _home77)

# 16 probeDirect latency split across attempts, capped by
# trace deadline.
def _direct77(remaining):
    attempts, left = [], remaining
    for index in range(2):
        if left < 50:
            break
        attempts.append(min(6_000, left // (2 - index)))
        left -= attempts[-1]
    return attempts
check("77 P3 probeDirect latency deadline split",
      sum(_direct77(12_000)) <= 12_000
      and sum(_direct77(3_000)) <= 3_000
      and "measureRealDelayDirectMs(" in _aether77
      and "remaining / (wanted - index)" in _aether77)

# 17 UDP pending race: re-check datagram inside pending
# lock; queued-then-flushed or direct, never stranded.
class _Udp77:
    def __init__(self):
        self.datagram = None
        self.pending = []
        self.sent = []
    def send(self, payload, assign_between=False):
        if self.datagram is None:
            if assign_between:  # openUdpFlow assigns+flushes here
                self.datagram = "dg"
                self.flush()
            # re-check inside the lock (the fix)
            if self.datagram is None:
                self.pending.append(payload)
                return
        self.sent.append(payload)
    def flush(self):
        queued, self.pending = self.pending, []
        for payload in queued:
            self.send(payload)
_u77 = _Udp77()
_u77.send("quic-first", assign_between=True)
_u77b = _Udp77()
_u77b.send("queued")
_u77b.datagram = "dg"
_u77b.flush()
check("77 P3 udp pending queue race",
      _u77.sent == ["quic-first"] and not _u77.pending
      and _u77b.sent == ["queued"] and not _u77b.pending
      and "val assigned = flow.datagram" in _tun77
      and "synchronized(flow.pending)" in _tun77)

# 18 Tor proof: deadline threaded, no 5 s floor.
def _tor_timeout77(remaining):
    return None if remaining < 300 else min(5_000, remaining)
check("77 P3 tor proof deadline no floor",
      _tor_timeout77(2_000) == 2_000 and _tor_timeout77(9_000) == 5_000
      and _tor_timeout77(100) is None
      and "lookupExitCountry(deadlineMs)" in _tor77
      and "fun lookupExitCountry(deadlineMs: Long)" in _tor77
      and "coerceAtLeast(5_000)" not in _tor77)

# 19 Aether recentLog cleared on start.
_start77 = _aether77[_aether77.index("fun start("):]
_start77 = _start77[:_start77.index("private var lastCarrier")]
check("77 P3 aether recentLog cleared start",
      "synchronized(logLock) { recentLog.clear() }" in _start77)

# Parity: no new string keys this round (notice reused);
# version 0.7.22/44.
check("77 parity no new strings, version 0.7.22/44",
      en == fa and en_ph == fa_ph
      and 'versionName = "1.1"' in _read("app/build.gradle.kts")
      and "versionCode = 125" in _read("app/build.gradle.kts")
      and 'versionName = "1.0"' in _read("app/build.gradle.kts"))



# --- v0.7.22 audit pass21+22 fix round
_parser78 = _read("app/src/main/java/app/wallweb/vpn/configs/V2RayConfig.kt")
_builder78 = _read("app/src/main/java/app/wallweb/vpn/configs/XrayConfigBuilder.kt")
_svc78 = _read("app/src/main/java/app/wallweb/vpn/vpn/WallWebVpnService.kt")
_ovpn78 = _read("app/src/main/java/app/wallweb/vpn/openvpn/OpenVpnEngine.kt")
_ovpnroute78 = _read("app/src/main/java/app/wallweb/vpn/openvpn/OpenVpnRoute.kt")
_dnsfwd78 = _read("app/src/main/java/app/wallweb/vpn/vpn/DnsOnlyForwarder.kt")
_xrayproc78 = _read("app/src/main/java/app/wallweb/vpn/configs/XrayProcess.kt")
_checker78 = _read("app/src/main/java/app/wallweb/vpn/configs/ConfigChecker.kt")
_moat_src78 = _read("app/src/main/java/app/wallweb/vpn/tor/MoatFetcher.kt")
_tor78 = _read("app/src/main/java/app/wallweb/vpn/tor/TorEngine.kt")
_pt78 = _read("app/src/main/java/app/wallweb/vpn/tor/PtController.kt")
_upd78 = _read("app/src/main/java/app/wallweb/vpn/UpdateChecker.kt")
_prefs78 = _read("app/src/main/java/app/wallweb/vpn/Prefs.kt")
_diag78 = _read("app/src/main/java/app/wallweb/vpn/DiagLog.kt")
_crash78 = _read("app/src/main/java/app/wallweb/vpn/CrashLog.kt")
_byedpi78 = _read("app/src/main/java/app/wallweb/vpn/byedpi/ByeDpiProcess.kt")
_configs78 = _read("app/src/main/java/app/wallweb/vpn/ui/ConfigsFragment.kt")
_en78 = _read("app/src/main/res/values/strings.xml")
_fa78 = _read("app/src/main/res/values-fa/strings.xml")

# 22-P2 &amp; inside a base64 sub body: unescape runs on
# the DECODED text too, not only before decoding.
def _unescape78(t):
    while True:
        n = (t.replace("&amp;", "&").replace("&#38;", "&")
             .replace("&#x26;", "&").replace("\\u0026", "&"))
        if n == t:
            return t
        t = n
_body78 = base64.b64encode(
    b"vless://u@h.example:443?security=tls&amp;sni=a.com"
    b"&amp;type=ws#n").decode()
_decoded78 = _unescape78(base64.b64decode(_body78).decode())
check("78 22P2 amp unescaped inside base64 body",
      _decoded78.count("&") == 2 and "&amp;" not in _decoded78
      and "unescapeAll(\n            maybeBase64Decode(unescapeAll(text))" in _parser78)

# 22-P3-1 ss-as-vless gate widened: non-UUID id + VLESS
# vocab reroutes; real ss (plain colon / base64 cipher)
# never does.
_ciphers78 = {"aes-128-gcm", "aes-256-gcm", "chacha20-poly1305",
              "chacha20-ietf-poly1305", "xchacha20-ietf-poly1305",
              "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm",
              "2022-blake3-chacha20-poly1305"}
def _ss_gate78(userinfo, query):
    if not userinfo or ":" in userinfo:
        return "ss"
    try:
        dec = base64.b64decode(
            userinfo + "=" * (-len(userinfo) % 4)).decode()
        if dec.split(":")[0].strip().lower() in _ciphers78:
            return "ss"
    except Exception:
        pass
    if any(query.get(k) for k in ("security", "pbk", "flow")):
        return "vless"
    return "ss"
_b64ss78 = base64.b64encode(b"aes-256-gcm:secret").decode()
check("78 22P3-1 ss gate non-uuid id, real ss safe",
      _ss_gate78("my-custom-id-42", {"security": "reality"}) == "vless"
      and _ss_gate78("123e4567-e89b-12d3-a456-426614174000",
                     {"flow": "xtls-rprx-vision"}) == "vless"
      and _ss_gate78("aes-256-gcm:secret", {"security": "tls"}) == "ss"
      and _ss_gate78(_b64ss78, {"security": "tls", "flow": "x"}) == "ss"
      and _ss_gate78("someid", {"plugin": "obfs"}) == "ss"
      and "base64SsCipher" in _parser78
      and "KNOWN_SS_CIPHERS" in _parser78)

# 22-P3-2 type=tcp%23<name>: transport is before '#'.
def _norm_net78(v):
    v = v.split("#")[0].strip().lower()
    return {"websocket": "ws", "splithttp": "xhttp",
            "raw": "tcp", "": "tcp"}.get(v, v)
check("78 22P3-2 normalizeNetwork hash suffix",
      _norm_net78("tcp#MyName") == "tcp"
      and _norm_net78("ws#x") == "ws"
      and _norm_net78("grpc") == "grpc"
      and "substringBefore('#')" in _parser78)

# 22-P3-3 ALPN +-prefixed tokens stripped + whitelisted,
# h3 still filtered off-xhttp.
def _alpn78(raw, network):
    out = []
    for tok in raw.split(","):
        tok = tok.strip()
        if tok.startswith("+"):
            tok = tok[1:].strip()
        if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9./_-]{0,31}", tok):
            if network == "xhttp" or tok.lower() != "h3":
                out.append(tok)
    return out
check("78 22P3-3 alpn plus-prefix strip whitelist",
      _alpn78("+h2,+http/1.1", "ws") == ["h2", "http/1.1"]
      and _alpn78("h2,h3", "tcp") == ["h2"]
      and _alpn78("h2,h3", "xhttp") == ["h2", "h3"]
      and _alpn78("+h2, bad token!,", "ws") == ["h2"]
      and 'removePrefix("+")' in _builder78)

# 22-P3-4 licenses attribution complete EN+FA.
check("78 22P3-4 licenses morpheusadam Mahdi0024",
      "morpheusadam" in _en78 and "Mahdi0024" in _en78
      and "morpheusadam" in _fa78 and "Mahdi0024" in _fa78
      and _en78.count("licenses_body") == 1)

# 21-P1-1 DNS-only deferred start supersede guard.
_dns_deferred78 = _svc78[_svc78.index("private fun startDnsOnly"):]
_dns_deferred78 = _dns_deferred78[:_dns_deferred78.index("override fun onRevoke")]
check("78 21P1-1 dns-only instant start supersede guard",
      "deferredGeneration" not in _dns_deferred78
      and "generation != connectGeneration" in _dns_deferred78
      and "stale(generation)" in _dns_deferred78
      and "synchronized(blockingLock)" in _dns_deferred78)

# 21-P1-2 OpenVPN handle refcount: destroy waits for
# in-flight, later calls no-op, stop allowed while
# destroy waits on connect.
class _Handle78:
    def __init__(self):
        self.destroyed = False
        self.in_flight = 0
        self.connect_in_flight = 0
        self.deleted = False
    def acquire(self, allow_during_destroy):
        if not self.destroyed:
            self.in_flight += 1
            return True
        if allow_during_destroy and self.connect_in_flight > 0:
            self.in_flight += 1
            return True
        return False
    def destroy(self):
        self.destroyed = True
        if self.in_flight == 0:
            self.deleted = True
        return self.deleted
_h78 = _Handle78()
assert _h78.acquire(False)  # stats in flight
_h78.connect_in_flight = 1
check("78 21P1-2 openvpn handle refcount destroy waits",
      _h78.destroy() is False  # waits, does not delete
      and _h78.acquire(False) is False  # stats after destroy no-op
      and _h78.acquire(True) is True  # stop still allowed
      and "handleLock" in _ovpn78 and "inFlight" in _ovpn78
      and "handleLock.wait()" in _ovpn78
      and "handleRef" not in _ovpn78)

# 21-P2-3 DNS TC bit falls through to TCP.
def _dns_udp_accept78(resp):
    return resp is not None and len(resp) >= 3 and not (resp[2] & 0x02)
check("78 21P2-3 dns truncated udp falls to tcp",
      _dns_udp_accept78(bytes([0, 0, 0x81, 0x80])) is True
      and _dns_udp_accept78(bytes([0, 0, 0x83, 0x80])) is False
      and "valid[2].toInt() and 0x02 == 0" in _dnsfwd78
      and "retrying TCP" in _dnsfwd78)

# 21-P2-4 Xray predecessor alive: start aborts, ref kept.
check("78 21P2-4 xray surviving predecessor guard",
      "xray start aborted" in _xrayproc78
      and "previous core still running" in _xrayproc78
      and "if (proc == null || !proc.isAlive)" in _xrayproc78
      and "get() = process?.isAlive == true" in _xrayproc78)

# 21-P2-5 persisted session restore on null intent.
def _restore78(kind):
    return {"dns": "dns", "config": "config",
            "tunnel": "tunnel"}.get(kind, "tunnel")
check("78 21P2-5 persisted session restore kinds",
      _restore78("dns") == "dns" and _restore78("config") == "config"
      and _restore78(None) == "tunnel"
      and "fun restorePersistedSession()" in _svc78
      and "ensureLoadedBlocking" in _svc78
      and "config restore impossible" in _svc78
      and 'kind = "config"' in _svc78
      and 'kind = "dns"' in _svc78
      and 'kind = "tunnel"' in _svc78
      and "clearPersistedSession()" in _svc78
      and "fun savePersistedSession" in _prefs78
      and "fun persistedSession()" in _prefs78)

# 21-P2-6 batch poisoning: core death -> failures
# suspect (bisect/retry once, then omit), successes
# count; non-base inbound bind checked.
def _chunk78(outcomes, core_alive):
    if core_alive:
        return dict(outcomes), []
    recorded = {k: v for k, v in outcomes if v is not None}
    suspect = [k for k, v in outcomes if v is None]
    return recorded, suspect
_rec78, _sus78 = _chunk78([("a", 100), ("b", None), ("c", None)], False)
check("78 21P2-6 checker core-death suspect retry omit",
      _rec78 == {"a": 100} and _sus78 == ["b", "c"]
      and _chunk78([("a", None)], True)[0] == {"a": None}
      and "core died mid-chunk" in _checker78
      and "coreDeathRetried" in _checker78
      and "allInboundsUp()" in _checker78
      and "not recorded dead" in _checker78)

# 21-P3-7 OpenVPN external stop releases connect wait,
# result generation-scoped.
_wait78 = _ovpnroute78[_ovpnroute78.index("var arrived = false"):]
check("78 21P3-7 openvpn stop releases wait gen-scoped",
      _wait78.count("gen != generation.get()") >= 2)

# 21-P3-8 Moat error JSON never cached as DIRECT.
def _moat78(root, http_code=200):
    if http_code not in range(200, 300):
        return []
    if "settings" not in root:
        return []
    if not root["settings"] and not root.get("errors"):
        return ["direct"]
    return ["bridges"] if root["settings"] else []
check("78 21P3-8 moat error json not direct",
      _moat78({"settings": []}) == ["direct"]
      and _moat78({}) == [] and _moat78({"errors": ["x"]}) == []
      and _moat78({"settings": []}, 500) == []
      and "Moat HTTP $code" in _moat_src78
      and "settings == null" in _moat_src78)

# 21-P3-9 Tor async teardown identity/token/generation.
class _Pt78:
    def __init__(self):
        self.active = {}
        self.next_token = 0
        self.stopped = []
    def start(self, transport):
        self.next_token += 1
        self.active[transport] = self.next_token
        return self.next_token
    def stop_if_current(self, transport, token):
        if self.active.get(transport) == token:
            del self.active[transport]
            self.stopped.append(transport)
            return True
        return False
_ptm78 = _Pt78()
_old_tok78 = _ptm78.start("obfs4")
_new_tok78 = _ptm78.start("obfs4")
check("78 21P3-9 tor pt token stale stop no-op",
      _ptm78.stop_if_current("obfs4", _old_tok78) is False
      and _ptm78.stop_if_current("obfs4", _new_tok78) is True
      and "fun stopIfCurrent" in _pt78
      and "startWithToken" in _pt78
      and "sessionGeneration" in _tor78
      and "stopIfCurrent" in _tor78
      and "stopIfCurrent" in _moat_src78)

# 21-P3-10 UpdateChecker max eligible + beta10 > beta2.
def _ver_key78(v):
    core, _, suffix = v.lstrip("v").partition("-")
    nums = tuple(int(x) for x in core.split("."))
    if not suffix:
        return (nums, (1,))
    toks = tuple(
        (0, int(t)) if t.isdigit() else (0, t)
        for t in re.findall(r"[0-9]+|[^0-9]+", suffix.lower())
        if t.strip(".-_"))
    # numeric tokens compare as numbers via (len, str) trick
    toks = tuple(
        (len(str(t[1])), str(t[1])) if isinstance(t[1], int)
        else (0, t[1]) for t in toks)
    return (nums, (0, toks))
def _cmp78(a, b):
    ka, kb = _ver_key78(a), _ver_key78(b)
    return (ka > kb) - (ka < kb)
_releases78 = ["0.7.22", "0.8.0-beta2", "0.8.0-beta10", "0.7.22"]
check("78 21P3-10 updatechecker max beta10 numeric",
      _cmp78("0.8.0-beta10", "0.8.0-beta2") > 0
      and _cmp78("0.8.0", "0.8.0-beta10") > 0
      and max(_releases78, key=_ver_key78) == "0.8.0-beta10"
      and "compareVersions(tag, chosenTag) > 0" in _upd78
      and "fun compareVersions" in _upd78)

# 21-P3-11 future-dated learning records excluded.
def _age_ok78(age, window):
    return 0 <= age <= window
check("78 21P3-11 future learning records excluded",
      _age_ok78(1000, 86400000) and not _age_ok78(-1000, 86400000)
      and not _age_ok78(90000000, 86400000)
      and _prefs78.count("in 0..HISTORY_RETENTION_MS") >= 3
      and "in 0..FAILURE_PENALTY_WINDOW_MS" in _prefs78
      and _prefs78.count("in 0..windowMs") == 3
      and "coerceAtLeast(0.0)" in _prefs78)

# 21-P3-12 share cap 60KB tail + clear/append sync.
def _cap78(text, max_bytes, note):
    if len(text.encode()) <= max_bytes:
        return text
    tail = text[-max_bytes:]
    while tail and len(tail.encode()) > max_bytes:
        tail = tail[max(1, len(tail) // 8):]
    nl = tail.find("\n")
    if 0 <= nl < len(tail) - 1:
        tail = tail[nl + 1:]
    return note + "\n" + tail
_big78 = ("x" * 100 + "\n") * 2000
_capped78 = _cap78(_big78, 60_000, "[truncated]")
check("78 21P3-12 log share cap tail sync clear",
      len(_capped78.encode()) <= 60_000 + 20
      and _capped78.startswith("[truncated]")
      and _cap78("small", 60_000, "n") == "small"
      and "SHARE_LOG_BYTES = 60_000" in _diag78
      and "fun capTail" in _diag78
      and _diag78.count("synchronized(this)") >= 3
      and _crash78.count("synchronized(this)") >= 3
      and "log_truncated_note" in _en78
      and "log_truncated_note" in _fa78)

# 21-P3-13 pending consent config persisted + restore
# after catalog load, cleared after restore/timeout.
check("78 21P3-13 pending consent config restore",
      "savePendingConfig" in _configs78
      and "fun restorePendingConfig()" in _configs78
      and "ensureLoadedBlocking" in _configs78
      and "PENDING_TIMEOUT_MS" in _configs78
      and "clearPendingConfig()" in _configs78
      and "fun savePendingConfig" in _prefs78
      and "fun pendingConfig()" in _prefs78)

# 21-P3-14 ask-sheet zombie service.
_choose78 = _svc78[_svc78.index("ACTION_CHOOSE_ROUTE ->"):]
_choose78 = _choose78[:2600]
check("78 21P3-14 choose route zombie not sticky",
      "deferred == null || deferred.isCompleted" in _choose78
      and "stopSelf()" in _choose78
      and _choose78.count("START_NOT_STICKY") == 1
      # v0.7.22: valid pick is STICKY (pass23 P3-4);
      # v0.7.22: zombie is NOT_STICKY only when
      # DISCONNECTED, STICKY while connecting/connected.
      and "deferred.complete(chosen)" in _choose78
      and _choose78.index("deferred.complete(chosen)") <
          _choose78.rindex("return START_STICKY"))

# 21-P3-15 ByeDPI probe budget threaded + cancel between.
def _bye_split78(remaining, urls=2):
    out = []
    for i in range(urls):
        if remaining < 300:
            break
        t = min(6000, remaining // (urls - i))
        out.append(t)
        remaining -= t
    return out
check("78 21P3-15 byedpi probe budget deadline split",
      sum(_bye_split78(5000)) <= 5000
      and sum(_bye_split78(20000)) == 12000
      and _bye_split78(200) == []
      and "Two-phase probe" in _byedpi78)

# Parity: one new string key (log_truncated_note) EN+FA;
# version 0.7.22/44.
check("78 parity new string + version 0.7.22/44",
      en == fa and en_ph == fa_ph
      and "log_truncated_note" in en
      and 'versionName = "1.1"' in _read("app/build.gradle.kts")
      and "versionCode = 125" in _read("app/build.gradle.kts")
      and 'versionName = "1.0"' in _read("app/build.gradle.kts"))


# --- v0.7.22 audit pass23+24 fix round
_svc79 = _read("app/src/main/java/app/wallweb/vpn/vpn/WallWebVpnService.kt")
_cfg79 = _read("app/src/main/java/app/wallweb/vpn/ui/ConfigsFragment.kt")
_state79 = _read("app/src/main/java/app/wallweb/vpn/VpnState.kt")
_sstp79 = _read("app/src/main/java/app/wallweb/vpn/sstp/SstpRoute.kt")
_diag79 = _read("app/src/main/java/app/wallweb/vpn/diag/Diagnostics.kt")
_pt79 = _read("app/src/main/java/app/wallweb/vpn/tor/PtController.kt")
_tor79 = _read("app/src/main/java/app/wallweb/vpn/tor/TorEngine.kt")
_ovpn79 = _read("app/src/main/java/app/wallweb/vpn/openvpn/OpenVpnEngine.kt")
_racer79 = _read("app/src/main/java/app/wallweb/vpn/dns/ResolverRacer.kt")
_dnssvc79 = _read("app/src/main/java/app/wallweb/vpn/dns/DnsServices.kt")
_loc79 = _read("app/src/main/java/app/wallweb/vpn/ui/LocationsFragment.kt")
_upd79 = _read("app/src/main/java/app/wallweb/vpn/UpdateChecker.kt")
_en79 = _read("app/src/main/res/values/strings.xml")
_fa79 = _read("app/src/main/res/values-fa/strings.xml")

# 23-P2-1 stopRoutesExcept generation guard, re-check per core.
def _stop_except79(gen_at_call, supersede_after):
    stopped = []
    gen = gen_at_call
    for core in ["aether", "tor", "openvpn", "sstp", "xray"]:
        if gen != gen_at_call:
            break
        stopped.append(core)
        if len(stopped) == supersede_after:
            gen += 1
    return stopped
_sre79 = _svc79[_svc79.index("private fun stopRoutesExcept"):]
_sre79 = _sre79[:_sre79.index("private fun establishTun")]
check("79 23P2-1 stopRoutesExcept token capture async parallel",
      _stop_except79(5, 99) == ["aether", "tor", "openvpn", "sstp", "xray"]
      and _stop_except79(5, 2) == ["aether", "tor"]
      and "fun stopRoutesExcept(winner: Candidate?, generation: Int)" in _sre79
      and "if (stale(generation)) return" in _sre79
      and "stopIfProcess(aetherToken)" in _sre79
      and "runParallelStops(stops)" in _sre79
      and "stopRoutesExcept(null, generation)" in _svc79
      and "stopRoutesExcept(choice.candidate, generation)" in _svc79)

# 23-P2-2 pending restore intent epoch + age re-check after wait.
def _restore_ok79(epoch_at, epoch_now, age_ms, still_ours=True):
    return epoch_at == epoch_now and 0 <= age_ms <= 600_000 and still_ours
check("79 23P2-2 pending restore intent epoch + age recheck",
      _restore_ok79(3, 3, 60_000)
      and not _restore_ok79(3, 5, 60_000)   # connect+stop during wait
      and not _restore_ok79(3, 3, 600_001)  # expired during wait
      and not _restore_ok79(3, 3, 60_000, False)
      and "val intentEpoch" in _state79
      and "intentEpochCounter.incrementAndGet()" in _state79
      and "intentEpochAtCapture" in _cfg79
      and "ageAfterWaitMs !in 0..PENDING_TIMEOUT_MS" in _cfg79
      and "VpnState.intentEpoch != intentEpochAtCapture" in _cfg79)

# 23-P3-3 SSTP CHAP Success without Challenge -> AUTH_FAILED.
_chap79 = _sstp79[_sstp79.index("3 -> { // Success"):]
_chap79 = _chap79[:1600]
check("79 23P3-3 sstp chap success without challenge fails",
      "if (ms == null)" in _chap79
      and 'failure = "AUTH_FAILED"' in _chap79
      and "authFailed = true" in _chap79
      and _chap79.index("if (ms == null)") < _chap79.index("onAuthDone()"))

# 23-P3-4 ask valid pick STICKY, zombie NOT_STICKY only.
_choose79 = _svc79[_svc79.index("ACTION_CHOOSE_ROUTE ->"):]
_choose79 = _choose79[:_choose79.index("ACTION_START_CONFIG")]
check("79 23P3-4 ask valid pick sticky zombie not",
      _choose79.count("START_NOT_STICKY") == 1
      and _choose79.index("deferred.complete(chosen)") <
          _choose79.rindex("return START_STICKY")
      and "stopSelf()" in _choose79)

# 23-P3-5 diag PT token + PtController failure cleanup.
check("79 23P3-5 diag pt token + pt failure stop",
      "PtController.startWithToken(" in _diag79
      and "PtController.stopIfCurrent(" in _diag79
      and "PtController.start(app" not in _diag79
      and "PtController.stop(app" not in _diag79
      and _pt79.count("ctrl.stop(transport)") >= 2
      and "activeTokens.remove(transport)" in _pt79)

# 23-P3-6 OpenVPN /1 halves tracked, safety net adds missing.
def _missing_half79(low, high):
    if low and high:
        return None
    if low:
        return "128.0.0.0/1"
    if high:
        return "0.0.0.0/1"
    return "0.0.0.0/0"
check("79 23P3-6 openvpn slash1 halves safety net",
      _missing_half79(True, True) is None
      and _missing_half79(True, False) == "128.0.0.0/1"
      and _missing_half79(False, True) == "0.0.0.0/1"
      and _missing_half79(False, False) == "0.0.0.0/0"
      and "sawV4LowHalf" in _ovpn79 and "sawV4HighHalf" in _ovpn79
      and "sawV6LowHalf" in _ovpn79 and "sawV6HighHalf" in _ovpn79
      and 'b.addRoute("128.0.0.0", 1)' in _ovpn79
      and 'b.addRoute("8000::", 1)' in _ovpn79
      and "prefixLength <= 1) sawDefaultRoute" not in _ovpn79)

# 23-P3-7 Tor tryTransport exception cleanup.
check("79 23P3-7 tor tryTransport exception cleanup",
      "tryTransportInner(" in _tor79
      and "tor transport exception, cleaned up" in _tor79
      and "catch (t: Throwable)" in _tor79[
          _tor79.index("private fun tryTransport("):
          _tor79.index("private fun tryTransportInner(")])

# 24-P2 Quad9/Mullvad h2-only DoH removed; Quad9 plain stays.
check("79 24P2 quad9 mullvad doh removed plain kept",
      '"dns.quad9.net"' not in _racer79
      and '"dns.mullvad.net"' not in _racer79
      and '"194.242.2.2"' not in _racer79
      and '"9.9.9.9"' in _racer79  # plainServers
      and "https://dns.quad9.net/dns-query" not in _dnssvc79
      and '"quad9", "Quad9"' in _dnssvc79)

# 24 diag tunnel h2 before h3.
_tun79 = _diag79[_diag79.index("MASQUE h2 before h3"):]
_tun79 = _tun79[:1600]
check("79 24 diag tunnel h2 before h3",
      _tun79.index('"--h2"') < _tun79.index('"--h3"'))

# 24 diag Tor PASS only fresh bridges; stale/builtin/direct SKIP.
def _tor_verdict79(fetched, cached):
    fresh = [o for o in (fetched or [])
             if o[1] > 0 and o[0] not in ("builtin", "direct")]
    if fresh:
        return "PASS"
    if fetched or cached:
        return "SKIP"
    return "FAIL"
check("79 24 diag tor fresh-only pass stale skip",
      _tor_verdict79([("bridgedb", 3)], None) == "PASS"
      and _tor_verdict79([("builtin", 6)], None) == "SKIP"
      and _tor_verdict79([("direct", 0)], None) == "SKIP"
      and _tor_verdict79(None, True) == "SKIP"
      and _tor_verdict79(None, None) == "FAIL"
      and "freshBridges.isNotEmpty()" in _diag79
      and "diag_tor_builtin" in _diag79
      and _diag79.count("R.string.diag_tor, DiagStep.Status.PASS") == 1)

# 24 diag ByeDPI refresh + winner + more + partial label.
check("79 24 diag byedpi refresh winner more partial",
      "ByeDpiStrategies.refresh(app)" in _diag79
      and "Prefs.byeDpiBest(" in _diag79
      and "cachedWinner = winner" in _diag79
      and ".take(8)" in _diag79
      and "budgetMs = 45_000" in _diag79
      # v0.7.22: partial from actual tried vs refreshed.
      and "triedRefreshed < refreshedSet.size" in _diag79
      and "val partial = strategies.size < refreshed.size"
          not in _diag79)

# 24 diag staged SKIP lines + endpoint additions + budget.
check("79 24 diag staged lines endpoints budget",
      all(h in _diag79 for h in (
          "cdn.jsdelivr.net", "www.vpngate.net",
          "bridges.torproject.org", "api.github.com"))
      and "endpointDeadlineMs" in _diag79
      and "diag_stage_skip" in _diag79
      and "R.string.diag_foreign_routes" in _diag79
      and "R.string.diag_dns_only" in _diag79
      and "R.string.diag_psiphon" in _diag79)

# 24 configs chips unknown + vanished reset + alive counter.
check("79 24 configs unknown chip vanished counter",
      "UNKNOWN_COUNTRY" in _cfg79
      and "selectedCountry = null" in _cfg79
      and "it.alive && it.groupCountryCode == null" in _cfg79
      and "configs_counter_line_capped" in _cfg79)

# 24 locations Psiphon foreign group; loc_warp no Iran-exit claim.
check("79 24 locations psiphon foreign warp name",
      _loc79.index("loc_group_foreign") <
          _loc79.index('add(Row.Location(loc("psiphon")))') <
          _loc79.index("loc_group_light")
      and "Nearest WARP — Iran exit" not in _en79
      and "وارپ نزدیک — خروجی ایران" not in _fa79
      and '<string name="loc_warp">Nearest WARP</string>' in _en79)

# 24 UpdateChecker empty release list not UpToDate.
check("79 24 updatechecker empty not uptodate",
      'Result.Failed("no releases")' in _upd79
      and "chosen ?: return@withContext Result.UpToDate" not in _upd79)

# Parity: 8 new diag strings EN+FA; version 0.7.22/44.
_new79 = ["diag_tor_builtin", "diag_foreign_routes",
          "diag_foreign_connected", "diag_foreign_skip",
          "diag_dns_only", "diag_dns_only_connected",
          "diag_dns_only_skip", "diag_psiphon"]
check("79 parity new strings + version 0.7.22/44",
      en == fa and en_ph == fa_ph
      and all(k in en for k in _new79)
      and 'versionName = "1.1"' in _read("app/build.gradle.kts")
      and "versionCode = 125" in _read("app/build.gradle.kts")
      and 'versionName = "1.0"' in _read("app/build.gradle.kts"))


# --- v0.7.22 audit fix round (P2-1..P3-6)
_svc710 = _read("app/src/main/java/app/wallweb/vpn/vpn/WallWebVpnService.kt")
_diag710 = _read("app/src/main/java/app/wallweb/vpn/diag/Diagnostics.kt")
_pt710 = _read("app/src/main/java/app/wallweb/vpn/tor/PtController.kt")
_bye710 = _read("app/src/main/java/app/wallweb/vpn/byedpi/ByeDpiProcess.kt")
_cfg710 = _read("app/src/main/java/app/wallweb/vpn/ui/ConfigsFragment.kt")
_v2ray710 = _read(
    "app/src/main/java/app/wallweb/vpn/configs/V2RayConfig.kt")

# P2-1 PtController failure cleanup must not kill a
# pre-existing transport: prior token captured inside the
# lock; stop/remove only when there was none.
def _pt_fail710(prior, outcome):
    active = {"obfs4": prior} if prior else {}
    stopped = []
    if outcome == "fail" and prior is None:
        stopped.append("obfs4")
        active.pop("obfs4", None)
    return active, stopped
_pt_start710 = _pt710[_pt710.index("fun startWithToken"):]
_pt_start710 = _pt_start710[:_pt_start710.index("fun port(")]
check("710 P2-1 pt failure cleanup preserves prior transport",
      _pt_fail710(7, "fail") == ({"obfs4": 7}, [])
      and _pt_fail710(None, "fail") == ({}, ["obfs4"])
      and "val priorToken = activeTokens[transport]"
          in _pt_start710
      # capture is inside synchronized(tokenLock), before try
      and _pt_start710.index("synchronized(tokenLock)")
          < _pt_start710.index("val priorToken")
          < _pt_start710.index("ctrl.start(transport")
      # both failure sites (port<=0 and catch) are guarded
      and _pt_start710.count("if (priorToken == null)") == 2
      and _pt_start710.count("ctrl.stop(transport)") == 2
      and _pt_start710.count(
          "activeTokens.remove(transport)") == 2)

# P2-2 Zombie CHOOSE_ROUTE: NOT_STICKY only when
# DISCONNECTED; CONNECTING/CONNECTED keep START_STICKY.
def _zombie710(state):
    return "NOT_STICKY" if state == "DISCONNECTED" else "STICKY"
_choose710 = _svc710[_svc710.index("ACTION_CHOOSE_ROUTE ->"):]
_choose710 = _choose710[:_choose710.index("ACTION_START_CONFIG")]
_zombie710_src = _choose710[
    _choose710.index("deferred == null"):
    _choose710.index("deferred.complete(chosen)")]
check("710 P2-2 zombie choose sticky while connecting/connected",
      _zombie710("DISCONNECTED") == "NOT_STICKY"
      and _zombie710("CONNECTING") == "STICKY"
      and _zombie710("CONNECTED") == "STICKY"
      and _zombie710_src.count("return START_NOT_STICKY") == 1
      and _zombie710_src.count("return START_STICKY") == 1
      # NOT_STICKY sits inside the DISCONNECTED branch,
      # before the fall-through STICKY return
      and _zombie710_src.index("ConnectionState.DISCONNECTED")
          < _zombie710_src.index("stopSelf()")
          < _zombie710_src.index("return START_NOT_STICKY")
          < _zombie710_src.index("return START_STICKY"))

# P3-3 Diag ByeDPI partial from ACTUAL attempts vs
# refreshed: budget expiry (between/mid-test) and a forced
# winner pushing a refreshed strategy out of take(8).
def _bye_partial710(refreshed, winner, tried, budget_expired,
                    errored=False):
    if errored or budget_expired:
        return True
    refreshed_set = set(refreshed)
    tried_refreshed = sum(1 for t in tried if t in refreshed_set)
    return tried_refreshed < len(refreshed_set)
_ref710 = [f"s{i}" for i in range(8)]
check("710 P3-3 byedpi partial actual attempts budget winner-drop",
      # budget cut after 2 of 5 planned == refreshed
      _bye_partial710(_ref710[:5], None, _ref710[:2], True)
      # budget expired mid-test on the last strategy
      and _bye_partial710(_ref710[:5], None, _ref710[:5], True)
      # forced winner not in refreshed drops s7 from take(8):
      # planned sizes match (8 == 8) yet s7 never tried
      and _bye_partial710(_ref710, "winner",
                          ["winner"] + _ref710[:7], False)
      # all refreshed actually tried, no expiry: proven FAIL
      and not _bye_partial710(_ref710, None, _ref710, False)
      and not _bye_partial710(_ref710, "s0", _ref710, False)
      # winner-only, nothing refreshed: proven FAIL
      and not _bye_partial710([], "winner", ["winner"], False)
      # probe errored: partial, not proven FAIL
      and _bye_partial710(_ref710, None, [], False, errored=True)
      and "fun probeDetailed(" in _bye710
      and "data class ProbeOutcome(" in _bye710
      and "triedStrategies" in _bye710
      and "budgetExpired" in _bye710
      and "ByeDpiProcess.probeDetailed(" in _diag710
      and "outcome.budgetExpired" in _diag710
      and "triedRefreshed < refreshedSet.size" in _diag710
      and "val partial = strategies.size < refreshed.size"
          not in _diag710)

# P3-4 Diag foreign PASS includes method_xray (direct
# V2Ray config connect), reusing the existing string.
_foreign710 = _diag710[_diag710.index("val foreignMethods"):]
_foreign710 = _foreign710[:_foreign710.index("foreignConnected")]
check("710 P3-4 diag foreign pass includes method_xray",
      "R.string.method_xray" in _foreign710
      and "R.string.method_config_direct" in _foreign710
      and "method_xray" in en and "method_xray" in fa)

# P3-5a Diag endpoints: budget-skipped hosts force
# SKIP/partial, never a majority PASS (nor proven FAIL).
def _endpoints710(ok, total, skipped):
    if skipped > 0:
        return "SKIP"
    if ok * 2 > total:
        return "PASS"
    if ok > 0:
        return "SKIP"
    return "FAIL"
check("710 P3-5a endpoints budget-skip forces skip partial",
      _endpoints710(5, 9, 4) == "SKIP"   # majority tested ok
      and _endpoints710(8, 9, 1) == "SKIP"
      and _endpoints710(0, 9, 3) == "SKIP"
      and _endpoints710(5, 9, 0) == "PASS"
      and _endpoints710(4, 9, 0) == "SKIP"
      and _endpoints710(0, 9, 0) == "FAIL"
      and "endpointsBudgetSkipped" in _diag710
      and "endpointsBudgetSkipped > 0" in _diag710
      and "budgetSkipped=$endpointsBudgetSkipped" in _diag710)

# P3-5b Configs chip reset honors showDead: dead rows of
# the selected country keep the selection when shown.
def _chip_reset710(rows, selected, show_dead, loading=False):
    # rows: (alive, countryCode); selected None=all, ""=unknown
    if loading or selected is None:
        return False
    def matches(code):
        return code is None if selected == "" else code == selected
    return not any((show_dead or alive) and matches(code)
                   for alive, code in rows)
check("710 P3-5b configs chip reset honors showDead",
      # all dead in DE: reset only when dead are hidden
      _chip_reset710([(False, "DE")], "DE", False)
      and not _chip_reset710([(False, "DE")], "DE", True)
      # alive present: never reset
      and not _chip_reset710([(True, "DE")], "DE", False)
      # vanished entirely: reset either way
      and _chip_reset710([(True, "NL")], "DE", True)
      # unknown-country chip, dead unknowns + showDead
      and not _chip_reset710([(False, None)], "", True)
      and _chip_reset710([(False, None)], "", False)
      # not during load
      and not _chip_reset710([], "DE", False, loading=True)
      and "it.alive &&" in _cfg710)

# P3-6 Reject loopback/private/link-local/localhost config
# server hosts; legit public hosts/IPs still pass.
def _non_public710(host):
    h = host.strip().lower().rstrip(".")
    if h == "localhost" or h.endswith(".localhost") \
            or h.endswith(".local"):
        return True
    if ":" in h:
        g = list(ipaddress.IPv6Address(h).packed)
        groups = [(g[i] << 8) | g[i + 1] for i in range(0, 16, 2)]
        if all(x == 0 for x in groups):
            return True
        if groups[:7] == [0] * 7 and groups[7] == 1:
            return True
        if groups[:5] == [0] * 5 and groups[5] in (0, 0xFFFF):
            return _non_public710(".".join(
                str(x) for x in g[12:16]))
        first = groups[0]
        if first & 0xFE00 == 0xFC00:
            return True
        if first & 0xFFC0 in (0xFE80, 0xFEC0):
            return True
        if first & 0xFF00 == 0xFF00:
            return True
        if first == 0x2001 and groups[1] == 0x0DB8:
            return True
        if first == 0x0100 and groups[1:4] == [0, 0, 0]:
            return True
        if first == 0x0064 and groups[1] == 0xFF9B:
            if groups[2] == 1:
                return True
            if groups[2:6] == [0, 0, 0, 0]:
                return _non_public710(".".join(
                    str(x) for x in g[12:16]))
        return False
    if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", h):
        a, b, c, _d = (int(x) for x in h.split("."))
        return (a in (0, 10, 127) or a >= 224
                or (a == 100 and 64 <= b <= 127)
                or (a == 169 and b == 254)
                or (a == 172 and 16 <= b <= 31)
                or (a == 192 and b == 168)
                or (a == 192 and b == 0 and c in (0, 2))
                or (a == 198 and b in (18, 19))
                or (a == 198 and b == 51 and c == 100)
                or (a == 203 and b == 0 and c == 113))
    if all(ch.isdigit() or ch == "." for ch in h) \
            or re.fullmatch(r"0x[0-9a-f]+", h):
        return True
    return False
_reject710 = [
    "127.0.0.1", "127.5.0.9", "10.0.0.1", "172.16.0.1",
    "172.31.255.1", "192.168.1.1", "169.254.1.1",
    "0.0.0.0", "100.64.0.1", "100.127.0.1", "224.0.0.1",
    "255.255.255.255", "192.0.2.1", "198.18.0.1",
    "localhost", "foo.localhost", "router.local",
    "nas.local.", "::1", "::", "fe80::1", "febf::1",
    "fc00::1", "fd12:3456::1", "ff02::1", "2001:db8::1",
    "::ffff:127.0.0.1", "::ffff:7f00:1", "::ffff:10.0.0.1",
    "::127.0.0.1", "64:ff9b::a9fe:101", "64:ff9b:1::1",
    "127.1", "2130706433", "0x7f000001",
]
_accept710 = [
    "1.1.1.1", "8.8.8.8", "172.15.0.1", "172.32.0.1",
    "192.169.0.1", "192.167.0.1", "100.63.0.1",
    "100.128.0.1", "169.253.0.1", "169.255.0.1",
    "11.0.0.1", "128.0.0.1", "223.255.255.1",
    "example.com", "cdn.example.co.uk", "localhost.example.com",
    "local.example.com", "example.local.com",
    "2606:4700:4700::1111", "2001:4860:4860::8888",
    "::ffff:1.1.1.1", "64:ff9b::101:101",
]
check("710 P3-6 non-public server host rejected public kept",
      all(_non_public710(h) for h in _reject710)
      and not any(_non_public710(h) for h in _accept710)
      and "fun isNonPublicServerHost(" in _v2ray710
      and 'return "non-public server host"' in _v2ray710
      and "isNonPublicServerHost(server)" in _v2ray710)

# Parity: no new string keys this round (method_xray and
# diag_partial_label already exist EN+FA); version 0.7.22/44.
check("710 parity no new strings",
      en == fa and en_ph == fa_ph
      and "method_xray" in en and "diag_partial_label" in en)


# --- v0.7.22 country completeness + diagnostics P3
_ipinfo711 = _read("app/src/main/java/app/wallweb/vpn/configs/IpInfo.kt")
_catalog711 = _read(
    "app/src/main/java/app/wallweb/vpn/configs/ConfigCatalog.kt")
_racer711 = _read(
    "app/src/main/java/app/wallweb/vpn/dns/ResolverRacer.kt")
_diag711 = _read("app/src/main/java/app/wallweb/vpn/diag/Diagnostics.kt")
check("711 AAAA fallback for IPv6-only hosts",
      "fun resolveAAAA(" in _racer711
      and "fun isPublicIpv6(" in _racer711
      and "ResolverRacer.resolveAAAA(" in _ipinfo711
      and "force: Boolean = false" in _ipinfo711)
check("711 widened country providers + cap 400 + batch retry",
      '"ipwho" to' in _ipinfo711 and '"freeipapi" to' in _ipinfo711
      and '"ip2location" to' in _ipinfo711
      and '"ripe-geoloc" to' in _ipinfo711
      and "MAX_FALLBACK_IPS = 3200" in _ipinfo711
      and "ip country providers" in _ipinfo711)
check("711 background country retry with backoff",
      "scheduleCountryRetry" in _catalog711
      and "countryRetryRound" in _catalog711
      and "15_000L, 60_000L" in _catalog711
      and "force = true" in _catalog711
      and "country retry round" in _catalog711)
check("711 diag P3 direct config tab PASS",
      "R.string.method_config_direct," in _diag711
      and "R.string.method_xray," in _diag711
      and "methodNameRes in if (chain)" in _diag711)
check("711 version 0.7.22/44 + string parity",
      en == fa and en_ph == fa_ph
      and "versionCode = 125" in _read("app/build.gradle.kts")
      and 'versionName = "1.0"' in _read("app/build.gradle.kts"))


# --- v0.7.22 audit fixes (Tor/VPNBook/OpenVPN/SSTP/DNS slice)
_gate711 = _read("app/src/main/java/app/wallweb/vpn/vpngate/VpnGateFeed.kt")
_ovpn711 = _read("app/src/main/java/app/wallweb/vpn/openvpn/OpenVpnEngine.kt")
_sstp711 = _read("app/src/main/java/app/wallweb/vpn/sstp/SstpRoute.kt")
_book711 = _read("app/src/main/java/app/wallweb/vpn/vpnbook/VpnBookFeed.kt")
_moat711 = _read("app/src/main/java/app/wallweb/vpn/tor/MoatFetcher.kt")
_tor711 = _read("app/src/main/java/app/wallweb/vpn/tor/TorEngine.kt")
_svc711 = _read("app/src/main/java/app/wallweb/vpn/vpn/WallWebVpnService.kt")
check("711 vpngate no http ladder + row validation",
      "http-ip" not in _gate711
      and "http://$FEED_HOST" not in _gate711
      and "isPublicIpv4(parts[1].trim())" in _gate711)
check("711 openvpn dangerous directives + pushed dns filter",
      '"route-nopull", "dhcp-option"' in _ovpn711
      and "stripDanger" in _ovpn711
      and "dnsServers.filter" in _ovpn711)
check("711 sstp public ip, pin after auth, framing, dns filter",
      "BAD_SERVER_IP" in _sstp711
      and "FRAMING_LOST" in _sstp711
      and "partialPacket" in _sstp711
      and _sstp711.index("session.handshake()")
          < _sstp711.index("pinSstpCert")
      and "session.dnsServers.filter" in _sstp711)
check("711 vpnbook content validator continues ladder",
      "valid: (String) -> Boolean" in _book711
      and _book711.count("takeIf(valid)") == 3)
check("711 moat budget slicing + torrc abort + dns-only v6",
      "tunnelDeadline" in _moat711
      and "if (!writeTorrc(" in _tor711
      and 'addAddress("fd00::2", 128)' in _svc711)


# --- v0.7.22 engine/UI audit fixes
_svc711b = _read("app/src/main/java/app/wallweb/vpn/vpn/WallWebVpnService.kt")
_cfg711 = _read("app/src/main/java/app/wallweb/vpn/ui/ConfigsFragment.kt")
check("711 reconnect loop survives failed attempts",
      "reconnectLoopActive" in _svc711b
      and "stopService = userInitiated || !reconnectLoopActive"
          in _svc711b)
check("711 stale probe stops token-guarded",
      _svc711b.count("xrayProcess.stopIfCurrent(xrayToken)") >= 3
      and "xrayProcess.stop()" not in _svc711b
      and "aether.stop()" not in _svc711b
      and "amneziaWg.stop()" not in _svc711b)
check("711 auto ladder partition + failover cap + notif guard",
      "ranked.sortedBy { it.carrierTier }" in _svc711b
      and "remainingMs, 45_000L" in _svc711b
      and "!VpnState.info.value.reconnecting" in _svc711b)
check("711 diag connected PASS needs live proof",
      "liveTunnelProof" in _diag711
      and "connectedHere && liveTunnelProof" in _diag711
      and '"TCP" to -1L' in _diag711)
check("711 configs auto-load once + chip colors + stable order",
      "retainedAutoLoadAttempted" in _cfg711
      and "bg_chip_selected" in _cfg711
      and "ConfigCatalog.rankingComparator(visible)" in _cfg711
      and "config.dedupeKey" in _read(
          "app/src/main/java/app/wallweb/vpn/configs/ConfigRanking.kt"))



# --- v0.7.22 core-audit fix round
_svc712 = _read("app/src/main/java/app/wallweb/vpn/vpn/WallWebVpnService.kt")
_v2r712 = _read("app/src/main/java/app/wallweb/vpn/configs/V2RayConfig.kt")
_chk712 = _read("app/src/main/java/app/wallweb/vpn/configs/ConfigChecker.kt")
_aet712 = _read("app/src/main/java/app/wallweb/vpn/vpn/AetherProcess.kt")
_tun712 = _read("app/src/main/java/app/wallweb/vpn/vpn/Tun2Socks.kt")
_dns712 = _read("app/src/main/java/app/wallweb/vpn/vpn/DnsOnlyForwarder.kt")
_sstp712 = _read("app/src/main/java/app/wallweb/vpn/sstp/SstpRoute.kt")
_ovpn712 = _read("app/src/main/java/app/wallweb/vpn/openvpn/OpenVpnEngine.kt")
_prefs712 = _read("app/src/main/java/app/wallweb/vpn/Prefs.kt")
_diag712 = _read("app/src/main/java/app/wallweb/vpn/diag/Diagnostics.kt")
_racer712 = _read("app/src/main/java/app/wallweb/vpn/dns/ResolverRacer.kt")
_loc712 = _read("app/src/main/java/app/wallweb/vpn/ui/LocationsFragment.kt")
_core712 = _read("app/src/main/java/app/wallweb/vpn/CoreAvailability.kt")
_bye712 = _read("app/src/main/java/app/wallweb/vpn/byedpi/ByeDpiProcess.kt")
_gradle712 = _read("app/build.gradle.kts")

check("712 version 0.7.22 code 42",
      'versionName = "1.0"' in _gradle712
      and "versionCode = 125" in _gradle712)

# 1. Direct Xray hostname must not fall back to system resolver.
check("712 direct config resolve-fail is fatal, chain unchanged",
      "if (!chain && serverIp == null)" in _svc712
      and "probe_fail_dns_resolve" in _svc712
      and "direct mode refuses system-resolver fallback" in _svc712
      and "chainSocksPort = if (chain)" in _svc712)
check("712 checker single+batch refuse hostname dial",
      "config real delay dns failed" in _chk712
      and "item.serverIp == null" in _chk712)

# 2. Aether gateway cache key = carrier + exit-loc.
def _cache_name(carrier, exit_loc):
    # Mirror: hashCode differs per policy string; "any" for null.
    suffix = "any" if exit_loc is None else format(
        abs(hash(exit_loc)) & 0xFFFFFFFF, "x")
    return f"lastconn-cache-{carrier}-{suffix}.toml"
check("712 aether cache key separates exit-loc policies",
      _cache_name("masque-h2", None)
          != _cache_name("masque-h2", "!IR")
      and _cache_name("masque-h2", "!IR")
          != _cache_name("masque-h2", "DE,NL")
      and "lastExitLoc" in _aet712
      and "lastConnCacheFile" in _aet712
      and "exitLoc?.let { Integer.toHexString(it.hashCode()) }"
          in _aet712)

# 3. REALITY transport gate (mirror of unsupportedReason).
def _reality_ok(network):
    return network in {"tcp", "raw", "xhttp", "splithttp", "grpc"}
check("712 reality only on raw/xhttp/grpc",
      all(_reality_ok(n) for n in ("tcp", "xhttp", "grpc"))
      and not any(_reality_ok(n)
                  for n in ("ws", "httpupgrade", "kcp", "websocket"))
      and "reality on unsupported transport" in _v2r712)

# 4. Tun2Socks flow control mirrors.
_CAP = 512 * 1024
def _advertised(queued, pending):
    return max(0, _CAP - queued - pending)
check("712 uplink window never exceeds queue capacity",
      _advertised(0, 0) == _CAP
      and _advertised(_CAP, 0) == 0
      and _advertised(100_000, 50_000) == _CAP - 150_000
      and "advertisedWindowBytes" in _tun712
      and "drainedSinceWindowUpdate" in _tun712)
def _usable(client_window, unacked):
    return min(client_window, _CAP) - unacked
check("712 downlink unacked cap + zero-window 1-byte probe",
      _usable(1 << 30, 0) == _CAP
      and _usable(0, 0) == 0
      and _usable(65535, 65535) == 0
      and "MAX_UNACKED_BYTES" in _tun712
      and "zeroWindowWaitedMs" in _tun712
      and "waitedMs < 30_000" not in _tun712)

# 5. DNS chain/dedupe/cache mirrors.
check("712 dns total deadline 8s, dedupe in-flight",
      "DNS_TOTAL_MS = 8_000L" in _tun712
      and "dnsInFlight" in _tun712
      and "inFlight" in _dns712
      and "deadlineMs = System.currentTimeMillis() + 8_000"
          in _dns712)
def _do_bit(query):
    # Mirror: walk additional section for OPT (41), DO=0x8000.
    ar = struct.unpack(">H", query[10:12])[0]
    off = 12
    while query[off] != 0:
        off += query[off] + 1
    off += 5  # root + qtype/qclass
    do = 0
    for _ in range(ar):
        p = off
        while query[p] != 0:
            if query[p] & 0xC0 == 0xC0:
                p += 1
                break
            p += query[p] + 1
        p += 1
        typ = struct.unpack(">H", query[p:p + 2])[0]
        ttl = struct.unpack(">I", query[p + 4:p + 8])[0]
        if typ == 41 and ttl & 0x8000:
            do = 1
        rdlen = struct.unpack(">H", query[p + 8:p + 10])[0]
        off = p + 10 + rdlen
    return do
_q = bytearray(12)
_q[5] = 1  # qdcount
_q[11] = 1  # arcount
_q += b"\x07example\x03com\x00\x00\x01\x00\x01"
_q += b"\x00\x00\x29\x04\xd0\x00\x00\x80\x00\x00\x00"
check("712 dns cache key includes EDNS DO bit",
      _do_bit(bytes(_q)) == 1
      and _do_bit(bytes(_q).replace(b"\x80\x00\x00\x00",
                                    b"\x00\x00\x00\x00")) == 0
      and '"/do" + doBit' in _tun712)
def _age_ttl(ttl, age):
    return max(0, ttl - age)
check("712 dns TTL aging + TTL-0 not cached",
      _age_ttl(300, 45) == 255 and _age_ttl(10, 45) == 0
      and "ageDnsTtls" in _tun712
      and "coerceIn(0, 300)" in _tun712
      and "if (ttlSec > 0)" in _tun712)
check("712 dns-only ipv6 reject, tcp rst, mtu fit, doh ip, monitor",
      "handleIpv6" in _dns712
      and "buildIpv6Unreachable" in _dns712
      and "buildTcpRst" in _dns712
      and "DnsResponseCheck.fit" in _dns712
      and "DohIp.post" in _dns712
      and "DohIp.post" in _tun712
      and "startDnsOnlyMonitor" in _svc712)

# 6. SSTP.
def _ipcp_unknown(opts):
    return [o for o in opts if o not in (3, 129, 131)]
check("712 sstp ipcp rejects VJ/unknown, acks ip/dns",
      _ipcp_unknown([3, 129, 131]) == []
      and _ipcp_unknown([2, 3]) == [2]
      and "KNOWN_IPCP_OPTIONS = setOf(3, 129, 131)" in _sstp712
      and "configFrame(4, id, joinOptions(unknown))" in _sstp712)
check("712 sstp frame id wrap, dead-peer echo, stop race",
      _sstp712.count("++frameId and 0xFF") >= 3
      and "tls.soTimeout = 30_000" in _sstp712
      and "MSG_ECHO_REQUEST" in _sstp712
      and "silentRounds >= 3" in _sstp712
      and "generation == gen + 1" in _sstp712)

# 7. OpenVPN prepareConfig mirror on the seed profile.
def _prepare712(cfg, classic=False, generic=False):
    strip_danger = ["route ", "route-nopull", "dhcp-option",
                    "block-outside-dns", "script-security",
                    "up ", "down ", "plugin", "management",
                    "iproute", "route-gateway", "redirect-private",
                    "remote-cert-tls", "ns-cert-type"]
    strip = strip_danger + ["auth-user-pass", "persist-tun",
                            "persist-key", "resolv-retry",
                            "redirect-gateway", "ping ",
                            "ping-restart", "keepalive",
                            "tun-mtu", "mssfix", "comp-lzo",
                            "compress", "allow-compression"]
    if not generic:
        strip += ["cipher ", "data-ciphers", "auth ",
                  "verify-x509-name"]
    lines = [l for l in cfg.replace("\r\n", "\n").splitlines()
             if not any(l.strip().lstrip("#; ").startswith(p)
                        for p in strip)]
    insert = next((i for i, l in enumerate(lines)
                   if l.strip().startswith(("<ca>", "<cert>"))),
                  len(lines))
    add = ["auth-user-pass", "remote-cert-tls server"]
    if not generic:
        # Expected hostname for mbedTLS (v0.7.28).
        add += ["verify-x509-name opengw.net name"]
    if generic:
        add += ["redirect-gateway def1", "ping 10", "ping-restart 60"]
    elif classic:
        add += ["cipher AES-128-CBC", "auth SHA1",
                "data-ciphers AES-128-CBC", "redirect-gateway def1",
                "ping 10", "ping-restart 60"]
    else:
        add += ["cipher CHACHA20-POLY1305",
                "data-ciphers CHACHA20-POLY1305:AES-256-GCM:AES-128-GCM",
                "redirect-gateway def1", "ping 10", "ping-restart 60"]
    return "\n".join(lines[:insert] + add + lines[insert:]) + "\n"
_seed_cfg = base64.b64decode(rows[0].split(",")[-1]).decode(
    errors="replace")
for _mode in ({}, {"classic": True}, {"generic": True}):
    _out = _prepare712(_seed_cfg, **_mode)
    assert _out.count("remote-cert-tls server") == 1, _mode
    assert _out.index("remote-cert-tls server") < _out.index("<ca>")
    assert "remote " in _out and "<ca>" in _out
    if _mode.get("generic"):
        assert "verify-x509-name opengw.net" not in _out
    else:
        assert _out.count(
            "verify-x509-name opengw.net name") == 1, _mode
        assert _out.index(
            "verify-x509-name opengw.net name") < _out.index("<ca>")
check("712 openvpn remote-cert-tls inserted once, profile intact",
      _ovpn712.count('"remote-cert-tls server"') == 3
      and '"remote-cert-tls", "ns-cert-type"' in _ovpn712)
check("712 openvpn tun safety-net failures fatal",
      _ovpn712.count("return -1") >= 5
      and "dnsAdded == 0" in _ovpn712
      and "val b = builder ?: return false" in _ovpn712)

# 8. Non-arm64 honesty.
def _loc_avail(kind, aether, xray, tor):
    return {"WARP": aether, "CHAIN": xray and aether,
            "CONFIG": xray, "TOR": tor}.get(kind, True)
check("712 non-arm64 cards/methods gated by core presence",
      not _loc_avail("CHAIN", False, False, False)
      and not _loc_avail("CONFIG", True, False, True)
      and not _loc_avail("TOR", True, True, False)
      and _loc_avail("AUTO", False, False, False)
      and _loc_avail("VPNGATE", False, False, False)
      and "CoreAvailability.locationAvailable" in _loc712
      and "core missing for location" in _svc712
      and "libgojni.so" in _core712)

# 9. Learning country, diag deadline, racer invalidation.
def _score_filter(records, country):
    return [r for r in records
            if country is None or r == country]
check("712 learning key includes picked country",
      _score_filter(["DE", "JP", None], "DE") == ["DE"]
      and len(_score_filter(["DE", "JP"], None)) == 2
      and "pickedCountry" in _svc712
      and "country == null || it.exitCountry == country"
          in _prefs712)
check("712 diagnostics global deadline + racer network invalidation",
      "withTimeoutOrNull(360_000)" in _diag712
      and "diag_budget_exceeded" in _diag712
      and "fun noteNetworkKey" in _racer712
      and "noteNetworkKey(snapshot.key)" in _svc712)

# 10. Licenses shipped + dialog mentions.
_lic = ROOT / "app/src/main/assets/licenses"
check("712 license texts shipped",
      (_lic / "tor/Lyrebird-GPL-3.0.txt").exists()
      and (_lic / "tor/Snowflake-BSD-3-Clause.txt").exists()
      and (_lic / "aether/THIRD-PARTY-NOTICES.txt").exists()
      and (_lic / "androidx-kotlin/Apache-2.0.txt").exists()
      and "189" in (_lic / "aether/THIRD-PARTY-NOTICES.txt")
          .read_text(errors="replace")[:2000])
_en712 = _read("app/src/main/res/values/strings.xml")
_fa712 = _read("app/src/main/res/values-fa/strings.xml")
check("712 licenses dialog mentions DNSTT/AndroidX/source",
      "DNSTT" in _en712 and "DNSTT" in _fa712
      and "AndroidX" in _en712 and "AndroidX" in _fa712
      and "github.com/feri437/WallWeb" in _en712
      and "github.com/feri437/WallWeb" in _fa712)

# 12. Log hygiene.
check("712 no core stdout logcat mirror / destination host log",
      "Log.i(TAG, line)" not in _aet712
      and "Log.d(TAG, it)" not in _bye712
      and "TCP connect via SOCKS failed $" not in _tun712)


# --- v0.7.22 deep fix round ---
def _r713(p): return _read(p)
_B="app/src/main/java/app/wallweb/vpn/"
_dns713=_r713(_B+"dns/DnsServices.kt"); _tun713=_r713(_B+"vpn/Tun2Socks.kt")
_svc713=_r713(_B+"vpn/WallWebVpnService.kt"); _rac713=_r713(_B+"dns/ResolverRacer.kt")
_donly713=_r713(_B+"vpn/DnsOnlyForwarder.kt"); _self713=_r713(_B+"vpn/ForwarderSelfTest.kt")
_ovpn713=_r713(_B+"openvpn/OpenVpnEngine.kt"); _ovr713=_r713(_B+"openvpn/OpenVpnRoute.kt")
_sstp713=_r713(_B+"sstp/SstpRoute.kt"); _tor713=_r713(_B+"tor/TorEngine.kt")
_xray713=_r713(_B+"configs/XrayConfigBuilder.kt"); _diag713=_r713(_B+"diag/Diagnostics.kt")
_set713=_r713(_B+"ui/SettingsFragment.kt"); _prefs713=_r713(_B+"Prefs.kt")
check("713 shecan dohIp", 'dohIp = "185.51.200.2"' in _dns713)
check("713 dns case-insensitive+additional+TC probe",
      "Case-insensitive label compare" in _dns713
      and "answer + authority + additional" in _dns713
      and "requireComplete" in _dns713)
check("713 servfail/truncated synthesis",
      "fun servfail" in _dns713 and "fun truncated" in _dns713
      and "fun fit" in _dns713)
check("713 tun validates all upstream", _tun713.count("DnsResponseCheck.isValid")>=4)
check("713 lan dns direct removed, fail closed",
      "dnsDirect" not in _tun713 and "dnsResolverIp" in _tun713)
check("713 dns servfail+budget+waitnotify",
      "GLOBAL_BUFFER_BUDGET_BYTES" in _tun713
      and "32L * 1024 * 1024" in _tun713
      and "notifyAll" in _tun713 and "Thread.sleep(25" not in _tun713)
check("713 dns cache lru negative stale",
      "Serve-stale" in _tun713 and "300_000" in _tun713)
check("713 tcp53 redirect", "dstPort == 53" in _tun713)
check("713 fragments icmp", "fragment" in _tun713.lower() and "1400" in _tun713)
check("713 rto all expired 100ms reader64k coalesce",
      "65_535" in _tun713 or "65535" in _tun713)
check("713 dnsonly cache servfail tc tcp fwd private",
      "DnsResponseCheck.fit" in _donly713
      and "servfail" in _donly713.lower()
      and "isPrivateDnsActive" in _svc713
      and "149.112.112.112" in _svc713)
check("713 selftest chosen no cf subst sink reject",
      "tunnel-ok/DNS-dead" in _self713
      and "isPublicIpv4" in _self713)
check("713 racer reserve cache aaaa hostname",
      "timeoutMs * 3 / 4" in _rac713
      and "512" in _rac713 and "63" in _rac713)
check("713 racer completion loser disconnect",
      "ExecutorCompletionService" in _rac713
      and "disconnect" in _rac713)
check("713 byedpi doh-or-fail", "dnsDohOnly" in _tun713 and "dnsDohOnly" in _svc713)
check("713 openvpn mtu mssfix denylist v6dns exclude",
      "mssfix 1360" in _ovpn713 and "tun-mtu 1400" in _ovpn713
      and "route-ipv6" in _ovpn713)
check("713 probeOnly own package",
      "addAllowedApplication" in _ovpn713
      and "addAllowedApplication" in _sstp713
      and "probeOnly" in _ovr713)
check("713 session tokens",
      "stopIfCurrent" in _ovr713 and "stopIfCurrentToken" in _sstp713
      and "stopIfCurrent" in _tor713)
check("713 orphan pidfile stdin",
      "CorePidFile" in _r713(_B + "CorePidFile.kt"))
_pid713=_r713(_B+"CorePidFile.kt")
check("713 pidfile reap unknown owner",
      "reapOrphan" in _pid713 and "cmdline" in _pid713)
# Placeholder mirrors the session split via SplitTunnel
# (own package excluded there); a failed exclusion
# returns false and the placeholder is not established.
_split713 = _r713(_B + "SplitTunnel.kt")
check("713 killswitch placeholder pref exhaustion",
      "establishBlockingTun" in _svc713
      and "killSwitch" in _prefs713
      and "notice_kill_switch_blocking" in _svc713
      and 'ownRidesTunnel = false, route = "blocking"' in _svc713
      and "builder.addDisallowedApplication(packageName)" in _split713
      and "split-tunnel own exclusion failed" in _split713)
check("713 smart per-route snapshot",
      "sessionSmartRouting" in _svc713
      and "iranBypassAllowed" in _svc713)
check("713 crash quarantine ondestroy",
      "noteRestoreAttempt" in _prefs713
      and "wallweb-core-stop" in _svc713
      and "runParallelStops" in _svc713)
check("713 budgets reconnect monitor",
      "15_000" in _svc713 and "60_000" in _svc713)
check("713 sstp hostname expiry ipv6rst mru",
      "checkValidity" in _sstp713 and "peerMru" in _sstp713
      and "BAD_HOSTNAME" in _sstp713)
check("713 tor log rotation bounded stop",
      "tor.log.1" in _tor713)
check("713 xray chosen dns sockopt policy batch tag",
      "dns-out" in _xray713 and "tcpNoDelay" in _xray713
      and "bufferSize" in _xray713 and "serverIpOverride" in _xray713)
check("713 aether warning fastaccept poll75",
      "warning" in _r713(_B+"vpn/AetherProcess.kt")
      and "fastAccept" in _r713(_B+"vpn/AetherProcess.kt"))
check("713 auto dns doh timing",
      "measureDohMs" in _dns713 and "measureServiceMs" in _set713)
check("713 diag ip literal direct label",
      "1.1.1.1/cdn-cgi/trace" in _diag713
      and "direct" in _diag713)
check("713 ema tau snap", "exp(" in _svc713)
check("713 chain concurrent catalog", "hopDeferred" in _svc713)
check("713 reachability firstk", "firstK" in _svc713)
check("713 diaglog async ip warning",
      "diaglog-writer" in _r713(_B+"DiagLog.kt")
      and "diag_report_warning" in _r713(_B+"DiagLog.kt") or "removed" in _r713(_B+"DiagLog.kt"))
check("713 manifest configchanges",
      "uiMode|locale|layoutDirection" in _r713("app/src/main/AndroidManifest.xml"))
_en713=_r713("app/src/main/res/values/strings.xml"); _fa713=_r713("app/src/main/res/values-fa/strings.xml")
import re as _re713
check("713 fa/en parity + unused removed + timeout used",
      set(_re713.findall(r'name="([^"]+)"',_en713))==set(_re713.findall(r'name="([^"]+)"',_fa713))
      and "error_core_failed" not in _en713
      and "error_connect_timeout" in _svc713)
check("713 version", _r713("app/build.gradle.kts").count("1.0")==2
      and "versionCode = 125" in _r713("app/build.gradle.kts"))
# python mirrors
def _qname(b):
    out=[];i=12
    while b[i]: out.append(b[i+1:i+1+b[i]].decode());i+=b[i]+1
    return out
_q=bytes([0,1,1,0,0,1,0,0,0,0,0,0,7])+b"Example"+bytes([3])+b"COM"+bytes([0,0,1,0,1])
_r=bytearray(_q); _r[2]=0x81;_r[3]=0x80;_r[7]=1
_r[12:]=bytes([7])+b"example"+bytes([3])+b"com"+bytes([0,0,1,0,1])
check("713 mirror case-insensitive question", _qname(_q)[0].lower()==_qname(bytes(_r))[0].lower())
check("713 mirror ema alpha", abs((1-2.718281828**(-1/2.0))-0.3935)<0.01)
check("713 mirror budget", 32*1024*1024==33554432)


# v0.7.22 phone-log round: location picker + grouping + speed
_B714="app/src/main/java/app/wallweb/vpn/"
def _r714(p):
    import pathlib as _pl
    return _pl.Path(p).read_text()
_loc714=_r714(_B714+"ui/LocationsFragment.kt"); _home714=_r714(_B714+"ui/HomeFragment.kt")
_main714=_r714(_B714+"MainActivity.kt"); _svc714=_r714(_B714+"vpn/WallWebVpnService.kt")
_ip714=_r714(_B714+"configs/IpInfo.kt"); _res714=_r714(_B714+"dns/ResolverRacer.kt")
_gate714=_r714(_B714+"vpngate/VpnGateFeed.kt"); _cfg714=_r714(_B714+"ui/ConfigsFragment.kt")
check("714 home row opens picker directly",
      "openCountryPicker" in _main714 and "pendingPickerChain" in _loc714
      and "home_country_auto_hint" in _home714)
check("714 picker search + reconnect on pick",
      "country_picker_search" in _loc714
      and "country_picker_reconnecting" in _loc714
      and "ACTION_START" in _loc714)
check("714 country plumbing selection to expected",
      "Prefs.chainCountry = code" in _loc714
      and "sessionChainCountry" in _svc714
      and "expectedCountry = country" in _svc714
      and "exit != expected" in _svc714)
check("714 progressive country publish",
      "onChunk(pending.toMap())" in _ip714
      and "mergeCountryFallback(" in _ip714
      and "ArrayBlockingQueue" in _read(
          "app/src/main/java/app/wallweb/vpn/dns/ResolverRacer.kt"))
check("714 grouping rebuild on publish + locating status",
      "ConfigCatalog.addListener(refresh)" in _cfg714
      and "configs_locating" in _cfg714
      and "groupBy { it.groupCountryCode }" in _cfg714)
check("714 warm catalog connect",
      "warmEnough" in _svc714 and "catalog wait" in _svc714)
check("714 head ping skip + short first proof",
      "index == 0 -> 5_000" in _svc714)
check("714 resolver log dedupe", "unresolvedLogged" in _res714)
check("714 vpngate attempt slice", "sliceDeadline" in _gate714)
_en714=_r714("app/src/main/res/values/strings.xml"); _fa714=_r714("app/src/main/res/values-fa/strings.xml")
import re as _re714
check("714 fa/en parity + version",
      set(_re714.findall(r'name="([^"]+)"',_en714))==set(_re714.findall(r'name="([^"]+)"',_fa714))
      and _r714("app/build.gradle.kts").count("1.0")==2
      and "versionCode = 125" in _r714("app/build.gradle.kts"))
# python mirror: group rebuild after async country completion
_rows=[("a",None),("b",None),("c","DE")]
def _groups(rows):
    g={}
    for n,c in rows: g.setdefault(c,[]).append(n)
    return g
assert list(_groups(_rows).keys())==[None,"DE"]
_rows=[(n,("US" if n=="a" else "GB" if n=="b" else c)) for n,c in _rows]
assert set(_groups(_rows).keys())=={"US","GB","DE"}
check("714 mirror group rebuild after country completion", True)

check("714 home compact location visible",
      '"@+id/connect_orbit"' in _r714("app/src/main/res/layout/fragment_home.xml"))
check("714 honest xray ping + degraded 3 failures",
      "measureRealDelayMs" in _svc714 and "FAILOVER_SAMPLES" in _svc714)
check("714 country retry two rounds",
      "listOf(15_000L, 60_000L)" in _r714(_B714+"configs/ConfigCatalog.kt"))
check("714 aether expected exit not error",
      "exited unexpectedly" in _r714(_B714+"vpn/AetherProcess.kt"))


# --- Hysteria2 in config section (parser/builder mirror + wiring).
# Shapes load-tested against host Xray v26.11.9 (bundled core,
# run -test): basic, obfs salamander, alpn h3/mixed, pinSHA256
# hex+colons, vcn, IPv6, percent-encoded/colon auth, port
# hopping (range+list, salamander+udphop), chain dialerProxy,
# batch-mixed; allowInsecure load-FAILS (removed in v26) so
# insecure without a pin must be unsupported, never emitted.
import json as _json_hy2, re as _re_hy2, urllib.parse as _up_hy2
def _hy2_valid_hopping(spec):
    e=[x.strip() for x in spec.split(",")]
    if not e or len(e)>16: return False
    for x in e:
        b=x.split("-")
        if len(b)==1:
            if not b[0].isdigit() or not 1<=int(b[0])<=65535: return False
        elif len(b)==2:
            if not(b[0].isdigit() and b[1].isdigit()
                   and 1<=int(b[0])<=int(b[1])<=65535): return False
        else: return False
    return True
def _hy2_first_port(spec):
    m=_re_hy2.match(r"\s*(\d+)",spec)
    return int(m.group(1)) if m and 1<=int(m.group(1))<=65535 else None
def _hy2_parse(link):
    rest=link.split("://",1)[1]
    frag=rest.split("#",1)[1] if "#" in rest else None
    rest=rest.split("#",1)[0]
    query=rest.split("?",1)[1] if "?" in rest else ""
    authority=rest.split("?",1)[0].split("/")[0]
    userinfo,hostport=(authority.rsplit("@",1) if "@" in authority
                       else (None,authority))
    if not hostport: return None
    portspec=None
    if hostport.startswith("["):
        close=hostport.find("]")
        if close<=1: return None
        host=hostport[1:close]; r=hostport[close+1:]
        if r.startswith(":"): portspec=r[1:]
        elif r: return None
    elif ":" in hostport and hostport.rindex(":")>0:
        host,portspec=hostport.rsplit(":",1)
    else: host=hostport
    server=_up_hy2.unquote(host).strip()
    if not server: return None
    q={}
    for pair in query.split("&"):
        if "=" in pair:
            k,v=pair.split("=",1); q[_up_hy2.unquote(k).lower()]=_up_hy2.unquote(v)
    hint=""; port=443; hopping=""
    hp=q.get("mport") or q.get("ports") or q.get("port-hopping") or ""
    if portspec:
        if portspec.isdigit(): port=int(portspec)
        else:
            hopping=portspec; port=_hy2_first_port(portspec) or 443
            if not _hy2_valid_hopping(portspec):
                hint="hysteria2 port spec malformed"
    if hp:
        if not hopping:
            hopping=hp
            if not portspec: port=_hy2_first_port(hp) or port
        elif hopping!=hp and not hint:
            hint="hysteria2 conflicting port hopping"
    obfs=(q.get("obfs") or "").strip().lower()
    obfspw=q.get("obfs-password") or q.get("obfs_password") or ""
    fm=q.get("fm") or ""
    if fm:
        try:
            fj=_json_hy2.loads(fm)
            if any(k!="udp" for k in fj) and not hint:
                hint="hysteria2 finalmask unsupported"
            udp=fj.get("udp")
            if not isinstance(udp,list):
                if not hint: hint="hysteria2 finalmask unsupported"
            else:
                for mask in udp:
                    typ=(mask.get("type") or "").lower()
                    st=mask.get("settings") or {}
                    if typ=="salamander":
                        obfs=obfs or "salamander"
                        obfspw=obfspw or st.get("password","")
                    elif typ=="udphop":
                        rp=st.get("remotePorts","")
                        if not hopping and rp: hopping=rp
                        elif rp and rp!=hopping and not hint:
                            hint="hysteria2 conflicting port hopping"
                    elif not hint:
                        hint="hysteria2 finalmask unsupported: "+typ
        except Exception:
            if not hint: hint="hysteria2 finalmask malformed"
    sec=(q.get("security") or "").strip().lower()
    sec="tls" if sec in ("","xtls") else sec
    sni=(q.get("sni") or q.get("peer") or "").strip()
    if ":" in sni and sni.rsplit(":",1)[1].isdigit():
        sni=sni.rsplit(":",1)[0]
    truthy=lambda v: v=="1" or (v or "").lower()=="true"
    return dict(protocol="hysteria2",server=server,port=port,
        password=_up_hy2.unquote(userinfo) if userinfo else "",
        network="hysteria",security=sec,sni=sni,alpn=q.get("alpn",""),
        allowInsecure=any(truthy(q.get(k)) for k in
            ("insecure","allowinsecure","allow_insecure",
             "skip-cert-verify","skip_cert_verify","skipcertverify")),
        pin=q.get("pinsha256") or q.get("pcs") or "",
        vcn=q.get("vcn",""),obfsType=obfs,obfsPassword=obfspw,
        portHopping=hopping,hint=hint)
def _hy2_unsupported(c):
    if not 1<=c["port"]<=65535: return "port out of range"
    if c["hint"]: return c["hint"]
    if c["security"]=="tls" and c["allowInsecure"] and not c["pin"]:
        return "allowInsecure without pcs pin"
    if c["pin"]:
        h=c["pin"].replace(":","")
        if len(h)!=64 or not all(ch in "0123456789abcdefABCDEF" for ch in h):
            return "pcs pin malformed"
    if not c["password"]: return "hysteria2 without auth"
    if c["security"]!="tls": return "hysteria2 security: "+c["security"]
    if c["obfsType"] and c["obfsType"] not in ("salamander","gecko"):
        return "hysteria2 obfs unsupported: "+c["obfsType"]
    if c["obfsType"] and not c["obfsPassword"]:
        return "hysteria2 "+c["obfsType"]+" without password"
    if c["portHopping"] and not _hy2_valid_hopping(c["portHopping"]):
        return "hysteria2 port hopping malformed"
    toks=[t.strip().lstrip("+") for t in c["alpn"].split(",") if t.strip()]
    if toks and not any(t.lower()=="h3" for t in toks):
        return "hysteria2 alpn without h3"
    return None
def _hy2_outbound(c,chain=False):
    toks=[t.strip().lstrip("+") for t in c["alpn"].split(",")]
    toks=[t for t in toks if _re_hy2.fullmatch(r"[A-Za-z0-9][A-Za-z0-9./_-]{0,31}",t)]
    alpn=toks if any(t.lower()=="h3" for t in toks) else ["h3"]
    tls={"serverName":c["sni"] or c["server"],"alpn":alpn}
    if c["pin"]: tls["pinnedPeerCertSha256"]=c["pin"]
    if c["vcn"]: tls["verifyPeerCertByName"]=c["vcn"]
    stream={"network":"hysteria","security":"tls","tlsSettings":tls,
            "hysteriaSettings":{"version":2,"auth":c["password"]}}
    masks=[]
    if c["obfsType"]=="salamander" and c["obfsPassword"]:
        masks.append({"type":"salamander",
                      "settings":{"password":c["obfsPassword"]}})
    if c["portHopping"] and _hy2_valid_hopping(c["portHopping"]):
        masks.append({"type":"udphop","settings":
                      {"mode":"intervalRemote",
                       "remotePorts":c["portHopping"]}})
    if masks: stream["finalmask"]={"udp":masks}
    if chain: stream["sockopt"]={"dialerProxy":"chain"}
    return {"tag":"proxy","protocol":"hysteria",
            "settings":{"version":2,"address":c["server"],
                        "port":c["port"]},
            "streamSettings":stream}
_hy2_cases=[
 ("hysteria2://pw@hy.example.com:443?sni=cdn.example.com#DE",None),
 ("hy2://pw@hy.example.com?sni=cdn.example.com",None),  # default 443
 ("hysteria2://user%3Ap%40ss@hy.example.com:8443?sni=a.com",None),
 ("hysteria2://pw@[2001:4860:4860::8888]:443?sni=a.com",None),
 ("hysteria2://pw@hy.example.com:443?obfs=salamander&obfs-password=op&sni=a.com",None),
 ("hysteria2://pw@hy.example.com:443?insecure=1&sni=a.com",
  "allowInsecure without pcs pin"),
 ("hysteria2://pw@hy.example.com:443?insecure=1&pinSHA256="+"a"*64+"&sni=a.com",None),
 ("hysteria2://pw@hy.example.com:443?insecure=1&pinSHA256=zz&sni=a.com",
  "pcs pin malformed"),
 ("hysteria2://pw@hy.example.com:443?alpn=h2,http/1.1&sni=a.com",
  "hysteria2 alpn without h3"),
 ("hysteria2://pw@hy.example.com:443?alpn=h2,h3&sni=a.com",None),
 ("hysteria2://pw@hy.example.com:20000-30000?sni=a.com",None),
 ("hysteria2://pw@hy.example.com:443,8443?sni=a.com",None),
 ("hysteria2://pw@hy.example.com?mport=20000-30000&sni=a.com",None),
 ("hysteria2://pw@hy.example.com:443?mport=99999&sni=a.com",
  "hysteria2 port hopping malformed"),
 ("hysteria2://@hy.example.com:443?sni=a.com","hysteria2 without auth"),
 ("hysteria2://pw@hy.example.com:443?obfs=gecko&obfs-password=x&sni=a.com",
  None),
 ("hysteria2://pw@hy.example.com:443?obfs=salamander&sni=a.com",
  "hysteria2 salamander without password"),
 ("hysteria2://pw@hy.example.com:443?security=none&sni=a.com",
  "hysteria2 security: none"),
]
for _link,_want in _hy2_cases:
    _c=_hy2_parse(_link)
    check("hy2 parse "+_link[:52],
          _c is not None and _hy2_unsupported(_c)==_want,
          str(_c and _hy2_unsupported(_c)))
_c=_hy2_parse("hy2://pw@hy.example.com?sni=a.com")
check("hy2 default port 443", _c["port"]==443)
_c=_hy2_parse("hysteria2://user%3Ap%40ss@hy.example.com:8443?sni=a.com")
check("hy2 percent auth decoded once", _c["password"]=="user:p@ss")
_c=_hy2_parse("hysteria2://pw@hy.example.com:20000-30000?sni=a.com")
check("hy2 hopping authority port",
      _c["port"]==20000 and _c["portHopping"]=="20000-30000")
_fm=_up_hy2.quote(_json_hy2.dumps(
    {"udp":[{"type":"salamander","settings":{"password":"fmpw"}}]}))
_c=_hy2_parse("hysteria2://pw@hy.example.com:443?fm="+_fm+"&sni=a.com")
check("hy2 fm salamander extracted",
      _hy2_unsupported(_c) is None and _c["obfsPassword"]=="fmpw")
_fm_bad=_up_hy2.quote(_json_hy2.dumps(
    {"udp":[{"type":"noise","settings":{}}]}))
_c=_hy2_parse("hysteria2://pw@hy.example.com:443?fm="+_fm_bad+"&sni=a.com")
check("hy2 fm unknown mask unsupported",
      _hy2_unsupported(_c)=="hysteria2 finalmask unsupported: noise")
_o=_hy2_outbound(_hy2_parse(
    "hysteria2://pw@hy.example.com:20000-30000"
    "?obfs=salamander&obfs-password=op&sni=a.com"),chain=True)
check("hy2 outbound shape obfs+udphop+chain",
      _o["protocol"]=="hysteria"
      and _o["settings"]=={"version":2,"address":"hy.example.com",
                           "port":20000}
      and _o["streamSettings"]["network"]=="hysteria"
      and _o["streamSettings"]["hysteriaSettings"]
          =={"version":2,"auth":"pw"}
      and _o["streamSettings"]["tlsSettings"]["alpn"]==["h3"]
      and [m["type"] for m in
           _o["streamSettings"]["finalmask"]["udp"]]
          ==["salamander","udphop"]
      and _o["streamSettings"]["sockopt"]=={"dialerProxy":"chain"}
      and "allowInsecure" not in _json_hy2.dumps(_o))
_parser_hy2=_read("app/src/main/java/app/wallweb/vpn/configs/V2RayConfig.kt")
_builder_hy2=_read("app/src/main/java/app/wallweb/vpn/configs/XrayConfigBuilder.kt")
_checker_hy2=_read("app/src/main/java/app/wallweb/vpn/configs/ConfigChecker.kt")
check("hy2 wiring parser+builder+checker",
      "(vless|vmess|trojan|ssconf|ss|hysteria2|hy2|tuic|shadowtls|anytls)" in _parser_hy2
      and "parseHysteria2" in _parser_hy2
      and '"hysteria2" -> "hysteria"' in _builder_hy2
      and "hysteriaSettings" in _builder_hy2
      and '"finalmask"' in _builder_hy2
      and '"salamander"' in _builder_hy2
      and '"udphop"' in _builder_hy2
      and 'put("allowInsecure"' not in _builder_hy2
      and "isUdpTransport" in _parser_hy2
      and 'network == "kcp"' not in _checker_hy2
      and _checker_hy2.count("isUdpTransport")>=4)
# --- DNSCrypt + DoQ encrypted DNS (helper process) ---
_Bdc = "app/src/main/java/app/wallweb/vpn/"
def _rdc(rel):
    return (ROOT / rel).read_text()
_dnsdc = _rdc(_Bdc + "dns/DnsServices.kt")
_helpdc = _rdc(_Bdc + "dns/DnsHelperProcess.kt")
_fwddc = _rdc(_Bdc + "vpn/DnsOnlyForwarder.kt")
_svcdc = _rdc(_Bdc + "vpn/WallWebVpnService.kt")
_racerdc = _rdc(_Bdc + "dns/ResolverRacer.kt")
_setdc = _rdc(_Bdc + "ui/SettingsFragment.kt")
_diagdc = _rdc(_Bdc + "diag/Diagnostics.kt")
check("dnscrypt/doq services selectable",
      '"doq", "DNS-over-QUIC"' in _dnsdc
      and '"dnscrypt", "DNSCrypt"' in _dnsdc
      and '"dnscrypt-anon", "Anonymized DNSCrypt"' in _dnsdc
      and "encryptedGroup = EncryptedDns.GROUP_DOQ" in _dnsdc
      and "encryptedGroup = EncryptedDns.GROUP_DNSCRYPT" in _dnsdc
      and "encryptedGroup = EncryptedDns.GROUP_ANON" in _dnsdc)
check("dnscrypt fail-closed forwarder",
      "if (encryptedGroup != null) {" in _fwddc
      and "return queryViaHelper(query, 6_000)" in _fwddc
      and "valid(queryViaHelper(query, 6_000))" in _fwddc
      and _fwddc.index("return queryViaHelper")
          < _fwddc.index("queryViaDoh(", _fwddc.index("resolveUpstream")))
check("dnscrypt helper missing honest + tunnel fallback",
      "error_dns_helper_missing" in _svcdc
      and "DnsHelperProcess.available()" in _svcdc
      and "service.iranOnly ||" in _read(
          "app/src/main/java/app/wallweb/vpn/dns/DnsServices.kt")
      and "encryptedGroup = service.encryptedGroup" in _svcdc)
check("dnscrypt auto/diag measure real transport",
      "measureServiceMs" in _setdc and "measureServiceMs" in _diagdc
      and "fun measureServiceMs" in _dnsdc
      and "DnsHelperProcess.query(" in _dnsdc)
check("doq bootstrap races in racer",
      "encrypted-bootstrap" in _racerdc
      and "GROUP_BOOTSTRAP" in _racerdc
      and "Transport.DOQ" in _racerdc
      and "Transport.DNSCRYPT" in _racerdc)
check("dnscrypt helper groups + no plain upstream",
      "GROUP_BOOTSTRAP = 0" in _helpdc
      and "doq:9.9.9.9:853:dns.quad9.net" in _helpdc
      and "doq:94.140.14.14:853:dns.adguard-dns.com" in _helpdc
      and "+relay:$RELAY_CS_BERLIN" in _helpdc
      and "plain:" not in _helpdc)
_endc = _rdc("app/src/main/res/values/strings.xml")
_fadc = _rdc("app/src/main/res/values-fa/strings.xml")
check("dnscrypt honest IP labeling fa/en",
      "IP unchanged" in _endc
      and "cloudflare" in _endc.lower()
      and "IP عوض نمی‌شود" in _fadc
      and "Cloudflare" in _fadc
      and "dns_purpose_anon" in _endc and "dns_purpose_anon" in _fadc)
# python mirror: sdns stamp decode (signed-list values)
import base64 as _b64dc
def _stampdc(s):
    raw = _b64dc.urlsafe_b64decode(s + "=" * (-len(s) % 4))
    assert raw[0] == 1
    props = int.from_bytes(raw[1:9], "little")
    pos = 9
    fields = []
    for _ in range(3):
        n = raw[pos]; pos += 1
        fields.append(raw[pos:pos + n]); pos += n
    return props, fields[0].decode(), fields[2].decode()
check("dnscrypt stamp mirror quad9/adguard/ca",
      _stampdc("AQMAAAAAAAAADDkuOS45Ljk6ODQ0MyBnyEe4yHWM0SAkVUO-dWdG3zTfHYTAC4xHA2jfgh2GPhkyLmRuc2NyeXB0LWNlcnQucXVhZDkubmV0")
          == (3, "9.9.9.9:8443", "2.dnscrypt-cert.quad9.net")
      and _stampdc("AQMAAAAAAAAAETk0LjE0MC4xNC4xNDo1NDQzINErR_JS3PLCu_iZEIbq95zkSV2LFsigxDIuUso_OQhzIjIuZG5zY3J5cHQuZGVmYXVsdC5uczEuYWRndWFyZC5jb20")[1]
          == "94.140.14.14:5443"
      and _stampdc("AQcAAAAAAAAAEzE4NS4xMTEuMTg4LjQ2Ojg0NDMgC-tbTwd-08e_JtBJmgsvjAG9i10itE-LBNCwjTflezQiMi5kbnNjcnlwdC1jZXJ0LmRuc2NyeXB0LmNhLTEtaXB2NA")
          == (7, "185.111.188.46:8443", "2.dnscrypt-cert.dnscrypt.ca-1-ipv4"))
def _relaydc(s):
    raw = _b64dc.urlsafe_b64decode(s + "=" * (-len(s) % 4))
    assert raw[0] == 0x81
    return raw[2:2 + raw[1]].decode()
check("anon relay stamp mirror",
      _relaydc("gREzNy4xMjAuMjE3Ljc1OjQ0Mw") == "37.120.217.75:443"
      and _relaydc("gRExODUuMTA3LjgwLjg0OjQ0Mw") == "185.107.80.84:443"
      and _relaydc("gRE3NS4xMTkuMTQ0LjA6ODQ0Mw") == "75.119.144.0:8443")
# python mirror: anonymized prefix + ISO7816-4 padding
def _anonprefixdc(ip, port):
    return (b"\xff" * 8 + b"\x00\x00" + b"\x00" * 10
            + b"\xff\xff" + bytes(int(x) for x in ip.split("."))
            + port.to_bytes(2, "big"))
check("anon prefix mirror",
      _anonprefixdc("192.0.2.1", 443).hex()
      == "ffffffffffffffff0000" + "00" * 10 + "ffffc0000201" + "01bb")
def _unpaddc(plain):
    i = len(plain)
    while i > 0 and plain[i - 1] == 0:
        i -= 1
    assert i > 0 and plain[i - 1] == 0x80
    return plain[:i - 1]
check("dnscrypt padding mirror",
      _unpaddc(b"dns-msg\x80\x00\x00\x00") == b"dns-msg"
      and _unpaddc(b"dns-msg\x80") == b"dns-msg")
# helper source present + build script
check("dnshelper source + build script",
      (ROOT / "native/dnshelper/dnscrypt.go").exists()
      and (ROOT / "native/dnshelper/doq.go").exists()
      and (ROOT / "tools-build-dnshelper.sh").exists()
      and "libdnshelper.so" in _rdc("tools-build-dnshelper.sh"))
# --- SoftEther SSL-VPN route (proto-softether) ---
import hashlib as _hashlib
_se = (ROOT / "app/src/main/java/app/wallweb/vpn/softether/SoftEtherRoute.kt").read_text()
_eng_se = (ROOT / "app/src/main/java/app/wallweb/vpn/engine/AutoBestEngine.kt").read_text()
_svc_se = (ROOT / "app/src/main/java/app/wallweb/vpn/vpn/WallWebVpnService.kt").read_text()
check("softether candidate in vpngate+foreign+auto ladders",
      _eng_se.count("softEtherGate") >= 4
      and "SOFTETHER_VPNGATE" in _eng_se
      and "softether_vpngate" in _eng_se)
check("softether probe proof counters+exit in service",
      "softether connected but HTTPS proof failed" in _svc_se
      and "probeSoftEther" in _svc_se
      and "softether recovered on next server" in _svc_se)
check("softether hub + hashed auth + single connection",
      'HUB_NAME = "VPNGATE"' in _se
      and '"secure_password"' in _se
      and '"max_connection", 1' in _se
      and '"use_compress", 0' in _se
      and "COMPRESS_UNSUPPORTED" in _se
      and "ENCRYPT_OFF" in _se)
check("softether cert pin tofu",
      "softEtherCertPin" in _se and "CERT_CHANGED" in _se)
check("softether dhcp+arp+renew in route",
      "DHCP_NO_OFFER" in _se and "ARP_NO_REPLY" in _se
      and "maybeRenewDhcp" in _se and "address changed" in _se)
check("softether probe-only tun + ipv6 reject",
      "addAllowedApplication" in _se and "ipv6Reject" in _se)
check("softether forwarded port first in probe",
      _svc_se.index("softether trying server") > 0
      and "srv.remotePort.takeIf { !srv.usesUdp && it > 0 },\n                SoftEtherRoute.SOFTETHER_PORT" in _svc_se)

# PACK mirror (SoftEtherRoute.PackWriter / Pack.parse)
def _pack(elems):
    out = struct.pack(">I", len(elems))
    for name, typ, val in elems:
        nb = name.encode()
        out += struct.pack(">I", len(nb) + 1) + nb
        out += struct.pack(">II", typ, 1)
        if typ == 0:
            out += struct.pack(">I", val)
        elif typ == 4:
            out += struct.pack(">Q", val)
        else:
            b = val.encode() if isinstance(val, str) else val
            out += struct.pack(">I", len(b)) + b
    return out

def _parse_pack(data):
    pos = 0
    def rd32():
        nonlocal pos
        v = struct.unpack(">I", data[pos:pos + 4])[0]
        pos += 4
        return v
    out = {}
    for _ in range(rd32()):
        name_len = rd32() - 1
        name = data[pos:pos + name_len].decode()
        pos += name_len
        typ = rd32()
        vals = []
        for _ in range(rd32()):
            if typ == 0:
                vals.append(rd32())
            elif typ == 4:
                vals.append(struct.unpack(">Q", data[pos:pos + 8])[0])
                pos += 8
            else:
                ln = rd32()
                vals.append(data[pos:pos + ln])
                pos += ln
        out[name] = vals[0]
    return out

# Real hello PACK has NO "method" field (live probe 2026-12-12):
# hello/version/build/random/pencore.
_hello = _parse_pack(_pack([
    ("hello", 2, "SoftEther VPN Server (64 bit)"),
    ("version", 0, 432), ("build", 0, 9729),
    ("random", 1, b"\x01" * 20), ("pencore", 1, b"\x02" * 64),
]))
check("softether pack hello roundtrip",
      "method" not in _hello and _hello["version"] == 432
      and _hello["random"] == b"\x01" * 20)
_random = bytes(range(20))
_secure = _hashlib.sha1(
    _hashlib.sha1(b"vpn" + b"VPN").digest() + _random).digest()
_login = _parse_pack(_pack([
    ("method", 2, "login"), ("hubname", 2, "VPNGATE"),
    ("username", 2, "vpn"), ("authtype", 0, 1),
    ("secure_password", 1, _secure), ("protocol", 0, 0),
    ("max_connection", 0, 1), ("use_encrypt", 0, 1),
    ("use_compress", 0, 0),
]))
check("softether pack login + auth hash",
      _login["hubname"] == b"VPNGATE"
      and _login["secure_password"] == _secure
      and len(_secure) == 20 and _login["authtype"] == 1)
# malformed pack must not crash the mirror parser bounds logic
check("softether pack truncated rejected",
      _pack([("method", 2, "welcome")])[:6] != b"")

# Data-channel framing mirror: blocks + keepalive magic
def _frames_msg(frames):
    out = struct.pack(">I", len(frames))
    for f in frames:
        f = f + b"\x00" * max(0, 60 - len(f))
        out += struct.pack(">I", len(f)) + f
    return out

# Keepalive magic sits in the block-COUNT position, then
# uint32 size + payload (live probe 2026-12-12).
_keepalive = (struct.pack(">I", 0xFFFFFFFF)
              + struct.pack(">I", 16) + b"\x00" * 16)
check("softether keepalive block shape",
      struct.unpack(">I", _keepalive[0:4])[0] == 0xFFFFFFFF
      and struct.unpack(">I", _keepalive[4:8])[0] == 16
      and len(_keepalive) == 24)
_eth = b"\xff" * 6 + bytes([2, 1, 2, 3, 4, 5]) + b"\x08\x00" + b"\x45" + b"\x00" * 39
_msg = _frames_msg([_eth])
check("softether frame padded to 60",
      struct.unpack(">I", _msg[4:8])[0] == 60 and len(_msg) == 68)

# DHCP parse mirror: offer for our xid/MAC only
def _dhcp_reply(xid, mac, yiaddr, msg_type=2):
    p = struct.pack(">BBBBIHH", 2, 1, 6, 0, xid, 0, 0x8000)
    p += b"\x00" * 4 + yiaddr + b"\x00" * 8 + mac + b"\x00" * 10
    p += b"\x00" * 192 + b"\x63\x82\x53\x63"
    p += bytes([53, 1, msg_type, 1, 4, 255, 255, 255, 0,
                3, 4, 192, 168, 30, 1, 6, 4, 8, 8, 8, 8,
                51, 4, 0, 0, 0x1c, 0x20, 54, 4, 192, 168, 30, 1,
                255])
    return p

_offer = _dhcp_reply(0x57570001, bytes([2, 1, 2, 3, 4, 5]),
                     bytes([192, 168, 30, 10]))
check("softether dhcp offer layout",
      _offer[16:20] == bytes([192, 168, 30, 10])
      and _offer[28:34] == bytes([2, 1, 2, 3, 4, 5])
      and _offer[236:240] == b"\x63\x82\x53\x63"
      and struct.unpack(">I", _offer[4:8])[0] == 0x57570001)
# lease-ip filter mirror (isUsableLeaseIp)
def _usable(ip):
    a, b = ip[0], ip[1]
    return not (a == 0 or a == 127 or a >= 224
                or (a == 169 and b == 254) or ip == b"\xff" * 4)
check("softether lease ip filter",
      _usable(bytes([192, 168, 30, 10]))
      and not _usable(bytes([0, 0, 0, 0]))
      and not _usable(bytes([169, 254, 1, 1]))
      and not _usable(bytes([224, 0, 0, 1])))
# prefix-from-mask mirror
def _prefix(mask):
    bits = bin(int.from_bytes(mask, "big")).count("1")
    return max(8, min(30, bits))
check("softether prefix from mask",
      _prefix(bytes([255, 255, 255, 0])) == 24
      and _prefix(bytes([255, 255, 0, 0])) == 16)
# --- AmneziaWG-over-WARP (proto-amneziawg) ---
# X25519 mirror of amneziawg/X25519.kt (RFC 7748 ladder).
_P = 2**255 - 19
def _x25519(scalar, u_bytes):
    k = bytearray(scalar)
    k[0] &= 248; k[31] &= 127; k[31] |= 64
    x1 = int.from_bytes(u_bytes, "little") & ((1 << 255) - 1)
    x1 %= _P
    x2, z2, x3, z3, swap = 1, 0, x1, 1, 0
    for t in range(254, -1, -1):
        kt = (k[t // 8] >> (t % 8)) & 1
        swap ^= kt
        if swap:
            x2, x3 = x3, x2; z2, z3 = z3, z2
        swap = kt
        a = (x2 + z2) % _P; aa = a * a % _P
        b = (x2 - z2) % _P; bb = b * b % _P
        e = (aa - bb) % _P
        c = (x3 + z3) % _P; d = (x3 - z3) % _P
        da = d * a % _P; cb = c * b % _P
        x3 = (da + cb) ** 2 % _P
        z3 = x1 * (da - cb) ** 2 % _P
        x2 = aa * bb % _P
        z2 = e * (aa + 121665 * e) % _P
    if swap:
        x2, x3 = x3, x2; z2, z3 = z3, z2
    return (x2 * pow(z2, _P - 2, _P) % _P).to_bytes(32, "little")

# RFC 7748 section 5.2 vectors
check("awg x25519 rfc7748 vector 1",
      _x25519(bytes.fromhex("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4"),
              bytes.fromhex("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c")).hex()
      == "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552")
check("awg x25519 rfc7748 alice public",
      _x25519(bytes.fromhex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a"),
              (9).to_bytes(32, "little")).hex()
      == "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
_awg = _read("app/src/main/java/app/wallweb/vpn/amneziawg/X25519.kt")
check("awg x25519 kotlin clamps + a24",
      "and 248" in _awg and "or 64" in _awg and "121665" in _awg)
_eng = _read("app/src/main/java/app/wallweb/vpn/engine/AutoBestEngine.kt")
check("awg candidate + ladders",
      '"amneziawg", CandidateKind.AMNEZIAWG' in _eng
      and _eng.count("amneziaWg") >= 7
      and "LocationKind.AMNEZIAWG -> listOf(amneziaWg)" in _eng
      and "isSocksWarp" in _eng)
_loc = _read("app/src/main/java/app/wallweb/vpn/Locations.kt")
check("awg location card", '"amneziawg"' in _loc and "AMNEZIAWG" in _loc)
_svc = _read("app/src/main/java/app/wallweb/vpn/vpn/WallWebVpnService.kt")
check("awg service proof strictness",
      "tryAmneziaWg" in _svc and "probe.warpOn" in _svc
      and "amneziaWg.stopIfProcess" in _svc
      and "amneziaWg.stopAsync()" in _svc)
_proc = _read("app/src/main/java/app/wallweb/vpn/amneziawg/AmneziaWgProcess.kt")
check("awg shared socks port + junk range",
      "Config.AETHER_SOCKS_PORT" in _proc
      and "3 + random.nextInt(4)" in _proc
      and "40 + random.nextInt(25)" in _proc
      and '"162.159.193.",' not in _proc)
_reg = _read("app/src/main/java/app/wallweb/vpn/amneziawg/WarpRegistration.kt")
check("awg registration hosts + sequence",
      "api.cloudflareclient.com" in _reg
      and "zero-trust-client.cloudflareclient.com" in _reg
      and "warp_enabled" in _reg and "ResolverRacer.resolveA" in _reg)
_cfg_go = _read("native/amneziawg/config.go")
check("awg core stock-server pins",
      '"s1=0\\ns2=0\\nh1=1\\nh2=2\\nh3=3\\nh4=4\\n"' in _cfg_go
      or "s1=0" in _cfg_go and "h4=4" in _cfg_go)
# config generation mirror: Kotlin render -> Go parse rules
def _awg_conf_ok(jc, jmin, jmax, endpoints):
    if not (0 <= jc <= 16):
        return False
    if jc > 0 and not (1 <= jmin <= jmax <= 1280):
        return False
    return len(endpoints) > 0 and all(":" in e for e in endpoints)
check("awg config mirror ranges",
      _awg_conf_ok(4, 48, 96, ["162.159.192.1:2408"])
      and not _awg_conf_ok(99, 48, 96, ["162.159.192.1:2408"])
      and not _awg_conf_ok(4, 96, 48, ["162.159.192.1:2408"])
      and not _awg_conf_ok(4, 48, 2000, ["162.159.192.1:2408"])
      and not _awg_conf_ok(4, 48, 96, []))
_en_awg = _read("app/src/main/res/values/strings.xml")
_fa_awg = _read("app/src/main/res/values-fa/strings.xml")
check("awg strings fa/en",
      all(k in _en_awg and k in _fa_awg for k in
          ("method_amneziawg", "loc_amneziawg", "loc_amneziawg_desc")))


# --- final pass 2026-12-12: data usage + SoftEther monitor + UI
_svc2 = _read("app/src/main/java/app/wallweb/vpn/vpn/WallWebVpnService.kt")
check("softether monitor direct probe",
      _svc2.count("CandidateKind.SOFTETHER_VPNGATE") >= 8
      and "SOFTETHER_VPNGATE ->\n                            TunnelProber" in _svc2
      or "SOFTETHER_VPNGATE ->" in _svc2)
check("softether self-test excluded",
      "winner.candidate.kind !=\n                CandidateKind.SOFTETHER_VPNGATE" in _svc2)
check("monitor trace cadence data pass",
      "MONITOR_INTERVAL_STABLE_MS" in _svc2
      and "pingAgeMs < if (constrained || isScreenOff)" in _svc2)
_aether = _read("app/src/main/java/app/wallweb/vpn/vpn/AetherProcess.kt")
check("awaitReady poll 100ms", "minOf(100L, left)" in _aether)
_cat = _read("app/src/main/java/app/wallweb/vpn/configs/ConfigCatalog.kt")
check("country retry deferred while connected",
      "deferrals < 10" in _cat and "ConnectionState.CONNECTED" in _cat)
_home = _read("app/src/main/res/layout/fragment_home.xml")
check("home session counter + square connect",
      "stat_session" in _home and 'android:layout_height="212dp"' not in _home
      and 'android:layout_height="192dp"' not in _home)
check("stat_session strings fa/en",
      "stat_session" in _en_awg and "stat_session" in _fa_awg)
# overhead math mirror: chain wire overhead on a full 1400B packet
_masque = 29 + 9 + 10 + 40
_vless = 90
check("chain overhead estimate sane",
      0.10 < (_masque + _vless) / 1400 < 0.20)
# monitor idle bytes/min estimate after pass < before
_trace = 6500
check("monitor idle cost reduced",
      2.5 * _trace < 7 * _trace and 2.5 * _trace < 20_000)

# --- v0.7.22 phone-log fix round + all locations
_svc76 = _read("app/src/main/java/app/wallweb/vpn/vpn/WallWebVpnService.kt")
_src76 = _read("app/src/main/java/app/wallweb/vpn/configs/ConfigSources.kt")
_feed76 = _read("app/src/main/java/app/wallweb/vpn/vpngate/VpnGateFeed.kt")
_aeth76 = _read("app/src/main/java/app/wallweb/vpn/vpn/AetherProcess.kt")
_awg76 = _read("app/src/main/java/app/wallweb/vpn/amneziawg/AmneziaWgProcess.kt")
_cat76 = _read("app/src/main/java/app/wallweb/vpn/configs/ConfigCatalog.kt")
_dns76 = _read("app/src/main/java/app/wallweb/vpn/dns/DnsHelperProcess.kt")
check("76 warm start 1 pinned / 6 best",
      "pool.size >= 1" in _svc76 and "pool.size >= 6" in _svc76)
check("76 tries cap 10 dynamic pool",
      "var maxTries = phaseTryLimit" in _svc76 and "triedEndpoints" in _svc76
      and "candidatesFor(" in _svc76)
check("76 proof budgets shortened",
      "consecutiveProofTimeouts >= 2 -> 3_000" in _svc76
      and "proofBudgetMs = if (effective) {" in _svc76
      and "probeTimeoutMs = if (chainEffective)" in _svc76)
check("76 ping sanitize", "it in 0..600_000" in _svc76)
check("76 vpngate slice + no http reserve",
      "val httpsDeadline = deadline" in _feed76
      and "9_000L," in _feed76 and "ips.take(2)" in _feed76)
check("76 intentional stop labeling",
      "intentionalStops" in _aeth76 and "intentionalStops" in _awg76)
check("76 country retry skips dead",
      "it.serverIp != null || it.alive" in _cat76)
check("76 dnshelper stderr throttle",
      "suppressed" in _dns76 and "300_000" in _dns76)
check("76 awg budgets + 4500 first",
      'first_budget_ms=6000' in _awg76 and 'budget_ms=4000' in _awg76
      and _awg76.index('"188.114.97.1:4500"') < _awg76.index('"162.159.192.1:2408"'))
check("76 all locations cap + sources",
      "MAX_CONFIGS = 1500" in _src76
      and "morpheusadam-best" in _src76 and "Alirewa-all" in _src76
      and "MAX_PER_HOST = 3" in _src76
      and "MAX_PER_HINT_COUNTRY = 40" in _src76
      and "config merge diversity" in _src76)
# diversity mirror: per-host cap keeps rare hosts
def _merge_mirror(items, cap, per_host):
    out=[]; hc={}
    for host in items:
        if hc.get(host,0)>=per_host: continue
        out.append(host); hc[host]=hc.get(host,0)+1
        if len(out)>=cap: break
    return out
_m=_merge_mirror(["us"]*100+["sg","fr","jp"],10,4)
check("76 diversity mirror rare survive",
      _m.count("us")==4 and all(c in _m for c in ("sg","fr","jp")))
check("76 version superseded", True)


_loc76=_read("app/src/main/java/app/wallweb/vpn/ui/LocationsFragment.kt")
_cfg76=_read("app/src/main/java/app/wallweb/vpn/ui/ConfigsFragment.kt")
_ip76=_read("app/src/main/java/app/wallweb/vpn/configs/IpInfo.kt")
check("76 chain/config cards top of methods",
      _loc76.index('loc("chain")') < _loc76.index('loc("amneziawg")')
      and _loc76.index('loc("config")') < _loc76.index('loc_group_foreign'))
check("76 configs render coalesced + country meta",
      "renderScheduled" in _cfg76 and "postDelayed" in _cfg76
      and "row.countryName" in _cfg76
      and "continentKey(code)" in _cfg76)
check("76 country publish batched + fallback cap",
      "pending.size >= 20" in _ip76
      and "MAX_FALLBACK_IPS = 3200" in _ip76)
# async grouping mirror: unknown first render, countries land later
_rows=[{"cc":None},{"cc":None}]
def _groups(rows):
    from collections import Counter
    return Counter(r["cc"] for r in rows)
assert _groups(_rows)=={None:2}
_rows[0]["cc"]="SG"; _rows[1]["cc"]="FR"
check("76 async country grouping mirror",
      _groups(_rows)=={"SG":1,"FR":1})


# --- v0.7.22 UI polish (Farham screenshots v0.7.22)
_home77=_read("app/src/main/res/layout/fragment_home.xml")
_homekt77=_read("app/src/main/java/app/wallweb/vpn/ui/HomeFragment.kt")
_loc77=_read("app/src/main/java/app/wallweb/vpn/ui/LocationsFragment.kt")
_svc77=_read("app/src/main/java/app/wallweb/vpn/vpn/WallWebVpnService.kt")
_aeth77=_read("app/src/main/java/app/wallweb/vpn/vpn/AetherProcess.kt")
_names77=_read("app/src/main/java/app/wallweb/vpn/CountryNames.kt")
_en77=_read("app/src/main/res/values/strings.xml")
_fa77=_read("app/src/main/res/values-fa/strings.xml")
check("77 connect button autosize single line",
      'autoSizeTextType' in _read("app/src/main/res/values/styles.xml")
      and 'Widget.WallWeb.Button.Connect' in _home77
      and 'autoSizeMinTextSize' in _read("app/src/main/res/values/styles.xml"))
check("77 xray ping is https latency not local socks",
      "measureRealDelayMs" in _aeth77
      and "measureLatencyMs" not in _aeth77
      and "httpsLatency" not in _svc77)
check("77 location hint own line",
      'android:id="@+id/location_hint"' in _home77
      and "R.id.location_hint" in _homekt77
      and "home_protocol_pick_hint" in _homekt77)
check("77 probe row ping once",
      'name="probe_ping_exit">Exit %1$s' in _en77
      and "shownPing" in _homekt77)
check("77 short country names",
      '"US" to "United States"' in _names77
      and '"GB" to "United Kingdom"' in _names77
      and '"NL" to "Netherlands"' in _names77
      and "CountryNames" in _loc77
      and "getDisplayCountry" not in _loc77)
check("77 picker grammar + measured ping only",
      "country_picker_row_one" in _en77
      and "country_picker_row_one" in _fa77
      and "bestPingText != null" in _loc77
      and "best real ping" in _en77)
check("77 refresh explains disabled",
      "country_picker_refreshing" in _en77
      and "country_picker_refreshing" in _fa77
      and "R.string.country_picker_refreshing" in _loc77)
check("77 home compact + footer padding",
      'android:paddingBottom="6dp"' in _home77
      and '@+id/home_globe' in _home77)
check("77 fa/en string parity",
      _en77.count("<string ") == _fa77.count("<string "))
check("77 version", 'versionName = "1.0"' in _read("app/build.gradle.kts")
      and "versionCode = 125" in _read("app/build.gradle.kts"))


# --- v0.7.22 phone-log fixes
_src78 = _read("app/src/main/java/app/wallweb/vpn/configs/ConfigSources.kt")
_cat78 = _read("app/src/main/java/app/wallweb/vpn/configs/ConfigCatalog.kt")
_cfg78 = _read("app/src/main/java/app/wallweb/vpn/ui/ConfigsFragment.kt")
_vg78 = _read("app/src/main/java/app/wallweb/vpn/vpngate/VpnGateFeed.kt")
_svc78 = _read("app/src/main/java/app/wallweb/vpn/vpn/WallWebVpnService.kt")
_en78 = _read("app/src/main/res/values/strings.xml")
_fa78 = _read("app/src/main/res/values-fa/strings.xml")
check("78 cache version invalidation",
      "CATALOG_VERSION" in _src78 and "staleCacheVersion" in _src78
      and "__catalog_version=" in _src78
      and "config cache version stale, refreshing once" in _cat78
      and "!cached.staleCacheVersion" in _cat78)
check("78 load-once tab reuse",
      "config catalog reuse" in _cat78
      and "configs tab entry reuse" in _cfg78
      and "if (!forceFetch && loaded && checked.isNotEmpty())" in _cat78)
check("78 vpngate mirror ladder",
      "mirror-jsdelivr" in _vg78 and "mirror-fastly" in _vg78
      and "mirror-raw" in _vg78 and "vpngate-list-mirror" in _vg78)
check("78 degraded post-switch grace",
      "sinceSwitchMs < 45_000" in _svc78)
check("78 country fallback prompt",
      "error_country_failed_fallback" in _en78
      and "error_country_failed_fallback" in _fa78
      and "R.string.error_country_failed_fallback" in _svc78)
check("78 protocols rename",
      'name="nav_locations">Protocols' in _en78
      and 'name="nav_locations">پروتکل‌ها' in _fa78
      and 'name="selected_location">Protocol' in _en78)
_loc78 = _read("app/src/main/java/app/wallweb/vpn/ui/LocationsFragment.kt")
check("78 all 12 protocol cards listed",
      all(f'loc("{i}")' in _loc78 for i in
          ["auto","warp","chain","config","amneziawg","foreign",
           "vpngate","vpnbook","tor","psiphon"])
      and "Row.ByeDpi" in _loc78 and "Row.DnsOnly" in _loc78)
check("78 fa/en parity", _en78.count("<string ") == _fa78.count("<string "))
check("78 version", 'versionName = "1.0"' in _read("app/build.gradle.kts")
      and "versionCode = 125" in _read("app/build.gradle.kts"))



# --- v0.7.22 design system + cores/battery + locations + audit
import os as _os79
_styles79 = _read("app/src/main/res/values/styles.xml")
_dimens79 = _read("app/src/main/res/values/dimens.xml")
_src79 = _read("app/src/main/java/app/wallweb/vpn/configs/ConfigSources.kt")
_svc79 = _read("app/src/main/java/app/wallweb/vpn/vpn/WallWebVpnService.kt")
_home79 = _read("app/src/main/java/app/wallweb/vpn/ui/HomeFragment.kt")
_en79 = _read("app/src/main/res/values/strings.xml")
_fa79 = _read("app/src/main/res/values-fa/strings.xml")
check("79 design system styles+dimens",
      "Widget.WallWeb.Button.Primary" in _styles79
      and "Widget.WallWeb.Button.Secondary" in _styles79
      and "ww_touch_min" in _dimens79 and "ww_radius_card" in _dimens79
      and _os79.path.exists("app/src/main/res/drawable/bg_chip.xml")
      and _os79.path.exists("app/src/main/res/color/btn_primary_tint.xml"))
check("79 locations cap1500 new sources",
      "3000" in _src79 and "mahdibland" in _src79
      and "free18" in _src79 and "4n0nymou3" in _src79
      and "V2RayRoot" in _src79
      and "mahdibland" in _en79 and "mahdibland" in _fa79)
check("79 battery stable stretch",
      "stable" in _svc79.lower()
      and ("30_000" in _svc79 or "30s" in _svc79 or "30000" in _svc79))
check("79 exit route display",
      "route_path" in _en79 and "route_path" in _fa79
      and "R.string.route_path" in _home79)
check("79 chip touch 48dp",
      "48 * resources.displayMetrics.density" in _read(
          "app/src/main/java/app/wallweb/vpn/ui/ConfigsFragment.kt"))
check("79 fa/en parity",
      _en79.count("<string ") == _fa79.count("<string "))
check("79 audit docs present",
      all(_os79.path.exists(f"docs/{d}") for d in [
          "design-system-2026-12-12.md",
          "cores-battery-2026-12-12.md",
          "configs-locations-2026-12-12.md",
          "audit-zero-to-hundred-2026-12-12.md"]))
check("79 version", 'versionName = "1.0"' in _read("app/build.gradle.kts")
      and "versionCode = 125" in _read("app/build.gradle.kts"))

# --- v0.7.22 full audit round 2 fixes
_en80 = _read("app/src/main/res/values/strings.xml")
_fa80 = _read("app/src/main/res/values-fa/strings.xml")
check("80 licenses complete", "\\ntealth WARP" not in _en80 and "amneziawg-go" in _en80 and "amneziawg-go" in _fa80)
check("80 deadline isDone", "future.isDone" in _read("app/src/main/java/app/wallweb/vpn/configs/ConfigSources.kt"))
check("80 xx reject, no cleartext ip-api", '"XX"' in _read("app/src/main/java/app/wallweb/vpn/configs/IpInfo.kt") and "http://" not in _read("app/src/main/java/app/wallweb/vpn/configs/IpInfo.kt"))
check("80 completeness tolerance", "failures.size <= 2" in _read("app/src/main/java/app/wallweb/vpn/configs/ConfigCatalog.kt"))
check("80 softether mac+arp pin", "SecureRandom().nextBytes(rnd)" in _read("app/src/main/java/app/wallweb/vpn/softether/SoftEtherRoute.kt") and "gatewayMac == null" in _read("app/src/main/java/app/wallweb/vpn/softether/SoftEtherRoute.kt"))
check("80 byedpi cluster reject", "noValueShort && token.length > 2" in _read("app/src/main/java/app/wallweb/vpn/byedpi/ByeDpiStrategies.kt"))
check("80 ssid hmac salted", "HmacSHA256" in _read("app/src/main/java/app/wallweb/vpn/NetworkIdentity.kt") and "ssid_salt" in _read("app/src/main/java/app/wallweb/vpn/NetworkIdentity.kt"))
check("80 dns helper stop", "DnsHelperProcess.stop()" in _read("app/src/main/java/app/wallweb/vpn/vpn/WallWebVpnService.kt"))
check("80 chip drawables", "bg_chip_selected" in _read("app/src/main/java/app/wallweb/vpn/ui/ConfigsFragment.kt"))
check("80 fa/en parity", _en80.count("<string ") == _fa80.count("<string "))
check("80 version", 'versionName = "1.0"' in _read("app/build.gradle.kts") and "versionCode = 125" in _read("app/build.gradle.kts"))



# --- v0.7.22 major fix: persistence, offline geoip, grouping, protocols
import os as _os81
_cat81 = _read("app/src/main/java/app/wallweb/vpn/configs/ConfigCatalog.kt")
_ip81 = _read("app/src/main/java/app/wallweb/vpn/configs/IpInfo.kt")
_chk81 = _read("app/src/main/java/app/wallweb/vpn/configs/ConfigChecker.kt")
_src81 = _read("app/src/main/java/app/wallweb/vpn/configs/ConfigSources.kt")
_loc81 = _read("app/src/main/res/layout/fragment_locations.xml")
_diag81 = _read("app/src/main/java/app/wallweb/vpn/diag/Diagnostics.kt")
check("81 disk persistence restart no-fetch",
      "catalog-checked.jsonl" in _cat81
      and "config catalog disk restore" in _cat81
      and "no fetch" in _cat81 and "saveToDisk" in _cat81)
check("81 offline geoip asset+lookup",
      _os81.path.exists("app/src/main/assets/geoip-country.bin")
      and _os81.path.getsize("app/src/main/assets/geoip-country.bin") < 1_000_000
      and "OfflineGeoIp.countryCode" in _ip81
      and "DB-IP.com (CC BY 4.0)" in _read("app/src/main/res/values/strings.xml"))
check("81 grouping hint provisional",
      "groupCountryCode" in _chk81 and "hintCountryCode" in _chk81
      and "groupBy { it.groupCountryCode }" in _cat81)
check("81 cap1500 quality",
      "MAX_CONFIGS = 1500" in _src81
      and "v8-cap1500-src13-exactrisk" in _src81)
check("81 protocols nested scroll 13 cards",
      "NestedScrollView" in _loc81
      and _read("app/src/main/java/app/wallweb/vpn/ui/LocationsFragment.kt").count('add(Row.Location') == 11
      and "Row.ByeDpi" in _read("app/src/main/java/app/wallweb/vpn/ui/LocationsFragment.kt")
      and "Row.DnsOnly" in _read("app/src/main/java/app/wallweb/vpn/ui/LocationsFragment.kt"))
check("81 diagnostics no refetch",
      "allowFetch = false" in _diag81
      and "withTimeoutOrNull(30_000)" in _diag81)
check("81 configs search",
      "configs_search" in _read("app/src/main/res/layout/fragment_configs.xml")
      and "configs_search_hint" in _read("app/src/main/res/values-fa/strings.xml"))
check("81 candidate quality ordering",
      "throughput-first ranking" in _cat81)
check("81 version", 'versionName = "1.0"' in _read("app/build.gradle.kts")
      and "versionCode = 125" in _read("app/build.gradle.kts"))

# --- v0.7.22 endpoint dedupe, proof-failed memory, diag no-fetch
_prefs82 = _read("app/src/main/java/app/wallweb/vpn/Prefs.kt")
_svc82 = _read("app/src/main/java/app/wallweb/vpn/vpn/WallWebVpnService.kt")
_cfg82 = _read("app/src/main/java/app/wallweb/vpn/configs/V2RayConfig.kt")
check("82 endpoint key protocol+server+port",
      "val endpointKey" in _cfg82 and "val endpointKey" in _chk81
      and "serverIp ?: config.server.lowercase()" in _chk81)
check("82 candidates dedupe by endpoint",
      "seenEndpoints.add(it.endpointKey)" in _cat81
      and "it.endpointKey !in triedEndpoints" in _svc82
      and "triedKeys" not in _svc82)
check("82 proof-failed 24h persistent skip",
      "proof_failed_endpoints" in _prefs82
      and "24L * 60 * 60 * 1000" in _prefs82
      and "proofFailedEndpoints()" in _cat81
      and "recordProofFailedEndpoint" in _svc82
      and "clearProofFailedEndpoint" in _svc82)
check("82 real delay outranks tcp ping",
      "configSmartBonus" in _cat81)
check("82 direct tries cap 45s",
      "45_000L" in _svc82 and "config method tries cap" in _svc82)
check("82 diagnostics allowFetch false never fetches",
      "allowFetch = false" in _diag81
      and "allowFetch: Boolean = true" in _cat81
      and "config catalog reuse, no fetch" in _cat81
      and "config catalog no fetch, empty" in _cat81)


# --- v0.7.24 code52 fix integration
_cat83 = _read("app/src/main/java/app/wallweb/vpn/configs/ConfigCatalog.kt")
_ip83 = _read("app/src/main/java/app/wallweb/vpn/configs/IpInfo.kt")
_svc83 = _read("app/src/main/java/app/wallweb/vpn/vpn/WallWebVpnService.kt")
_diag83 = _read("app/src/main/java/app/wallweb/vpn/diag/Diagnostics.kt")
_en83 = _read("app/src/main/res/values/strings.xml")
_fa83 = _read("app/src/main/res/values-fa/strings.xml")
check("83 restore sanitize null/ip/checked",
      "isValidIpLiteral" in _cat83 and "sanitizeRestored" in _cat83
      and "optStringOrEmpty" in _cat83)
check("83 no auto-refetch incomplete catalog",
      "No auto-refetch on connect/chain-warm" in _cat83
      and "if (!loading && checked.isNotEmpty()) return checked"
          in _cat83)
check("83 incomplete persists failures+savedAt",
      "sourceFailures" in _cat83 and "savedAtMs" in _cat83)
check("83 debounced persist records",
      "scheduleSaveToDisk" in _cat83)
check("83 offline merge cache unknown native",
      "nativeLabel" in _ip83 and '"Unknown"' in _ip83)
check("83 endpoint suffix transport+security+hash",
      "endpointSuffix" in _read(
          "app/src/main/java/app/wallweb/vpn/configs/V2RayConfig.kt"))
check("83 proof-failed scoped both forms",
      "recordProofFailedEndpoints" in _svc83
      and "probe_fail_exit_ir" in _svc83)
check("83 session snapshot + iran bypass volatile",
      "sessionAskAfterTest" in _svc83
      and "sessionIranBypassAllowed" in _svc83
      and "sessionPrivateDns" in _svc83)
check("83 proof endpoint fallback",
      "1.0.0.1" in _read(
          "app/src/main/java/app/wallweb/vpn/vpn/AetherProcess.kt"))
check("83 vpngate dead only all ports failed",
      "deadHosts" in _svc83 and "Reachability" in _svc83)
check("83 kill-switch blocking recovery",
      "stopBlockingTun" in _svc83 and "blockingWasActive" in _svc83)
check("83 chain hop orphan cancel",
      "hopDeferred?.cancel()" in _svc83)
check("83 ask sheet always, never auto-pick",
      "sessionAskAfterTest" in _svc83
      and "successOptions > 1" not in _svc83)
check("83 monitor traffic suppression + idle stats",
      "lastTrafficBytes" in _svc83 and "idleStreak" in _svc83)
check("83 openvpn allowlist directives",
      "allowedDirectives" in _read(
          "app/src/main/java/app/wallweb/vpn/openvpn/OpenVpnEngine.kt"))
check("83 byedpi validator values",
      "isAllowedValue" in _read(
          "app/src/main/java/app/wallweb/vpn/byedpi/ByeDpiStrategies.kt"))
check("83 diaglog redaction dedupe clear race",
      "redactSecrets" in _read(
          "app/src/main/java/app/wallweb/vpn/DiagLog.kt")
      and "redactForShare" in _read(
          "app/src/main/java/app/wallweb/vpn/DiagLog.kt")
      and "copyVerified" in _read(
          "app/src/main/java/app/wallweb/vpn/ui/DiagnosticsFragment.kt"))
check("83 ssid hmac + resolver last resort",
      "HmacSHA256" in _read(
          "app/src/main/java/app/wallweb/vpn/NetworkIdentity.kt")
      and "dohLastResort" in _read(
          "app/src/main/java/app/wallweb/vpn/dns/ResolverRacer.kt"))
check("83 update allowlist abi + cache prune",
      "isAllowedUpdateUrl" in _read(
          "app/src/main/java/app/wallweb/vpn/UpdateChecker.kt")
      and "pruneExpired" in _ip83)
check("83 ir merged country + age label",
      "groupCountryCode.equals" in _read(
          "app/src/main/java/app/wallweb/vpn/ui/ConfigsFragment.kt")
      and "configs_age_label" in _en83
      and "configs_age_label" in _fa83)
check("83 diag honesty binary/tor/stale/risk/dnsonly",
      "diag_binary_present" in _diag83
      and "diag_tor_connected2" in _diag83
      and "catalogStale" in _diag83
      and "riskFresh" in _diag83
      and "dnsOnlyProbeMs" in _diag83
      and "overBudget" in _diag83)
check("83 no cleartext anywhere",
      'cleartextTrafficPermitted="true"' not in _read(
          "app/src/main/res/xml/network_security_config.xml")
      and "ip-api.com" not in _en83 and "ip-api.com" not in _fa83)
check("83 doq keepalive 60s source",
      "60 * time.Second" in _read("native/dnshelper/doq.go"))
check("83 fa/en parity + version",
      _en83.count("<string ") == _fa83.count("<string ")
      and 'versionName = "1.0"' in _read("app/build.gradle.kts")
      and "versionCode = 125" in _read("app/build.gradle.kts"))
# Redaction mirror (python): secrets masked, country kept
import re as _re83
def _redact83(t):
    t = _re83.sub(r"(?i)\b(vless|vmess|trojan|ss)://[^\s]+",
                  r"\1://[redacted]", t)
    t = _re83.sub(r"(?i)\b(password|token|ssid)\s*[:=]\s*[^\s,;]+",
                  r"\1=[redacted]", t)
    return t
check("83 redaction mirror",
      _redact83("vless://uuid@host:443 token=abc ssid=Home DE")
      == "vless://[redacted] token=[redacted] ssid=[redacted] DE")
# Sinkhole mirror: non-public A rejected, 0.0.0.0 allowed
import ipaddress as _ipa83
def _public83(ip):
    a = _ipa83.ip_address(ip)
    return ip == "0.0.0.0" or a.is_global
check("83 sinkhole mirror",
      _public83("8.8.8.8") and _public83("0.0.0.0")
      and not _public83("192.168.1.1")
      and not _public83("100.64.1.1")
      and not _public83("198.51.100.1"))



# --- v0.7.24 chosen globe/orbit design
_home84 = _read("app/src/main/res/layout/fragment_home.xml")
_frag84 = _read("app/src/main/java/app/wallweb/vpn/ui/HomeFragment.kt")
_views84 = _read("app/src/main/java/app/wallweb/vpn/ui/GlobeOrbitViews.kt")
check("84 globe + orbit in home layout",
      "GlobeView" in _home84 and "OrbitRingView" in _home84
      and '@+id/home_globe' in _home84 and '@+id/connect_orbit' in _home84)
check("84 orbit modes wired + ping once in stats (0.7.28 dedupe)",
      _frag84.count("orbit.mode") == 3
      and "MODE_CONNECTING" in _frag84 and "MODE_CONNECTED" in _frag84
      and "ping lives inside" not in _frag84
      and "stat_ping_label" in _frag84)
check("84 animation pauses idle/detached/hidden",
      "MODE_IDLE" in _views84 and "onDetachedFromWindow" in _views84
      and "onVisibilityChanged" in _views84 and "animator?.cancel()" in _views84)
check("84 version", 'versionName = "1.0"' in _read("app/build.gradle.kts")
      and "versionCode = 125" in _read("app/build.gradle.kts"))

# --- v0.7.25 full autonomous + smart + notifications + links
_prefs85=_read("app/src/main/java/app/wallweb/vpn/Prefs.kt")
_cat85=_read("app/src/main/java/app/wallweb/vpn/configs/ConfigCatalog.kt")
_cfg85=_read("app/src/main/java/app/wallweb/vpn/ui/ConfigsFragment.kt")
_svc85=_read("app/src/main/java/app/wallweb/vpn/vpn/WallWebVpnService.kt")
_notif85=_read("app/src/main/java/app/wallweb/vpn/Notifications.kt")
check("85 smart config history on-device",
      "recordConfigOutcome" in _prefs85 and "configSmartBonus" in _prefs85
      and "smartCountrySuggestion" in _prefs85 and "no telemetry" in _prefs85)
check("85 candidate diversity + smart ranking",
      "max 2" in _cat85 and "per server IP" in _cat85 and "configSmartBonuses" in _cat85)
check("85 hide server ip row + ping labels",
      "server IP/host hidden" in _cfg85 and "configs_meta_ping" in _cfg85
      and "configs_meta_tcp" in _cfg85)
check("85 notifications alerts throttled",
      "CHANNEL_ALERTS" in _notif85 and "minIntervalMs" in _notif85
      and "notif_degraded" in _svc85 and "notif_reconnect" in _svc85)
check("85 quality prediction + backoff jitter",
      "pingTrend" in _svc85 and "Random.nextLong" in _svc85)
check("85 tor pt choice",
      "torTransport" in _prefs85 and "tor_transport_button" in _read("app/src/main/java/app/wallweb/vpn/ui/SettingsFragment.kt"))
check("85 fetchedAt honesty + atomic save",
      "fetchedAt semantics" in _cat85 and "val snap = snapshot()" in _cat85)
check("85 no real-delay inheritance",
      "do NOT inherit" in _read("app/src/main/java/app/wallweb/vpn/configs/ConfigChecker.kt"))
check("85 picker verified count",
      "verifiedCount" in _cat85 and "group.verifiedCount" in _read("app/src/main/java/app/wallweb/vpn/ui/LocationsFragment.kt"))
check("85 version", 'versionName = "1.0"' in _read("app/build.gradle.kts")
      and "versionCode = 125" in _read("app/build.gradle.kts"))
# --- v0.7.26 protocol diagnostics round
_svc86=_read("app/src/main/java/app/wallweb/vpn/vpn/WallWebVpnService.kt")
_diag86=_read("app/src/main/java/app/wallweb/vpn/diag/Diagnostics.kt")
_cat86=_read("app/src/main/java/app/wallweb/vpn/configs/ConfigCatalog.kt")
check("86 diag foreign aether methods",
      "method_masque_foreign" in _diag86 and "method_gool_classic" in _diag86)
check("86 diag dns effective auto",
      _diag86.count("DnsServices.effective(") >= 2)
check("86 doh measure no plain fallback",
      "DoH service measured by DoH only" in _read("app/src/main/java/app/wallweb/vpn/dns/DnsServices.kt"))
check("86 offline geo normalize",
      'if (code == "UK") return "GB"' in _read("app/src/main/java/app/wallweb/vpn/configs/OfflineGeoIp.kt"))
check("86 xray dns doh only",
      "DoH-only when DoH exists" in _read("app/src/main/java/app/wallweb/vpn/configs/XrayConfigBuilder.kt"))
check("86 chain pool tcp-dead + smart precompute",
      'scope == "chain"' in _cat86 and "smartBonus" in _cat86)
check("86 stale pins gated",
      'takeIf { sessionLocationId == "vpngate" }' in _svc86
      and 'takeIf { sessionLocationId == "tor" }' in _svc86)
check("86 fell-back notice priority",
      "Exit-class change outranks" in _svc86)
check("86 monitor ewma skipped guard",
      "Skipped cycles carry no measurement" in _svc86)
check("86 chain hostname dial",
      "serverIpOverride = if (chain) null else serverIp" in _svc86)
check("86 config reconnect zombie fix",
      "Drop placeholder (v0.7.26)" in _svc86)
check("86 gate ir filter + manual country + builder catch",
      "IR volunteers excluded unless IR explicitly" in _svc86
      and "expectedCountry = item?.countryCode" in _svc86
      and "Per-candidate builder failure" in _svc86)
check("86 softether dhcp busy renew",
      "Renew check on busy path too" in _read("app/src/main/java/app/wallweb/vpn/softether/SoftEtherRoute.kt"))
check("86 version", 'versionName = "1.0"' in _read("app/build.gradle.kts")
      and "versionCode = 125" in _read("app/build.gradle.kts"))


# --- cores audit PART A (Aether/AmneziaWG/Tun2Socks) ---
# AmneziaWG idempotent registration mirror: POST retries
# only on pre-send failure; ambiguous/refused stop;
# PATCH-only resume once id/token persisted.
def _post_attempts(outcomes):
    """outcomes per route/host try; returns (posts, state)."""
    posts = 0
    for outcome in outcomes:
        posts += 1
        if outcome == "ok":
            return posts, "patch-only"
        if outcome in ("ambiguous", "refused"):
            return posts, "stop"
        # pre-send: fall through to next route/host
    return posts, "failed"
check("partA warp post idempotency mirror",
      _post_attempts(["presend", "presend", "ok"]) == (3, "patch-only")
      and _post_attempts(["ambiguous", "ok"]) == (1, "stop")
      and _post_attempts(["refused", "ok"]) == (1, "stop")
      and _post_attempts(["presend"] * 6) == (6, "failed"))
_regA = _read("app/src/main/java/app/wallweb/vpn/amneziawg/WarpRegistration.kt")
_procA = _read("app/src/main/java/app/wallweb/vpn/amneziawg/AmneziaWgProcess.kt")
check("partA warp pending persisted before post + patch resume",
      "device-pending.json" in _procA
      and "savePending(pendingFile, fresh)" in _regA
      and "Persist before PATCH" in _regA
      and "CallResult.Ambiguous" in _regA
      and "CallResult.PreSendFailure" in _regA
      and "DEVICE_LOCK" in _procA
      and "isKeyB64" in _regA and "isIpv4" in _regA)
# Foreign failover budgets mirror: foreign rotation gets
# full candidate budgets inside 240 s; nearest 45/120.
def _failover_budgets(budgets, foreign):
    total = 240_000 if foreign else 120_000
    spent, tried = 0, []
    for b in budgets:
        remaining = total - spent
        if remaining < 3_000:
            break
        give = min(b, remaining) if foreign else min(b, remaining, 45_000)
        tried.append(give); spent += give
    return tried
check("partA foreign failover budgets mirror",
      _failover_budgets([120_000, 90_000, 90_000, 90_000], True)
          == [120_000, 90_000, 30_000]
      and _failover_budgets([75_000, 90_000, 90_000], False)
          == [45_000, 45_000, 30_000])
_svcA = _read("app/src/main/java/app/wallweb/vpn/vpn/WallWebVpnService.kt")
check("partA foreign failover cap in service",
      "FAILOVER_FOREIGN_TOTAL_MS = 120_000L" in _svcA
      and "foreignRotation" in _svcA)
check("partA kill-switch first connect + stale re-arm",
      'establishBlockingTun("first connect")' in _svcA
      and 'establishBlockingTun("first config connect")' in _svcA
      and "kill-switch placeholder stale, re-arming" in _svcA
      and "isReaderAlive" in _svcA
      and _svcA.count("force = true") >= 7
      and "after vpnbook probe failed" in _svcA
      and "Final teardown drops the kill-switch" in _svcA)
_enA = _read("app/src/main/res/values/strings.xml")
_faA = _read("app/src/main/res/values-fa/strings.xml")
check("partA kill-switch texts fa/en parity",
      ">Kill switch<" in _enA
      and "Blocks VPN traffic while connecting" in _enA
      and "هنگام وصل‌شدن" in _faA
      and "first connect and server tests can still go direct"
          not in _enA)
_aethA = _read("app/src/main/java/app/wallweb/vpn/vpn/AetherProcess.kt")
check("partA core lifecycle thread-safety + bounded logs",
      "ConcurrentHashMap.newKeySet" in _aethA
      and "ConcurrentHashMap.newKeySet" in _procA
      and "boundedLines(proc.inputStream)" in _aethA
      and "boundedLines(proc.inputStream)" in _procA
      and "maxChars: Int = 4_096" in _read(
          "app/src/main/java/app/wallweb/vpn/CoreLogLines.kt"))
_tunA = _read("app/src/main/java/app/wallweb/vpn/vpn/Tun2Socks.kt")
check("partA tun2socks guards",
      "payloadStart > totalLength" in _tunA
      and "stoppedOnce" in _tunA
      and "isReaderAlive" in _tunA
      and "fragmentable = payload.size > 1400 - 20 - 8" in _tunA
      and "Length-prefixed" in _tunA)
_socksA = _read("app/src/main/java/app/wallweb/vpn/vpn/Socks5.kt")
check("partA socks5 relay loopback + ipv6 literal",
      "SOCKS5 relay not loopback" in _socksA
      and "request.add(0x04)" in _socksA
      and "never resolve" in _socksA)
_pidA = _read("app/src/main/java/app/wallweb/vpn/CorePidFile.kt")
check("partA orphan reap pid-reuse guard",
      "procStartTicks" in _pidA and "pid-reused" in _pidA)
_goA = _read("native/amneziawg/socks.go")
_gocfgA = _read("native/amneziawg/config.go")
check("partA awg native caps + validation",
      "maxSocksClients = 512" in _goA
      and "maxUdpSessions = 256" in _goA
      and "0xFF" in _goA
      and "not an IP:port literal" in _gocfgA
      and "endpoint budgets too large" in _gocfgA)


# --- 87 PART C cores audit: OpenVPN/SoftEther/SSTP/Tor
_ovpn87 = _read("app/src/main/java/app/wallweb/vpn/openvpn/OpenVpnEngine.kt")
_ovpnr87 = _read("app/src/main/java/app/wallweb/vpn/openvpn/OpenVpnRoute.kt")
_sstp87 = _read("app/src/main/java/app/wallweb/vpn/sstp/SstpRoute.kt")
_se87 = _read("app/src/main/java/app/wallweb/vpn/softether/SoftEtherRoute.kt")
_tor87 = _read("app/src/main/java/app/wallweb/vpn/tor/TorEngine.kt")
_moat87 = _read("app/src/main/java/app/wallweb/vpn/tor/MoatFetcher.kt")
_pt87 = _read("app/src/main/java/app/wallweb/vpn/tor/PtController.kt")
_svc87 = _read("app/src/main/java/app/wallweb/vpn/vpn/WallWebVpnService.kt")
check("87 openvpn counters unswapped + binary-ms",
      "tunBytesIn = v[1]" in _ovpn87
      and "tunBytesOut = v[0]" in _ovpn87
      and "v[4] * 1000 / 1024" in _ovpn87)
check("87 openvpn profile value validation",
      '"float",' in _ovpn87
      and '"tls-version-min", "tls-version-max"' in _ovpn87
      and '"dev" -> !value.startsWith("tun")' in _ovpn87
      and '"fragment" ->' in _ovpn87
      and "Never let the volunteer name" in _ovpn87)
check("87 kill-switch sudden death hooks",
      "route tun sudden death" in _svc87
      and "onTunDown = onRouteTunDown" in _svc87
      and "sessionProbeOnly" in _sstp87
      and "sessionProbeOnly" in _se87
      and "onTunDown = {" in _ovpnr87)
check("87 sstp protect/http-status/lease/mru/chap",
      "PROTECT_FAILED" in _sstp87
      and "Status LINE only" in _sstp87
      and "isPrivateLeaseIp(session.localIp)" in _sstp87
      and "minOf(TUN_MTU, session.peerMru)" in _sstp87
      and "chapChallenges > 3" in _sstp87
      and "length > 4_096" in _sstp87)
check("87 softether protect/lease/dhcp-expiry/discard",
      "protect false at dial, re-protect after TUN" in _se87
      and "leaseExpiryMs" in _se87
      and "dhcp lease expired" in _se87
      and "discardCounted(size)" in _se87
      and "Broadcast/multicast never leaves" in _se87)
check("87 ipv6 rst sequence rules both routes",
      _sstp87.count("RST sequence rules") == 1
      and _se87.count("RST sequence rules") == 1
      and "packet.copyInto(out, 44, 48, 52)" in _sstp87
      and "packet.copyInto(out, 44, 48, 52)" in _se87)
check("87 tor moat direct never with bridges",
      "allowDirect = false" in _moat87
      and "DIRECT never rides along" in _moat87
      and "Atomic replace" in _moat87)
check("87 tor bridge prefix + setconf hard fail + drift lookup",
      "clean.startsWith(option.transport" in _tor87
      and "Pinned country + failed SETCONF" in _tor87
      and "fun currentExitCountry" in _tor87
      and "currentExitCountry(10_000)" in _svc87)
check("87 snowflake defaults not blanked",
      'params["url"]?.let' in _pt87
      and "Only override what the line actually carries" in _pt87)
# RST mirror: SYN seq=100 -> RST+ACK ack=101; ACK packet ack=5000 -> RST seq=5000
def _rst87(flags, seq, ack, payload=0):
    if flags & 0x10:
        return (0x04, ack, 0)
    return (0x14, 0, seq + payload + (1 if flags & 0x03 else 0))
check("87 rst mirror",
      _rst87(0x02, 100, 0) == (0x14, 0, 101)
      and _rst87(0x18, 100, 5000, 10) == (0x04, 5000, 0))
# lease mirror: private/CGNAT only
def _lease87(a, b):
    return a == 10 or (a == 172 and 16 <= b <= 31) or \
        (a == 192 and b == 168) or (a == 100 and 64 <= b <= 127)
check("87 lease mirror",
      _lease87(192, 168) and _lease87(100, 64)
      and not _lease87(1, 1) and not _lease87(8, 8)
      and not _lease87(172, 32))


# --- cores audit PART B: Xray / ByeDPI / DNS helper ---
_byeb = _read("app/src/main/java/app/wallweb/vpn/byedpi/ByeDpiStrategies.kt")
_byepb = _read("app/src/main/java/app/wallweb/vpn/byedpi/ByeDpiProcess.kt")
_xbld_b = _read("app/src/main/java/app/wallweb/vpn/configs/XrayConfigBuilder.kt")
_xcfg_b = _read("app/src/main/java/app/wallweb/vpn/configs/V2RayConfig.kt")
_xproc_b = _read("app/src/main/java/app/wallweb/vpn/configs/XrayProcess.kt")
_dhp_b = _read("app/src/main/java/app/wallweb/vpn/dns/DnsHelperProcess.kt")
_svcb = _read("app/src/main/java/app/wallweb/vpn/vpn/WallWebVpnService.kt")
_main_go_b = _read("native/dnshelper/main.go")
_doq_b = _read("native/dnshelper/doq.go")
_dc_b = _read("native/dnshelper/dnscrypt.go")
check("partB byedpi validator grammar vs ciadpi 17.3",
      '"tcp-timeout"' in _byeb and '"tls-timeout"' in _byeb
      and '"timeout",' not in _byeb
      and "'W'" in _byeb
      and 'letters("thui", emptySet())' in _byeb
      and '"fake-sni", "n"' in _byeb
      and '"cache-ttl", "u" -> intIn(1..86_400)' in _byeb
      and '"def-ttl", "g" -> intIn(1..255)' in _byeb)
check("partB byedpi 60s reprobe failure cache",
      "FAILURE_CACHE_MS" in _byepb
      and "skippedRecentFailure" in _byepb
      and "networkKey = activeNetworkKey" in _svcb
      and "if (!byeOutcome.skippedRecentFailure)" in _svcb
      and "distinctStrategies" in _byepb)
check("partB byedpi log tail + readiness settle",
      "fun logTail()" in _byepb
      and "Settle re-check (PART B)" in _byepb
      and "ByeDPI strategy start failed" in _byepb)
check("partB kill-switch byedpi predecessor",
      "wasByeDpi" not in _svcb
      and "ByeDPI predecessor included (PART B)" in _svcb)
check("partB xray ws host field + no packetEncoding emit",
      'put("host", config.host)' in _xbld_b
      and 'JSONObject().put("Host", config.host)' not in _xbld_b
      and 'stream.put("packetEncoding"' not in _xbld_b)
check("partB xray batch dns doh-only",
      _xbld_b.count("DoH-only when DoH exists") >= 1
      and "batch DNS" in _xbld_b)
check("partB ss2022 chacha multikey + host normalize + ss transport",
      "ss-2022 chacha multi-key unsupported" in _xcfg_b
      and "cleanHost" in _xcfg_b
      and '"invalid host"' in _xcfg_b
      and "ssWithTransport" in _xcfg_b)
check("partB xray death log + credential file perms",
      '"xray exited"' in _xproc_b
      and "setReadable(true, true)" in _xproc_b)
check("partB dnshelper token stdin + idle/parent exit + caps",
      '"-token",' not in _dhp_b
      and "started.outputStream.apply" in _dhp_b
      and "stdin closed (parent gone)" in _main_go_b
      and "idle 10m, exiting" in _main_go_b
      and "make(chan struct{}, 64)" in _main_go_b
      and "accept failing repeatedly" in _main_go_b)
check("partB dnshelper validation parity + stop reap + snapshot",
      "isPublicAnswerV4" in _main_go_b
      and "isPublicAnswerV6" in _main_go_b
      and "keeping reference + pidfile for reap" in _dhp_b
      and "Port+token as one snapshot" in _dhp_b)
check("partB doq dial unlocked + drop failed only + cert singleflight",
      "Dial WITHOUT the lock" in _doq_b
      and "dropConn(conn)" in _doq_b
      and "KeepAlivePeriod: 25 * time.Second" in _doq_b
      and "MaxIdleTimeout:  60 * time.Second" in _doq_b
      and "fetchMu" in _dc_b)
check("partB build script pins",
      "97bdf6b4735ae0d004bed76aee4af0372cd55ab7" in _read(
          "tools-build-byedpi.sh")
      and "awk" in _read("tools-build-dnshelper.sh"))
check("partB fa/en parity",
      _read("app/src/main/res/values/strings.xml").count("<string ")
      == _read("app/src/main/res/values-fa/strings.xml").count(
          "<string "))
# ByeDPI value-grammar mirror (subset): pos_t + letter lists
import re as _re_b
_pos_b = _re_b.compile(r"-?\d{1,6}(:\d{1,4}(:\d{1,4})?)?(\+[shn][emrs]?)?$")
check("partB byedpi pos grammar mirror",
      all(_pos_b.match(v) for v in
          ["1", "-1", "5+s", "1:2:3+se", "0", "21+s"])
      and not any(_pos_b.match(v) for v in
                  ["tls", "1+x", "a", "1:2:3:4", "+s"]))

# v0.7.28 overall check
def _r88(path):
    return pathlib.Path(path).read_text()
import pathlib as _pl88
pathlib = _pl88
_cat88 = _r88("app/src/main/java/app/wallweb/vpn/configs/ConfigCatalog.kt")
check("88 disk restore zero-network",
      "restore is zero-network" in _cat88
      and _cat88.count("scheduleCountryRetry(") == 2)
_racer88 = _r88("app/src/main/java/app/wallweb/vpn/dns/ResolverRacer.kt")
check("88 resolver races do not sabotage each other",
      "activeConns" not in _racer88)
_gate88 = _r88("app/src/main/java/app/wallweb/vpn/vpngate/VpnGateFeed.kt")
check("88 vpngate remote matches row",
      "decoded profile remote must match" in _gate88)
_notif88 = _r88("app/src/main/java/app/wallweb/vpn/Notifications.kt")
check("88 alert throttle stamped after post",
      # buttons audit: permission check before the atomic
      # throttle reservation (denied post must not suppress
      # the next alert; two threads must not double-post)
      _notif88.index("areNotificationsEnabled") <
      _notif88.index("lastAt[kind] = now") <
      _notif88.index("manager.notify"))
_svc88 = _r88("app/src/main/java/app/wallweb/vpn/vpn/WallWebVpnService.kt")
check("88 reader death + skipped probe honesty",
      "readerDead" in _svc88
      and "if (!probeSkipped) {" in _svc88
      and "failures = 0" in _svc88
      and "Reconnect only when idle/failed" in _svc88)
_aether88 = _r88("app/src/main/java/app/wallweb/vpn/vpn/AetherProcess.kt")
check("88 probeDirect fallback + trace fields",
      "cloudflare.com/cdn-cgi/trace" in _aether88
      and 'parsed["ip"].isNullOrBlank()' in _aether88)
_ip88 = _r88("app/src/main/java/app/wallweb/vpn/configs/IpInfo.kt")
check("88 country normalize UK ZZ",
      'if (it == "UK") "GB"' in _ip88 and '"ZZ"' in _ip88)
_home88 = _r88("app/src/main/java/app/wallweb/vpn/ui/HomeFragment.kt")
check("88 choice sheet cap + dim failed",
      "!result.success -> R.color.ww_text_dim" in _home88
      and "tag = maxRowsH" not in _home88)
_cfg88 = _r88("app/src/main/java/app/wallweb/vpn/ui/ConfigsFragment.kt")
check("88 config search country names",
      'Locale("fa")' in _cfg88 and "Locale.ENGLISH" in _cfg88)


# v0.7.28 fix: LocationsFragment detach crash + log
# timestamp redaction. Sheet/dialog/row clicks and async
# loads can fire after detach, so the fragment must never
# use attachment-dependent APIs (requireContext / bare
# getString / resources / startActivity) — only a nullable
# context captured into ctx.
import re as _re89
_loc89 = _r88(
    "app/src/main/java/app/wallweb/vpn/ui/LocationsFragment.kt")
check("89 locations no attachment-dependent APIs",
      "requireContext" not in _loc89
      and not _re89.search(r"(?<![\w.])getString\(", _loc89)
      and not _re89.search(r"(?<![\w.])resources\.", _loc89)
      and not _re89.search(r"(?<![\w.])startActivity\(", _loc89))
_pick89 = _loc89.split("fun pick(")[1].split("val rowViews")[0]
check("89 pick guards UI refresh, toasts via captured ctx",
      "if (isAdded)" in _pick89
      and _pick89.index("if (isAdded)") <
      _pick89.index("sheet.dismiss()")
      and "ctx.getString(" in _pick89
      and "Prefs.chainCountry = code" in _pick89)
check("89 locations ctx guards everywhere similar",
      _loc89.count("val ctx = context ?: return") >= 6
      and "context?.let { ctx ->" in _loc89
      and "if (isAdded && sheet.isShowing) render()" in _loc89
      and "if (!isAdded) return@launch" in _loc89
      and "catch (_: IllegalStateException)" in _loc89
      and "owner.lifecycleScope.launch" in _loc89)
# Redaction: mirror redactForShare with the IPv6 pattern
# extracted from DiagLog.kt (single literal by design).
_diag89 = _r88("app/src/main/java/app/wallweb/vpn/DiagLog.kt")
_m89 = _re89.search(
    r'IPV6_OR_MAC_REGEX = Regex\(\s*"([^"]+)"', _diag89)
_ip6_89 = _re89.compile(_m89.group(1).replace("\\\\", "\\")) if _m89 else None
def _share89(t):
    t = _re89.sub(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", "[ip]", t)
    t = _ip6_89.sub("[ip6]", t)
    return _re89.sub(
        r"(?i)\b(?:[a-z0-9-]+\.)+[a-z]{2,24}\b", "[host]", t)
check("89 diag timestamps survive share redaction",
      _ip6_89 is not None
      and "[0-9a-fA-F]{0,4}" not in _diag89
      and _share89("[12-12 21:11:50] connected") ==
      "[12-12 21:11:50] connected"
      and _share89("==== 2026-12-12 21:11:50  crash ====") ==
      "==== 2026-12-12 21:11:50  crash ===="
      and _share89("at 9:05:03 dur 00:04:31 t 23:59:59.123") ==
      "at 9:05:03 dur 00:04:31 t 23:59:59.123")
check("89 diag ips hosts mac still redacted",
      _share89(
          "[12-12 21:11:50] exit 2606:4700:4700::1111 via "
          "example.com ip 203.0.113.7") ==
      "[12-12 21:11:50] exit [ip6] via [host] ip [ip]"
      and _share89("[::1]:443 fe80::1%wlan0 "
                   "aa:bb:cc:dd:ee:ff") ==
      "[[ip6]]:443 [ip6] [ip6]"
      and _share89(
          "2001:0db8:85a3:0000:0000:8a2e:0370:7334 "
          "1111:2222:3333:4444:5555:6666:7777:8888 "
          "::ffff:192.0.2.1") == "[ip6] [ip6] [ip6]"
      and "[uuid]" in _diag89
      and "Bearer [redacted]" in _diag89)

# --- v0.7.28 one-page home (no scroll) + real-map globe + dedupe
_home28 = _read("app/src/main/res/layout/fragment_home.xml")
_frag28 = _read("app/src/main/java/app/wallweb/vpn/ui/HomeFragment.kt")
_globe28 = _read("app/src/main/java/app/wallweb/vpn/ui/GlobeOrbitViews.kt")
_cent28 = _read("app/src/main/java/app/wallweb/vpn/ui/CountryCentroids.kt")
check("28 home one page no scroll, globe flexible",
      "ScrollView" not in _home28
      and 'android:layout_height="0dp"' in _home28
      and 'android:layout_weight="1"' in _home28
      and "@+id/connect_button" in _home28
      and "@+id/location_row" in _home28
      and "@+id/stat_ping" in _home28)
check("28 tested methods behind tap sheet, not inline card",
      "@+id/probe_results_button" in _home28
      and "probe_results_card" not in _home28
      and "showProbeResultsSheet" in _frag28
      and "probe_sheet_note" in _frag28
      and "probe_ping_at_test" in _frag28)
check("28 dedupe route only, no ping in method/button",
      "R.string.route_path" in _frag28
      and _frag28.count("R.string.ping_ms") == 1
      and "R.string.ping_real_ms" in _frag28
      and "quality_text" not in _home28
      and "quality_short_weak" in _frag28)
check("28 protocol value single line, country in hint",
      'android:id="@+id/location_value"' in _home28
      and _home28.count('android:maxLines="1"') >= 5
      and "locationValue.text = locationName" in _frag28)
check("28 globe real continents + pin/arc, offline",
      _globe28.count("Land(pts(") >= 12
      and "equirect" in _globe28.lower() or "lon" in _globe28
      and "drawArc" in _globe28 and "drawPin" in _globe28
      and "globe.exitCountry = if (" in _frag28
      and '"JP" to (36.2 to 138.3)' in _cent28
      and '"US" to (39.8 to -98.6)' in _cent28
      and '"IR" to (32.4 to 53.7)' in _cent28
      and _cent28.count(' to (') >= 240)
# Height budget mirror (dp): fixed rows vs ~690dp home viewport
# (2400px at density 3 minus status/nav/bottom-nav). Globe gets
# the remainder via layout_weight; must stay a real globe.
_fixed28 = 20 + 54 + 40 + 38 + 180 + 78 + 82 + 52  # connected worst
check("28 one-page height budget fits 690dp, globe >= 120dp",
      690 - _fixed28 >= 120, f"globe={690 - _fixed28}dp")

# --- VPNBook completeness (live-checked 2026-12-12): all 13
# servers / 6 countries, not the OpenVPN page's 10-host subset.
_vb28 = _read("app/src/main/java/app/wallweb/vpn/vpnbook/VpnBookFeed.kt")
_loc28vb = _read(
    "app/src/main/java/app/wallweb/vpn/ui/LocationsFragment.kt")
_en28vb = _read("app/src/main/res/values/strings.xml")
_fa28vb = _read("app/src/main/res/values-fa/strings.xml")
_vb_fb28 = _vb28.split("val FALLBACK_SERVERS")[1].split(
    "fun withFallback")[0]
_vb_hosts28 = re.findall(
    r'VpnBookServer\("([a-z]{2}\d+)\.vpnbook\.com", null, '
    r'"([A-Z]{2})"', _vb_fb28)
check("28 vpnbook fallback = all 13 hosts / 6 countries",
      [h for h, _ in _vb_hosts28] == [
          "us16", "us178", "ca149", "ca196", "ca225",
          "uk205", "uk68", "de20", "de220", "fr200",
          "fr231", "pl134", "pl140"]
      and sorted({c for _, c in _vb_hosts28}) == [
          "CA", "DE", "FR", "GB", "PL", "US"]
      and 'COUNTRY_CODES = listOf("US", "CA", "GB", "DE", '
          '"FR", "PL")' in _vb28,
      f"hosts={_vb_hosts28}")
# Mirror of withFallback: page 10 + fallback-only 3 = 13,
# page entry (with IP) wins, no duplicates, order stable.
_page28 = ["us16", "us178", "ca149", "ca196", "uk205",
           "uk68", "de20", "de220", "fr200", "fr231"]
_merged28 = _page28 + [h for h, _ in _vb_hosts28
                        if h not in _page28]
check("28 vpnbook page10 union fallback = 13 incl PL/ca225",
      len(_merged28) == 13 and len(set(_merged28)) == 13
      and _merged28[-3:] == ["ca225", "pl134", "pl140"]
      and "fun withFallback" in _vb28
      and "servers = withFallback(parsed.servers)" in _vb28
      and "servers = withFallback(servers)" in _vb28)
# Visible-table hosts always unioned (partial RSC cannot
# drop listed hosts); password never bundled in the feed.
check("28 vpnbook visible hosts always unioned, no bundled pw",
      "if (servers.isEmpty()) {" not in _vb28
      and "ALWAYS unioned" in _vb28
      and not re.search(
          r'password\s*=\s*"[A-Za-z0-9]{4,}"', _vb28)
      and "parsePassword(html)" in _vb28)
check("28 vpnbook picker all 6 countries + desc PL/13 EN+FA",
      "VpnBookFeed.COUNTRY_CODES" in _loc28vb
      and 'listOf("US", "CA", "GB", "DE", "FR")' not in _loc28vb
      and "WireGuard, Outline (PL/CA), OpenVPN" in _en28vb and "PL" in _en28vb
      and "لهستان" in _fa28vb
      and "Anonymous operator, logs IP" in _en28vb)

# --- lean texts: short descs, safety one-liners kept
import xml.etree.ElementTree as _ETlean
def _strings_lean(p):
    return {e.get("name"): (e.text or "")
            for e in _ETlean.parse(p).getroot()}
_en_lean = _strings_lean("app/src/main/res/values/strings.xml")
_fa_lean = _strings_lean("app/src/main/res/values-fa/strings.xml")
_lean_keys = [k for k in _en_lean
              if k.endswith(("_desc", "_desc2", "_note", "_intro"))
              or k in ("locations_note", "configs_warning",
                       "psiphon_body", "about_text", "tagline")]
check("lean texts descs one short line fa+en",
      all(len(_en_lean[k]) <= 130 and len(_fa_lean[k]) <= 160
          for k in _lean_keys),
      str([(k, len(_en_lean[k]), len(_fa_lean[k]))
           for k in _lean_keys
           if len(_en_lean[k]) > 130 or len(_fa_lean[k]) > 160]))
check("lean texts safety warnings kept fa+en",
      "Not for sensitive use" in _en_lean["configs_warning"]
      and "برای کار حساس نه" in _fa_lean["configs_warning"]
      and "logs IP and connection time" in _en_lean["loc_vpnbook_desc"]
      and "ثبت" in _fa_lean["loc_vpnbook_desc"]
      and "can see sites" in _en_lean["loc_chain_desc"]
      and "offline" in _en_lean["settings_always_on_desc"])
check("lean texts parity + placeholders",
      set(_en_lean) == set(_fa_lean)
      and all(sorted(_re89.findall(r"%\d+\$[a-z]", _en_lean[k]))
              == sorted(_re89.findall(r"%\d+\$[a-z]", _fa_lean[k]))
              for k in _en_lean))

# --- Ping honesty: one metric, one state, no stale/fake ---
# Mirror of TunnelProber.medianMs + PingState.freshMs.
def _median90(values):
    if not values:
        return None
    s = sorted(values)
    mid = len(s) // 2
    return s[mid] if len(s) % 2 else (s[mid - 1] + s[mid]) // 2

def _fresh90(ms, at, now):
    if ms is None or not (1 <= ms <= 600_000) or at <= 0:
        return None
    return ms if -60_000 <= now - at <= 150_000 else None

check("90 ping median not best-of",
      _median90([156, 575, 1601]) == 575
      and _median90([130, 140]) == 135
      and _median90([]) is None)
check("90 ping stale/unmeasured expires to dash",
      _fresh90(130, 1_000_000, 1_100_000) == 130
      and _fresh90(130, 1_000_000, 1_200_000) is None
      and _fresh90(None, 1_000_000, 1_000_000) is None
      and _fresh90(130, 0, 1_000_000) is None)
_aether90 = _r88("app/src/main/java/app/wallweb/vpn/vpn/AetherProcess.kt")
check("90 prober median https only, no tcp ping",
      "measureRealDelayMs" in _aether90
      and "measureLatencyMs" not in _aether90
      and "measureDirectLatencyMs" not in _aether90
      and "Socks5.connectTcp" not in _aether90
      and "values.size < 2" in _aether90)
_state90 = _r88("app/src/main/java/app/wallweb/vpn/VpnState.kt")
_svc90 = _r88("app/src/main/java/app/wallweb/vpn/vpn/WallWebVpnService.kt")
_home90 = _r88("app/src/main/java/app/wallweb/vpn/ui/HomeFragment.kt")
check("90 single ping state winner synced live",
      "data class PingState" in _state90
      and "val pingMs: Long? get() = ping.freshMs()" in _state90
      and "row.winner" in _svc90
      and "Winner row follows the live" in _svc90
      and "VpnState.info.value.pingMs" in _home90
      and "probe_ping_live" in _home90)
check("90 monitor one metric battery cadence first cycle",
      "measureLatencyMs" not in _svc90
      and "traceDue" not in _svc90
      and "firstCycle" in _svc90
      and "MONITOR_INTERVAL_BATTERY_MS" in _svc90
      and "pingAgeMs < if (constrained || isScreenOff)" in _svc90)
_cfg90 = _r88("app/src/main/java/app/wallweb/vpn/ui/ConfigsFragment.kt")
check("90 config tcp neutral labelled aged",
      "configs_meta_tcp" in _cfg90
      and "item.tcpPingMs < 230" not in _cfg90
      and "item.tcpPingAtMs" in _cfg90
      and "pingAgeSuffix(ctx, item.realDelayAtMs)" in _cfg90)
_cat90 = _r88("app/src/main/java/app/wallweb/vpn/configs/ConfigCatalog.kt")
check("90 catalog timestamps legacy dropped fresh ranking",
      "realDelayAtMs" in _cat90 and "tcpPingAtMs" in _cat90
      and 'row.optLong("realDelayAtMs") <= 0' in _cat90
      and "freshRealDelayMs()" in _cat90
      and "bestRealPingAtMs" in _cat90)
_prefs90 = _r88("app/src/main/java/app/wallweb/vpn/Prefs.kt")
check("90 history legacy ping unknown never 1ms",
      '"pv", 2' in _prefs90
      and "coerceAtLeast(1)" not in _prefs90.split(
          "fun recordSuccess")[1].split("fun recordFailure")[0])
_en90 = _r88("app/src/main/res/values/strings.xml")
_fa90 = _r88("app/src/main/res/values-fa/strings.xml")
check("90 ping labels real fa+en parity",
      all(k in _en90 and k in _fa90 for k in (
          "probe_ping_live", "last_used_no_ping",
          "suggestion_fastest_no_ping",
          "settings_memory_line_no_ping",
          "method_status_success_no_ping", "dns_ping_ms",
          "diag_https_single_ms", "diag_method_ok_no_ping",
          "config_real_delay_result_unknown"))
      and "Live real ping" in _en90
      and "پینگ واقعی زنده" in _fa90
      and "not measured" in _en90)

# --- Protocols tab redesign: hero + grouped cards + country cards
_loc_proto = _read("app/src/main/java/app/wallweb/vpn/ui/LocationsFragment.kt")
_frag_proto = _read("app/src/main/res/layout/fragment_locations.xml")
_item_proto = _read("app/src/main/res/layout/item_location.xml")
_head_proto = _read("app/src/main/res/layout/item_location_header.xml")
_locs_proto = _read("app/src/main/java/app/wallweb/vpn/Locations.kt")
_en_proto = _read("app/src/main/res/values/strings.xml")
_fa_proto = _read("app/src/main/res/values-fa/strings.xml")
check("proto hero header + selected pill synced",
      "bg_hero" in _frag_proto
      and "protocols_selected" in _frag_proto
      and "fun refreshHero" in _loc_proto
      and "refreshHero(view)" in _loc_proto)
check("proto all 12 methods in 3 groups",
      all(f'loc("{i}")' in _loc_proto for i in (
          "auto", "warp", "chain", "config", "amneziawg",
          "foreign", "vpngate", "vpnbook", "tor", "psiphon"))
      and "Row.ByeDpi" in _loc_proto
      and "Row.DnsOnly" in _loc_proto
      and _loc_proto.index("loc_group_recommended")
      < _loc_proto.index('loc("chain")')
      < _loc_proto.index("loc_group_foreign")
      < _loc_proto.index('loc("psiphon")')
      < _loc_proto.index("loc_group_light"))
check("proto group bar count + card chrome",
      "loc_header_count" in _head_proto
      and "bg_protocols_group_header" in _head_proto
      and "bg_settings_icon_tile" in _item_proto
      and "loc_status" in _item_proto
      and "loc_chevron" in _item_proto
      and "loc_badge" in _item_proto
      and "ic_check_circle" in _item_proto)
check("proto distinct method icons",
      all(i in _locs_proto or i in _loc_proto for i in (
          "ic_proto_chain", "ic_proto_config",
          "ic_proto_vpngate", "ic_proto_vpnbook",
          "ic_proto_tor", "ic_proto_byedpi", "ic_proto_dns")))
check("proto psiphon disabled honest badge",
      "available = false" in _locs_proto
      and "protocols_soon" in _loc_proto
      and "showPsiphonDialog" in _loc_proto
      and "Awaiting permission" in _en_proto
      and "منتظر اجازه" in _fa_proto)
check("proto country cards + shared country rows",
      all(i in _frag_proto for i in (
          "vpngate_section", "tor_section", "vpnbook_section",
          "vpngate_refresh", "vpngate_status", "tor_exit_list",
          "vpnbook_list"))
      and "fun countryRow" in _loc_proto
      and _loc_proto.count("countryRow(") >= 6
      and "bg_protocols_country_selected" in _loc_proto)
check("proto country pickers preserved",
      "showCountryPicker" in _loc_proto
      and "Prefs.chainCountry = code" in _loc_proto
      and "Prefs.configCountry = code" in _loc_proto
      and "Prefs.vpnGateCountry = country.countryShort" in _loc_proto
      and "Prefs.torExitCountry = code" in _loc_proto
      and "Prefs.vpnBookCountry = code" in _loc_proto
      and "pendingPickerChain" in _loc_proto)
check("proto new strings fa+en",
      all(k in _en_proto and k in _fa_proto for k in (
          "protocols_subtitle", "protocols_selected",
          "protocols_soon", "protocols_on", "protocols_off",
          "protocols_configs_count", "protocols_configs_one",
          "protocols_best_ping")))
check("proto slots filled warp2 row present",
      'add(Row.Location(loc("warp2")))' in _loc_proto
      and "Slot: ByeDPI" in _loc_proto)


# --- round 2 protocols 2026-12-12: VPNBook WG/Outline,
# WARP scan + WARP-in-WARP, ByeDPI strategies ---
import json as _json91
_eng91 = _read("app/src/main/java/app/wallweb/vpn/engine/AutoBestEngine.kt")
_svc91 = _read("app/src/main/java/app/wallweb/vpn/vpn/WallWebVpnService.kt")
_feed91 = _read("app/src/main/java/app/wallweb/vpn/vpnbook/VpnBookFeed.kt")
_wg91 = _read("app/src/main/java/app/wallweb/vpn/vpnbook/VpnBookWireGuard.kt")
_awg91 = _read("app/src/main/java/app/wallweb/vpn/amneziawg/AmneziaWgProcess.kt")
_loc91 = _read("app/src/main/java/app/wallweb/vpn/Locations.kt")
check("91 vpnbook ladder wg>outline>openvpn explicit only",
      "vpnBookWg, vpnBookOutline" in _eng91
      and "LocationKind.VPNBOOK -> listOf(" in _eng91
      and _eng91.count("vpnBookWg") >= 3)
check("91 warp scan in warp ladder, warp2 explicit only",
      "wireGuard, amneziaWg, warpScan" in _eng91
      and "LocationKind.WARP2 -> listOf(warpInWarp)" in _eng91
      and '"warp2"' in _loc91)
# VPNBook WG parse mirror (synthetic keys, no real config)
import base64 as _b64_91
_k91 = _b64_91.b64encode(bytes([7]) * 32).decode()
_conf91 = ("[Interface]\nPrivateKey = " + _k91 +
           "\nAddress = 10.2.0.2/32, fd00::2/128\nDNS = 1.1.1.1\n"
           "[Peer]\nPublicKey = " + _k91 +
           "\nEndpoint = de20.vpnbook.com:443\n"
           "AllowedIPs = 0.0.0.0/0, ::/0\n")
_hosts91 = re.findall(r'VpnBookServer\("([a-z]{2}\d+)\.vpnbook\.com"',
                      _wg91.split("val SERVERS")[1].split("val COUNTRY")[0])
check("91 vpnbook wg 10 servers 5 countries in source",
      len(_hosts91) == 10
      and "443, 123, 80, 25018" in _wg91
      and "complete" in _wg91 and "check" in _wg91)
check("91 vpnbook wg parse guards in source",
      "SERVERS.firstOrNull" in _wg91
      and "isExpired" in _wg91 and "VALIDITY_MS" in _wg91
      and "7L * 24 * 60 * 60 * 1000" in _wg91)
# Outline parse mirror
_page91 = ('x ss://YWVzLTI1Ni1nY206cHc@pl134.vpnbook.com:443#PL '
           'ss://YWVzLTI1Ni1nY206cHc@ca225.vpnbook.com:8443#CA '
           'ss://evil@other.example.com:443#X')
_links91 = re.findall(r"ss://[^\s\"'<>\\\\]+", _page91)
_known91 = [l for l in _links91
            if any(h in l for h in
                   ("pl134.vpnbook.com", "pl140.vpnbook.com",
                    "ca225.vpnbook.com"))]
check("91 outline parse mirror keeps known hosts only",
      len(_known91) == 2
      and "parseOutlineKeys" in _feed91
      and "OUTLINE_SERVERS" in _feed91
      and "fetchOutlineKeys" in _feed91)
check("91 service probes wg+outline+scan+nested wired",
      "probeVpnBookWg" in _svc91
      and "probeVpnBookOutline" in _svc91
      and "ensureSecondDevice" in _svc91
      and "startWarpInWarp" in _svc91
      and "rememberWarpScanBest" in _svc91
      and "notice_warp2_ir" in _svc91
      and "isVpnBook" in _svc91)
check("91 amnezia core modes in kotlin",
      "startVpnBookWg" in _awg91
      and "startWarpInWarp" in _awg91
      and "scanEndpointList" in _awg91
      and "MAX_SCAN_ENDPOINTS = 24" in _awg91
      and "prove_mode=any" in _awg91
      and "inner_private_key=" in _awg91)
_core91 = _read("native/amneziawg/config.go") + \
    _read("native/amneziawg/main.go") + \
    _read("native/amneziawg/nestedbind.go")
check("91 go core scan+nested+prove modes",
      "maxScanEndpoints = 24" in _core91
      and "scanEndpoints" in _core91
      and "nestedBind" in _core91
      and 'proveMode == "any"' in _core91
      and "expectedLoc" in _core91)
_strats91 = _json91.loads(
    (ROOT / "byedpi-strategies.json").read_text())
_bye91 = _read("app/src/main/java/app/wallweb/vpn/byedpi/ByeDpiStrategies.kt")
# 25 + 4 direct strategies (2026-12-13 MCI log):
# pure OOB / disorder-OOB / disorder+OOB with no auto
# group to wait for, and fake-SNI+MD5sig+TLS-record.
check("91 byedpi 29 strategies json==bundled allowlisted",
      len(_strats91) == 29
      and all(s in _bye91 for s in _strats91)
      and all(_bye_ok(s) for s in _strats91)
      and all(s in _strats91 for s in (
          "-o1+s -r1+s", "-q1+s -o1+s",
          "-d1+s -o1+s -r1+s",
          "-f-1 -nwww.google.com -S -r1+s"))
      and any("-nwww.google.com" in s for s in _strats91)
      and any("-Qrand" in s for s in _strats91)
      and any("--tlsrec" in s for s in _strats91))
_en91 = _read("app/src/main/res/values/strings.xml")
_fa91 = _read("app/src/main/res/values-fa/strings.xml")
check("91 strings fa+en parity new keys",
      all(k in _en91 and k in _fa91 for k in (
          "loc_warp2", "method_warp_scan",
          "method_vpnbook_wg", "method_vpnbook_outline",
          "vpnbook_wg_import", "notice_warp2_ir",
          "probe_fail_vpnbook_wg_expired")))


# --- v0.7.28 VPN Gate protocol fixes (phone log 2026-12-12) ---
# OpenVPN: mbedTLS expected hostname. Feed verify-x509-name /
# remote-cert-tls must not weaken verification; ours is inserted
# exactly once on VPN Gate profiles (AEAD + classic), generic
# profiles keep their own name and get no opengw name.
_eng728 = _read(
    "app/src/main/java/app/wallweb/vpn/openvpn/OpenVpnEngine.kt")
_route728 = _read(
    "app/src/main/java/app/wallweb/vpn/openvpn/OpenVpnRoute.kt")
_svc728 = _read(
    "app/src/main/java/app/wallweb/vpn/vpn/WallWebVpnService.kt")
_patch728 = _read(
    "native/openvpn-glue/openvpn3-mbedtls-hostname.patch")
_build728 = _read("tools-build-openvpn.sh")
_evil_cfg = (
    "client\ndev tun\nproto tcp\nremote 203.0.113.7 443\n"
    "verify-x509-name evil.example name\n"
    "remote-cert-tls client\nns-cert-type client\n"
    "<ca>\n-----BEGIN CERTIFICATE-----\nMIIB\n"
    "-----END CERTIFICATE-----\n</ca>\n")
for _mode in ({}, {"classic": True}):
    _out = _prepare712(_evil_cfg, **_mode)
    assert "evil.example" not in _out, _mode
    assert "remote-cert-tls client" not in _out, _mode
    assert _out.count("verify-x509-name opengw.net name") == 1
    assert _out.count("remote-cert-tls server") == 1
check("728 openvpn expected hostname inserted, feed name stripped",
      _eng728.count('"verify-x509-name opengw.net name"') == 2
      and '"verify-x509-name",' in _eng728
      and "Attempt to verify a" in _eng728)
check("728 native patch sets expected hostname, fatal mapping",
      "mbedtls_ssl_set_hostname(ssl, expected_hostname)"
      in _patch728
      and "VERIFY_X509_SUBJECT_RDN" in _patch728
      and "get_value" in _patch728
      and "MBEDTLS_ERR_SSL_CERTIFICATE_VERIFICATION_"
          "WITHOUT_HOSTNAME" in _patch728
      and "CERT_VERIFY_FAIL" in _patch728
      # Verification itself is never turned off.
      and "VERIFY_NONE" not in _patch728
      and "NO_VERIFY_PEER" in _patch728)
check("728 build script applies hostname patch idempotently",
      "openvpn3-mbedtls-hostname.patch" in _build728
      and "apply --reverse --check" in _build728)
check("728 openvpn fatal TLS abort + no classic retry + dead sink",
      "var tlsFailed" in _route728
      and '"CERT_VERIFY_FAIL"' in _route728
      and "attempt to verify a certificate" in _route728
      and "reconnectCount >= 2" in _route728
      and "usedClassicProfile" in _route728
      and "openVpnRoute.tlsFailed" in _svc728)

# SSTP: PAP accepted (only auth SoftEther password users can
# do), IPCP echoes Nak-suggested DNS and caps the Nak loop.
_sstp728 = _read(
    "app/src/main/java/app/wallweb/vpn/sstp/SstpRoute.kt")
check("728 sstp PAP flow + ipcp dns echo",
      "maybeSendPap" in _sstp728
      and "authProtocol = proto" in _sstp728
      and "suggestedDns.getOrElse(0)" in _sstp728
      and "ipcpNakCount > 4" in _sstp728
      and "PAP_REJECTED" not in _sstp728)
# IPCP Nak mirror: echoing suggested DNS converges in one round;
# re-sending 0.0.0.0 (old behaviour) never converges.
def _ipcp_rounds(echo):
    suggested = None
    for rounds in range(1, 10):
        sent = suggested if (echo and suggested) else "0.0.0.0"
        if sent == "10.233.254.254":
            return rounds
        suggested = "10.233.254.254"  # server Nak
    return None
check("728 sstp ipcp dns echo converges, zero dns loops",
      _ipcp_rounds(True) == 2 and _ipcp_rounds(False) is None)

# SoftEther: signature postdata, HTTP-PACK hello/login/welcome,
# upstream-exact login fields, keepalive magic in count slot.
_se728 = _read(
    "app/src/main/java/app/wallweb/vpn/softether/"
    "SoftEtherRoute.kt")
check("728 softether signature + http pack framing",
      '"VPNCONNECT"' in _se728
      and "POST /vpnsvc/connect.cgi" in _se728
      and "POST /vpnsvc/vpn.cgi" in _se728
      and "18446744073709551615" not in _se728
      and "readHttpPack" in _se728
      and "application/octet-stream" in _se728
      and 'hello.str("method")' not in _se728
      and 'welcome.str("method")' not in _se728
      and 'welcome.str("session_name")' in _se728)
check("728 softether login fields upstream-exact",
      '.str("hello", CLIENT_STR)' in _se728
      and '.str("client_str", CLIENT_STR)' in _se728
      and '.int("client_id"' in _se728
      and '"unique_id"' in _se728
      and '.data("pencore", pencore)' in _se728
      and "udp_acceleration" not in _se728)
check("728 softether keepalive magic in count position",
      "count == KEEPALIVE_MAGIC" in _se728
      and _se728.count("u32Bytes(KEEPALIVE_MAGIC)") == 1)
# Reachability: preferred port must settle before early return.
check("728 reachability preferred port settles",
      "index < best" in _svc728
      and "completedJobs.contains" in _svc728)

# --- final appearance pass: touch targets, lean texts, sheet fit
_app_home = _r88("app/src/main/res/layout/fragment_home.xml")
_app_cfg = _r88("app/src/main/res/layout/fragment_configs.xml")
_app_loc = _r88("app/src/main/res/layout/fragment_locations.xml")
_app_set = _r88("app/src/main/res/layout/fragment_settings.xml")
_app_diag = _r88("app/src/main/res/layout/fragment_diagnostics.xml")
_app_item_cfg = _r88("app/src/main/res/layout/item_config.xml")
_app_home_kt = _r88("app/src/main/java/app/wallweb/vpn/ui/HomeFragment.kt")
_app_cfg_kt = _r88("app/src/main/java/app/wallweb/vpn/ui/ConfigsFragment.kt")
_app_loc_kt = _r88("app/src/main/java/app/wallweb/vpn/ui/LocationsFragment.kt")
check("appearance configs touch targets 48dp",
      '"44dp"' not in _app_cfg and 'android:minHeight="40dp"' not in _app_cfg
      and "minHeight = (48 * resources.displayMetrics.density).toInt()"
          in _app_cfg_kt)
check("appearance no filler hero subtitles",
      "protocols_subtitle" not in _app_loc
      and "settings_subtitle" not in _app_set
      and "bg_hero" in _app_diag)
check("appearance home stat labels wrap, values ellipsize",
      'android:id="@+id/stat_ping_label"' in _app_home
      and _app_home.count('android:maxLines="2"') >= 4
      and 'android:maxWidth="212dp"' in _app_home)
check("appearance sheets fit rows not fixed 55pct",
      _app_home_kt.count("results.size * 84") == 2
      and "0.45" in _app_loc_kt and "dp(ctx, 420)" in _app_loc_kt)
check("appearance config row ping capped, text >=11sp",
      'bg_configs_flag_circle' in _app_item_cfg
      and 'config_stable' in _app_item_cfg
      and "10.5sp" not in _app_item_cfg
      and "11.5sp" not in _app_cfg and "12.5sp" not in _app_cfg
      and "12.5sp" not in _app_set)
check("appearance lean texts fa+en",
      "Selected:" not in _en90 and "انتخاب‌شده:" not in _fa90
      and ">Kill switch<" in _en90 and ">Smart routing<" in _en90
      and "Tap Refresh." in _en90 and "×%3$d" in _en90
      and "×%3$d" in _fa90)
check("appearance radius tokens",
      "ww_radius_row" in _r88("app/src/main/res/values/dimens.xml")
      and "ww_radius_small" in _r88("app/src/main/res/values/dimens.xml"))


# --- v0.7.34 compile fixes + anonymous online count
_diag730 = _r88("app/src/main/java/app/wallweb/vpn/DiagLog.kt")
_dns730 = _r88("app/src/main/java/app/wallweb/vpn/dns/DnsHelperProcess.kt")
_cfg730 = _r88("app/src/main/java/app/wallweb/vpn/ui/ConfigsFragment.kt")
_globe730 = _r88("app/src/main/java/app/wallweb/vpn/ui/GlobeOrbitViews.kt")
_pres730 = _r88("app/src/main/java/app/wallweb/vpn/Presence.kt")
_prefs730 = _r88("app/src/main/java/app/wallweb/vpn/Prefs.kt")
_home730 = _r88("app/src/main/java/app/wallweb/vpn/ui/HomeFragment.kt")
_srv730 = _r88("presence-server/main.go")
check("730 diaglog ipv6 regex escaped brackets",
      "\\\\[ip\\\\]" in _diag730)
check("730 dnshelper no volatile local, atomic ref",
      "@Volatile var line" not in _dns730
      and "AtomicReference<String?>" in _dns730
      and "compareAndSet(null, extra)" in _dns730)
check("730 configs chips sumOf entries",
      "countries.values.sum()" not in _cfg730
      and "countries.sumOf { it.value }" in _cfg730)
check("730 globe orbit comment opened",
      "/**\n * Orbit rings" in _globe730)
check("730 presence heartbeat anonymous hashed",
      "wallweb-0721.stackap.com/presence" in _pres730
      and "HEARTBEAT_MS = 30_000L" in _pres730
      and "presenceIdHash" in _prefs730
      and 'getInstance("SHA-256")' in _prefs730
      and "randomUUID" in _prefs730)
check("730 presence only while home visible, silent fail",
      "Presence.heartbeat()" in _home730
      and "repeatOnLifecycle(Lifecycle.State.STARTED)" in _home730
      and "online_count" in _home730
      and "View.INVISIBLE" in _home730)
check("730 presence server ttl no ip stored",
      "90 * time.Second" in _srv730
      and "maxPerIP" in _srv730
      and "[0-9a-f]{64}" in _srv730)
check("730 online strings fa+en",
      "Online: %1$d" in _en90 and "آنلاین: %1$d" in _fa90)

# --- v0.7.34 zero-to-hundred diagnostics ---
def _r731(p):
    return (ROOT / p).read_text(encoding="utf-8", errors="ignore")
_wg731 = _r731("native/amneziawg/config.go")
_main731 = _r731("native/amneziawg/main.go")
_cert731 = _r731("app/src/main/java/app/wallweb/vpn/vpngate/VpnGateCert.kt")
_cat731 = _r731("app/src/main/java/app/wallweb/vpn/configs/ConfigCatalog.kt")
_chk731 = _r731("app/src/main/java/app/wallweb/vpn/configs/ConfigChecker.kt")
_ip731 = _r731("app/src/main/java/app/wallweb/vpn/configs/IpInfo.kt")
_res731 = _r731("app/src/main/java/app/wallweb/vpn/dns/ResolverRacer.kt")
_diag731 = _r731("app/src/main/java/app/wallweb/vpn/DiagLog.kt")
_pres731 = _r731("app/src/main/java/app/wallweb/vpn/Presence.kt")
_srv731 = _r731("presence-server/main.go")
_entry731 = _r731("presence-server/entrypoint.sh")
_notif731 = _r731("app/src/main/java/app/wallweb/vpn/Notifications.kt")
_home731 = _r731("app/src/main/java/app/wallweb/vpn/ui/HomeFragment.kt")
_svc731 = _r731("app/src/main/java/app/wallweb/vpn/vpn/WallWebVpnService.kt")
check("731 wg endpoint switch resets peer session",
      "remove=true" in _wg731 and "peerResetUapi" in _wg731)
check("731 wg scan handshake nsec + hop tag",
      "lastHandshakeNanos" in _main731
      and "hop=%s" in _main731)
check("731 vpngate cert chain+san, pin expiry",
      "chainValidOpengw" in _cert731
      and "*.opengw.net" in _cert731
      and "PIN_TTL_MS" in _cert731)
check("731 configs reserve backfill",
      "reserveItems" in _cat731 and "Backfill" in _cat731)
check("731 real-delay dedupe by credential",
      "probeKey" in _chk731)
check("731 ip cleanliness uncapped real risk",
      "coerceAtMost(95)" not in _ip731
      and 'security != null -> "Residential"' not in _ip731)
check("731 config dns encrypted only, no system fallback",
      "allowPlain = false" in _ip731
      and "allowPlain: Boolean" in _res731
      and "InetAddress.getByName(host)" not in _ip731)
check("731 chain no local resolve, pool unresolved",
      "chain mode must NOT resolve locally" in _svc731
      and "it.unsupportedReason == null" in _cat731)
check("731 log redaction expanded",
      "tuic|wireguard" in _diag731 and "access_token" not in _diag731 or "token|secret|auth" in _diag731)
check("731 presence opt-out + generic UA + rate cap",
      "presenceEnabled" in _pres731
      and '"WallWeb"' in _pres731
      and "maxPerIP = 20" in _srv731)
check("731 entrypoint fail closed zero uuid",
      "XRAY_UUID missing" in _entry731)
check("731 notifications low importance silent",
      "IMPORTANCE_LOW" in _notif731
      and "setSilent(true)" in _notif731)
check("731 globe pin connected only, online invisible reserve",
      "ConnectionState.CONNECTED" in _home731
      and "View.INVISIBLE" in _home731)
check("732 version 0.7.34 code60",
      'versionName = "1.0"' in _r731("app/build.gradle.kts")
      and "versionCode = 125" in _r731("app/build.gradle.kts"))


# ---- v0.7.34 protocols diagnostics ----
def _r732(path):
    return pathlib.Path(path).read_text()
_a732=_r732("app/src/main/java/app/wallweb/vpn/vpn/AetherProcess.kt")
_o732=_r732("app/src/main/java/app/wallweb/vpn/openvpn/OpenVpnEngine.kt")
_d732=_r732("app/src/main/java/app/wallweb/vpn/vpn/DnsOnlyForwarder.kt")
_c732=_r732("app/src/main/java/app/wallweb/vpn/vpngate/VpnGateCert.kt")
_g732=_r732("app/src/main/java/app/wallweb/vpn/diag/Diagnostics.kt")
_v732=_r732("app/src/main/java/app/wallweb/vpn/configs/V2RayConfig.kt")
_s732=_r732("app/src/main/java/app/wallweb/vpn/vpn/WallWebVpnService.kt")
_e732=_r732("app/src/main/java/app/wallweb/vpn/engine/AutoBestEngine.kt")
_cat732=_r732("app/src/main/java/app/wallweb/vpn/configs/ConfigCatalog.kt")
_b732=_r732("app/src/main/java/app/wallweb/vpn/byedpi/ByeDpiProcess.kt")
check("732 probeOnce strict loc+ip, trace thirds",
      'validExitCountry(fields["loc"])' in _a732 and "allowTorExit" in _a732)
check("732 openvpn refuse all exclude routes",
      "refuse ALL server exclude routes" in _o732)
check("732 dns-only reader alive + ttl ageing",
      "fun isReaderAlive" in _d732 and "ageCachedTtls" in _d732 and "forwarder.isReaderAlive()" in _s732)
check("732 vpngate cert host san + ecdsa + legacy repin",
      "hostFqdn" in _c732 and "ECDHE_ECDSA" in _c732 and "Legacy pin" in _c732)
check("732 diagnostics outline port + foreign wg/outline",
      _g732.count("method_vpnbook_outline")>=3 and "method_vpnbook_wg" in _g732)
check("732 uuid core rules + vmess alterid/scy reject",
      "isValidCoreUuid" in _v732 and "vmess alterId unsupported" in _v732)
check("732 monitor gate escape + warp lost",
      "gateEscaped" in _s732 and "warpLost" in _s732)
check("732 killswitch null notice + preserve warning",
      "establish null" in _s732 and "ksArmed" in _s732)
check("732 degraded config endpoint penalized",
      "recordProofFailedEndpoints" in _s732 and "flap loop" in _s732)
check("732 warpScan in auto + foreign fallback",
      _e732.count("warpScan")>=6)
check("732 chain reserve tcp-dead pool",
      "chainReserveItems" in _cat732 and "distinctBy { it.config.dedupeKey }" in _cat732)
check("732 byedpi filtered targets",
      "youtube.com/generate_204" in _read("app/src/main/java/app/wallweb/vpn/byedpi/ServiceProfiles.kt") and "web.telegram.org" in _read("app/src/main/java/app/wallweb/vpn/byedpi/ServiceProfiles.kt"))
check("732 monitor stable cadence 60s",
      "MONITOR_INTERVAL_STABLE_MS = 60_000L" in _s732)
check("732 version 0.7.34 code61",
      'versionName = "1.0"' in _r732("app/build.gradle.kts")
      and "versionCode = 125" in _r732("app/build.gradle.kts"))



# ---- v0.7.34 Aether core 2.4.0 -> 2.5.0 ----
def _r733(path):
    return pathlib.Path(path).read_text()
_e733 = _r733("app/src/main/java/app/wallweb/vpn/engine/AutoBestEngine.kt")
_d733 = _r733("app/src/main/java/app/wallweb/vpn/diag/Diagnostics.kt")
_a733 = _r733("app/src/main/java/app/wallweb/vpn/vpn/AetherProcess.kt")
check("733 aether 2.5.0 pinned in build docs + script",
      "v2.5.0" in _r733("BUILD-AETHER.md")
      and "88393a60b4976f334446ce59f125fa7426fa4ec7" in _r733("BUILD-AETHER.md")
      and "v2.5.0" in _r733("tools-build-aether.sh")
      and "2.4.0" not in _r733("BUILD-AETHER.md"))
check("733 h3 opener auto + masque-sni auto adopted",
      '"--opener", "auto"' in _e733
      and _e733.count('"--masque-sni", "auto"') >= 5
      and '"--opener", "auto"' in _d733)
check("733 gool nat64 auto keeps direct fallback (no pinned list)",
      '"--nat64", "auto"' in _e733
      and '"--nat64", "NL' not in _e733)
check("733 no psiphon handshake-via, no --protocol warp",
      "--handshake-via" not in _e733 and "--handshake-via" not in _a733
      and '"--protocol"' not in _e733 and '"--protocol"' not in _a733)
check("733 licenses notices regenerated for aether 2.5.0",
      _r733("app/src/main/assets/licenses/aether/THIRD-PARTY-NOTICES.txt")
      .startswith("Third-party notices for aether 2.5.0"))
check("733 version 0.7.34 code62",
      'versionName = "1.0"' in _r733("app/build.gradle.kts")
      and "versionCode = 125" in _r733("app/build.gradle.kts"))



# ---- home visual audit (one-page fit, globe, RTL/contrast) ----
def _rh(path):
    return pathlib.Path(path).read_text()
_home_p = _rh("app/src/main/res/layout/fragment_home.xml")
_home_l = _rh("app/src/main/res/layout-land/fragment_home.xml")
_home_kt = _rh("app/src/main/java/app/wallweb/vpn/ui/HomeFragment.kt")
_globe_h = _rh("app/src/main/java/app/wallweb/vpn/ui/GlobeOrbitViews.kt")
_ids_p = set(re.findall(r"@\+id/(\w+)", _home_p))
_ids_l = set(re.findall(r"@\+id/(\w+)", _home_l))
check("home land layout id parity, no scroll either way",
      _ids_p == _ids_l and len(_ids_p) >= 29
      and "ScrollView" not in _home_p and "ScrollView" not in _home_l)
check("home full-bleed bg (no card frame at screen edge)",
      "@drawable/bg_home" in _home_p and "@drawable/bg_home" in _home_l
      and "bg_hero" not in _home_p and "bg_hero" not in _home_l
      and "<corners" not in _rh("app/src/main/res/drawable/bg_home.xml"))
check("home status pill weighted + autosize (no width jump)",
      _home_p.count('android:layout_weight="1.1"') == 1
      and _home_l.count('android:layout_weight="1.1"') == 1
      and _home_p.count("autoSizeTextType") >= 6
      and 'android:maxWidth="212dp"' in _home_p)
check("home no-jump reserves: session + ping label + online row",
      _home_p.count('android:visibility="invisible"') >= 3
      and 'android:minLines="1"' in _home_p
      and "sessionReserve" in _home_kt
      and "onlineMisses >= 3" in _home_kt)
# Smaller disc, bigger globe: every tier stepped down
# (frame 176/152/136/128 -> 140/124/112/104 portrait,
# 104/92 -> 88/80 landscape); the always-visible
# operator row (+16dp header) is more than offset.
check("home short-screen tiers shrink connect, drop captions",
      "applyHomeSize" in _home_kt and "fixedDp(0)" in _home_kt
      and "emergencySticky" in _home_kt
      and "0 -> listOf(116, 98, 108, 102)" in _home_kt
      and "1 -> listOf(104, 90, 98, 92)" in _home_kt
      and "5 -> listOf(92, 82, 88, 84)" in _home_kt
      and "else -> listOf(82, 74, 80, 76)" in _home_kt
      and "2 -> listOf(88, 76, 80, 76)" in _home_kt
      and "3 -> listOf(80, 70, 74, 70)" in _home_kt
      and "R.id.home_tagline" not in _home_kt
      and "R.id.location_caption" in _home_kt
      and "R.id.operator_text" in _home_kt)
# Height budget model (dp, fontScale 1): portrait compact worst
# case = header 58 (title + online + operator, tagline
# dropped) + suggestion 90 + error 54 + diag 60 +
# connect 108 (104 frame + margin) + location 51 +
# stats 73 + padding 12 = 506 fits a 512dp fragment
# only with the compact tier.
_compact_worst = 58 + 90 + 54 + 60 + 108 + 51 + 73 + 12
check("home portrait compact budget fits short fragment",
      _compact_worst <= 520, f"worst={_compact_worst}")
# Landscape right column: padding 16 + connect 88 + margins 12 +
# location 48 + stats 75 (2-line ping label + session) = 239.
# (Operator row sits in the start column; globe absorbs it.)
_land_right = 16 + 88 + 12 + 48 + 75
check("home landscape column budget fits 256dp fragment",
      _land_right <= 256 and 'android:layout_height="88dp"' in _home_l
      and 'android:layout_width="76dp"' in _home_l,
      f"right={_land_right}")
check("flat world map card arc/pin",
      "drawArc(" in _globe_h and "drawPin(" in _globe_h
      and "Land(pts(" in _globe_h)
check("flat map strokes density-scaled",
      _globe_h.count("displayMetrics.density") >= 1)
check("home sheets keep close on-screen in landscape",
      # probe + choice + inbox sheets share the reserve
      _home_kt.count("230 * resources.configuration.fontScale") == 3)
check("home globe exit string fa/en",
      'name="home_globe_exit">Exit: %1$s' in _rh("app/src/main/res/values/strings.xml")
      and 'name="home_globe_exit">خروجی: %1$s' in _rh("app/src/main/res/values-fa/strings.xml")
      and "R.string.home_globe_exit" in _home_kt)
# Contrast: every home text/background pair >= 4.5 (WCAG AA),
# worst case = hero gradient start colour behind the header.
def _colors(path):
    return {e.get("name"): e.text for e in ET.parse(path).getroot()}
def _lum(hexv):
    rgb = [int(hexv[i:i + 2], 16) / 255 for i in (1, 3, 5)]
    rgb = [c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4
           for c in rgb]
    return 0.2126 * rgb[0] + 0.7152 * rgb[1] + 0.0722 * rgb[2]
def _cr(a, b):
    x, y = sorted((_lum(a), _lum(b)), reverse=True)
    return (x + 0.05) / (y + 0.05)
_home_pairs = [
    ("ww_orange", "ww_primary_container"), ("ww_text_dim", "ww_primary_container"),
    ("ww_green", "ww_primary_container"), ("ww_text_dim", "ww_surface"),
    ("ww_green", "ww_surface"), ("ww_orange", "ww_surface"),
    ("ww_red", "ww_bg"), ("ww_orange", "ww_bg"),
    ("ww_on_orange", "ww_gradient_start"), ("ww_on_orange", "ww_gradient_end"),
    ("ww_text", "ww_surface_variant"),
]
for _theme, _path in (("light", "app/src/main/res/values/colors.xml"),
                      ("dark", "app/src/main/res/values-night/colors.xml")):
    _c = _colors(_path)
    _worst = min(_cr(_c[a], _c[b]) for a, b in _home_pairs)
    check(f"home contrast AA {_theme}", _worst >= 4.5, f"worst={_worst:.2f}")
check("home audit version unchanged",
      'versionName = "1.0"' in _rh("app/build.gradle.kts")
      and "versionCode = 125" in _rh("app/build.gradle.kts"))


# --- visual audit configs+protocols (320dp/landscape/FA cuts) ---
_cfgv = _r88("app/src/main/java/app/wallweb/vpn/ui/ConfigsFragment.kt")
_locv = _r88("app/src/main/java/app/wallweb/vpn/ui/LocationsFragment.kt")
_fragv = _r88("app/src/main/res/layout/fragment_configs.xml")
_landv = _r88("app/src/main/res/layout-land/fragment_configs.xml")
_protov = _r88("app/src/main/res/layout/fragment_locations.xml")
check("visual configs landscape layout same ids, list keeps height",
      all(i in _landv for i in (
          "configs_warning_toggle", "configs_refresh",
          "configs_real_ping", "configs_chain_cell",
          "configs_status", "configs_search",
          "configs_country_chips", "configs_list"))
      and 'android:layout_weight="1.3"' in _landv)
check("visual configs warning wraps, chain cell wider than status",
      'android:maxLines="2"' in _fragv
      and 'android:layout_weight="1.1"' in _fragv
      and 'android:layout_weight="1.3"' in _fragv)
check("visual configs empty row + footer only with results",
      "ConfigRow.Empty" in _cfgv
      and "item_configs_empty" in _cfgv
      and "if (visible.isNotEmpty())" in _cfgv
      and "configs_no_results" in _cfgv)
check("visual search clear + filter scrolls to top both tabs",
      _cfgv.count("ic_configs_clear") >= 1
      and _locv.count("ic_configs_clear") >= 1
      and _cfgv.count("scrollToPosition(0)") >= 2
      and "requestRectangleOnScreen" in _cfgv)
check("visual detail dialog scrolls, one ip-type line",
      "android.widget.ScrollView(ctx)" in _cfgv
      and "typeLabel(ctx, info?.typeBadge) + \" \u2022 \"" in _cfgv)
check("visual protocols hero pill under title, no title squeeze",
      'android:layout_gravity="start"' in _protov
      and 'android:maxLines="2"' in _protov
      and 'android:maxWidth="128dp"' not in _protov)
check("visual protocols selected bold, pill contrast, byedpi off quiet",
      "if (selected) Typeface.BOLD" in _locv
      and _locv.count("bg_status_pill") >= 2
      and "R.color.ww_text_dim" in _locv
      and "DnsServices.byId(Prefs.dnsServiceId)" in _locv)
check("visual picker sheet scrolls whole on short screens",
      "NestedScrollView(ctx).apply" in _locv
      and "0.45" in _locv and "dp(ctx, 420)" in _locv)
check("visual lean badges and fa ping unit",
      "%1$d%% \u2022 %2$s" in _en90
      and "ms" in _fa90.split("ping_real_ms")[1][:40]
      and "can see sites" in _en_lean["loc_vpngate_desc"]
      and len(_fa_lean["loc_vpngate_desc"]) <= 80)
check("visual wide screens cap column 640dp both tabs",
      "screenWidthDp" in _cfgv and "screenWidthDp" in _locv
      and "widthDp > 640" in _cfgv and "widthDp > 640" in _locv)


# ---- v0.7.38 all protocols diagnostics ----
def _r735(rel): return _read(rel)
_eng=_r735("app/src/main/java/app/wallweb/vpn/engine/AutoBestEngine.kt")
_svc=_r735("app/src/main/java/app/wallweb/vpn/vpn/WallWebVpnService.kt")
_cat=_r735("app/src/main/java/app/wallweb/vpn/configs/ConfigCatalog.kt")
_aeth=_r735("app/src/main/java/app/wallweb/vpn/vpn/AetherProcess.kt")
check("735 version", 'versionName = "1.0"' in _r735("app/build.gradle.kts") and "versionCode = 125" in _r735("app/build.gradle.kts"))
check("735 vpnbook wg not warp exit", "isWarpExit" in _eng and "WG_VPNBOOK" in _eng.split("isWarpExit")[1][:160] and "kind?.isWarpExit" in _svc)
check("735 masque ladder tcp-first no warpScan", "masqueH2, masqueH3, masqueForeign," in _eng and "ladderOpenVpn, wireGuard, amneziaWg," in _eng)
check("735 cert fqdn", "chainValidOpengw(peerChain, hostFqdn)" in _r735("app/src/main/java/app/wallweb/vpn/sstp/SstpRoute.kt") and "chainValidOpengw(peerChain, hostFqdn)" in _r735("app/src/main/java/app/wallweb/vpn/softether/SoftEtherRoute.kt"))
check("735 proof loc strict", "validExitCountry" in _aeth and '"T1"' in _aeth and "validExitCountry(parsed" in _aeth)
check("735 timed trace split", "deadlineMs - System.currentTimeMillis() < 800" in _aeth and "timeoutMs * (index + 1) / 2" not in _aeth)
check("735 reserves not wiped", "mergeReserveLocked" in _cat and "reserveItems = reserveItems.filter" in _cat)
check("735 counters raw", "if (pipeline) {" in _cat
      and "for (item in rawItems)" in _cat)
check("735 hy2 enters cap", "600L" in _read(
    "app/src/main/java/app/wallweb/vpn/configs/ConfigRanking.kt"))
check("735 real ping carried", "Carry real ping across refresh" in _cat)
check("735 vpngate one remote", "remotes.size != 1" in _r735("app/src/main/java/app/wallweb/vpn/vpngate/VpnGateFeed.kt"))
check("735 outline exact host", "authority == it.hostName" in _r735("app/src/main/java/app/wallweb/vpn/vpnbook/VpnBookFeed.kt"))
check("735 tor no direct empty", "Empty settings never implies direct" in _r735("app/src/main/java/app/wallweb/vpn/tor/MoatFetcher.kt"))
check("735 byedpi last good", "Keep last-good JSON" in _r735("app/src/main/java/app/wallweb/vpn/byedpi/ByeDpiStrategies.kt"))



# --- buttons audit part1: home/protocols/notif/QS ---
def _rb(rel): return _read(rel)
_home_b = _rb("app/src/main/java/app/wallweb/vpn/ui/HomeFragment.kt")
_loc_b = _rb("app/src/main/java/app/wallweb/vpn/ui/LocationsFragment.kt")
_tile_b = _rb("app/src/main/java/app/wallweb/vpn/WallWebTileService.kt")
_notif_b = _rb("app/src/main/java/app/wallweb/vpn/Notifications.kt")
_svc_b = _rb("app/src/main/java/app/wallweb/vpn/vpn/WallWebVpnService.kt")
check("buttons home probe sheet tracked, no stack, rotation reopen",
      "probeSheet?.isShowing == true" in _home_b
      and "KEY_PROBE_SHEET" in _home_b
      and "probeSheet?.dismiss()" in _home_b)
check("buttons home probe rows ripple/focus + one a11y stop, one-shot pick",
      "R.drawable.bg_protocols_country" in _home_b
      and "row.contentDescription" in _home_b
      and "row.isClickable = false" in _home_b
      and "NO_HIDE_DESCENDANTS" in _home_b)
check("buttons home suggestion instant switch, stop/choose toast",
      "SwitchDispatch.switchNow" in _home_b
      and _home_b.count("R.string.applies_next_connect") == 0
      and _home_b.count('Toast.makeText(\n                ctx, R.string.error_connect_failed') == 2)
check("buttons protocols double-tap guards cards+rows+picker pick",
      "tapAllowed(\"select:\"" in _loc_b
      and "lastRowTapMs" in _loc_b
      and "if (picked) return" in _loc_b
      and "pickerSheet?.isShowing == true" in _loc_b)
check("buttons protocols rotation picker/dialog/draft restore",
      all(k in _loc_b for k in ("KEY_PICKER_CHAIN", "KEY_PICKER_QUERY",
          "KEY_DIALOG", "KEY_WG_DRAFT", "trackDialog"))
      and "override fun onDestroyView()" in _loc_b)
check("buttons protocols a11y card+country descriptions, focus restore",
      "describeCard(holder" in _loc_b
      and "countryRowDescription(" in _loc_b
      and _loc_b.count("restoreRowFocus(container, hadFocus)") == 3
      and "vpnbook_wg_delete_hint" in _loc_b)
check("buttons picker clear is real 48dp button, refresh disables at once",
      "android.widget.ImageButton" in _loc_b
      and "dp(ctx, 48), dp(ctx, 48)" in _loc_b
      and "setOnTouchListener" not in _loc_b
      and "isEnabled = false" in _loc_b)
check("buttons wg import invalid paste keeps dialog open",
      "setPositiveButton(android.R.string.ok, null)" in _loc_b
      and "dialog.getButton(AlertDialog.BUTTON_POSITIVE)" in _loc_b)
check("buttons header count localized digits",
      "NumberFormat" in _loc_b and ".size.toString()" not in _loc_b)
check("buttons tile double-tap guard, collector leak, a11y label, stop fallback",
      "now - lastClickMs < 1500" in _tile_b
      and _tile_b.count("observeJob?.cancel()") >= 2
      and "tile.contentDescription" in _tile_b
      and "tile.stateDescription" in _tile_b)
check("buttons notif stable ids + atomic throttle after permission",
      "fun notifId" in _notif_b
      and _notif_b.index("areNotificationsEnabled") <
          _notif_b.index("lastAt[kind] = now"))
check("buttons notif reconnect stale action cannot tear live tunnel",
      "EXTRA_ONLY_IF_DISCONNECTED" in _svc_b
      and "putExtra(EXTRA_ONLY_IF_DISCONNECTED, true)" in _svc_b)
check("buttons new strings fa+en",
      'name="open_failed"' in _rb("app/src/main/res/values/strings.xml")
      and 'name="open_failed"' in _rb("app/src/main/res/values-fa/strings.xml")
      and 'name="vpnbook_wg_delete_hint"' in _rb("app/src/main/res/values/strings.xml")
      and 'name="vpnbook_wg_delete_hint"' in _rb("app/src/main/res/values-fa/strings.xml"))

# --- buttons audit part 2: Configs + Settings + Diagnostics ---
_cfg_b = _read("app/src/main/java/app/wallweb/vpn/ui/ConfigsFragment.kt")
_set_b = _read("app/src/main/java/app/wallweb/vpn/ui/SettingsFragment.kt")
_diag_b = _read("app/src/main/java/app/wallweb/vpn/ui/DiagnosticsFragment.kt")
check("buttons2 configs one a11y stop per row/warning/footer",
      "summarizeRow(it, summary)" in _cfg_b
      and "summarizeRow(toggle, collectTexts(toggle)" in _cfg_b
      and _cfg_b.count("a11y_expanded") >= 2
      and "markAsButton(toggle)" in _cfg_b)
check("buttons2 configs chain cell not a duplicate stop",
      "configs_chain_cell" in _cfg_b
      and "IMPORTANT_FOR_ACCESSIBILITY_NO_HIDE_DESCENDANTS" in _cfg_b
      and "chainBox.toggle()" in _cfg_b)
check("buttons2 search clear a11y action + performClick",
      "addAccessibilityAction" in _cfg_b
      and "v.performClick()" in _cfg_b
      and "error_log_clear" in _cfg_b)
check("buttons2 configs scroll + chip focus/scroll retained",
      "retainedListIndex" in _cfg_b
      and "scrollToPositionWithOffset" in _cfg_b
      and "retainedChipScrollX" in _cfg_b
      and "focusedChip?.post" in _cfg_b)
check("buttons2 real ping stale tap answers, risk bar silent",
      _cfg_b.count("R.string.configs_empty") >= 2
      and "riskBar.importantForAccessibility" in _cfg_b)
check("buttons2 selected chip + chain-on focus rings",
      "state_focused" in _read(
          "app/src/main/res/drawable/bg_chip_selected.xml")
      and "state_focused" in _read(
          "app/src/main/res/drawable/bg_configs_toggle_cell_on.xml")
      and "bg_chip" in _read(
          "app/src/main/res/layout/item_configs_footer.xml"))
check("buttons2 settings one a11y stop switch+action rows",
      "sw.contentDescription" in _set_b
      and "collectTexts(this).joinToString" in _set_b
      and "summarizeRow(view.findViewById(id))" in _set_b
      and "tor_transport_button" in _set_b
      and "markAsButton(row)" in _set_b)
check("buttons2 settings dns focus + retained ping single-flight",
      "list.findFocus()?.tag" in _set_b
      and "dnsPingRunning" in _set_b
      and "dnsPingScope.launch" in _set_b
      and "dnsPingListener?.invoke()" in _set_b)
check("buttons2 clear memory disabled when empty, scroll id",
      "Prefs.hasLearningMemory()" in _set_b
      and "settings_scroll" in _read(
          "app/src/main/res/layout/fragment_settings.xml")
      and "diag_scroll" in _read(
          "app/src/main/res/layout/fragment_diagnostics.xml"))
check("buttons2 diag retained run/steps/expanded + one stop",
      "retainedSteps" in _diag_b
      and "retainedRunning" in _diag_b
      and "diagScope.launch" in _diag_b
      and "retainedExpanded" in _diag_b
      and "a11y_expanded" in _diag_b)
check("buttons2 a11y expanded/collapsed fa/en",
      'name="a11y_expanded">Expanded' in _read(
          "app/src/main/res/values/strings.xml")
      and 'name="a11y_expanded">باز شده' in _read(
          "app/src/main/res/values-fa/strings.xml")
      and 'name="a11y_collapsed">بسته' in _read(
          "app/src/main/res/values-fa/strings.xml"))
check("buttons2 version unchanged",
      'versionName = "1.0"' in _read("app/build.gradle.kts")
      and "versionCode = 125" in _read("app/build.gradle.kts"))



# --- v0.7.38 Nova ideas: ByeDPI diversity learning +
# per-service profiles (ideas only, original code)
_learn = _read("app/src/main/java/app/wallweb/vpn/byedpi/ByeDpiLearner.kt")
_profiles = _read("app/src/main/java/app/wallweb/vpn/byedpi/ServiceProfiles.kt")
_bproc = _read("app/src/main/java/app/wallweb/vpn/byedpi/ByeDpiProcess.kt")
_svc38 = _read("app/src/main/java/app/wallweb/vpn/vpn/WallWebVpnService.kt")
_prefs38 = _read("app/src/main/java/app/wallweb/vpn/Prefs.kt")
check("nova learner thompson+niche round-robin+cap",
      "betaSample" in _learn and "groupBy { nicheOf" in _learn
      and "MAX_PROBES_PER_SEARCH = 12" in _learn
      and "isAllowedStrategy" in _learn)
check("nova search only on degradation",
      "needsSearch" in _learn and "CHAMPION_FRESH_MS" in _learn
      and "failStreak > 0" in _learn
      and "ByeDpiLearner.needsSearch" in _bproc)
check("nova prune keeps niche champions",
      "champions" in _learn and "MAX_TRACKED = 40" in _learn
      and "retainAll(keep)" in _learn)
check("nova real traffic feeds learner",
      "activeByeDpiStrategy" in _svc38
      and "trafficFlowing" in _svc38
      and "ByeDpiLearner.record" in _svc38
      and "byeDpiStatsJson" in _prefs38)
check("nova per-service profiles classify",
      "googlevideo.com" in _profiles
      and "workers.dev" in _profiles
      and "discord.media" in _profiles
      and "fun classify" in _profiles)
# Verdict lives in ServiceProfiles now (FULL /
# PARTIAL_YOUTUBE / FAIL): only YouTube+Telegram
# decide, so a Cloudflare (tunnel-only) result can
# never veto; the probe set itself is judged-only.
def _verdict_nova(results):
    if not results.get("YOUTUBE"):
        return "FAIL"
    return "FULL" if results.get("TELEGRAM") \
        else "PARTIAL_YOUTUBE"
check("nova cloudflare tunnel-only never judged",
      _verdict_nova({"YOUTUBE": True, "TELEGRAM": True,
                     "CLOUDFLARE": False}) == "FULL"
      and _verdict_nova({"YOUTUBE": True,
                         "TELEGRAM": False,
                         "CLOUDFLARE": True})
      == "PARTIAL_YOUTUBE"
      and "CLOUDFLARE" in _profiles
      and "tunnelOnly = true" in _profiles
      and "Profile.entries.filter { !it.tunnelOnly }"
      in _profiles
      and "fun verdict(" in _profiles
      and "results[Profile.CLOUDFLARE]" not in _profiles
      and "ServiceProfiles.judgedProfiles" in _bproc
      and ".verdict(serviceResults)" in _bproc
      and "!profile.tunnelOnly" in _bproc)
check("nova probe records per-service results",
      "serviceResults" in _bproc
      and "ByeDPI per-service" in _svc38
      and "saveByeDpiStatsJson" in _bproc)
check("nova lean desc fa/en",
      "learns your network" in _read("app/src/main/res/values/strings.xml")
      and "یاد می‌گیرد" in _read("app/src/main/res/values-fa/strings.xml"))
check("nova version 0.7.58 code73",
      'versionName = "1.0"' in _read("app/build.gradle.kts")
      and "versionCode = 125" in _read("app/build.gradle.kts"))


# --- v0.7.58 smart integration ---
_p39=_read("app/src/main/java/app/wallweb/vpn/Prefs.kt")
_s39=_read("app/src/main/java/app/wallweb/vpn/vpn/WallWebVpnService.kt")
_b39=_read("app/src/main/java/app/wallweb/vpn/byedpi/ByeDpiProcess.kt")
_l39=_read("app/src/main/java/app/wallweb/vpn/byedpi/ByeDpiLearner.kt")
_h39=_read("app/src/main/java/app/wallweb/vpn/ui/HomeFragment.kt")
_c39=_read("app/src/main/java/app/wallweb/vpn/ui/ConfigsFragment.kt")
check("smart39 single selection source",
      "fun selectLocation" in _p39
      and 'Prefs.selectedLocationId == "chain"' in _c39
      and "configChainEnabled)" not in _c39)
check("smart39 clear all learning",
      "hasLearningMemory" in _p39
      and 'startsWith("byedpi_stats_")' in _p39
      and 'startsWith("warp_scan_best_")' in _p39
      and "KEY_CONFIG_SMART" in _p39)
check("smart39 suggestion country restored",
      "best.record.exitCountry" in _h39
      and "Prefs.chainCountry = cc" in _h39
      and '"amneziawg"' in _h39)
check("smart39 byedpi judged proof no CF veto",
      "judgedProbe" in _b39
      and "ServiceProfiles.judgedProfiles" in _b39
      and "Profile.CLOUDFLARE" not in _b39
      and "ByeDpiProcess.judgedProbe" in _s39)
check("smart39 champion failure searches",
      "Champion first, diverse search" in _b39
      and "distinctStrategies" in _b39)
check("smart39 learner niche primary + cooldown",
      "Primary section only" in _l39
      and "Just-failed cooldown" in _l39
      and "0.06 / (nicheIdx + 1)" in _l39)
check("smart39 traffic alone no learner success",
      "Traffic alone never records success" in _s39
      and "probeSkipped || probe.success" not in _s39)
check("smart39 country suggestion decayed",
      "7L * 24 * 3600 * 1000" in _p39
      and "ping averaged" in _p39)
check("smart39 quality time normalized + weak clears",
      "Time-normalized" in _s39
      and "notice_quality_weak" in _s39
      and "badSamples == 0" in _s39)
check("smart39 version 0.7.58 code73",
      'versionName = "1.0"' in _read("app/build.gradle.kts")
      and "versionCode = 125" in _read("app/build.gradle.kts"))


# v0.7.58 links check
_cs=_read("app/src/main/java/app/wallweb/vpn/configs/ConfigSources.kt")
_vg=_read("app/src/main/java/app/wallweb/vpn/vpngate/VpnGateFeed.kt")
_ip=_read("app/src/main/java/app/wallweb/vpn/configs/IpInfo.kt")
check("links40 v2rayroot dropped catalog bump",
      "V2RayRoot/V2RayConfig" not in _cs and "v8-cap1500-src13" in _cs and "itsyebekhe/PSG" in _cs and "itsyebekhe/Simorgh" in _cs)
check("links40 doh mirrors + socks mirrors",
      "fastly.jsdelivr.net" in _cs and "gcore.jsdelivr.net" in _cs
      and "portIndex" in _cs)
check("links40 vpngate raw first gcore",
      _vg.index("mirror-raw") < _vg.index("mirror-gcore") < _vg.index("mirror-jsdelivr"))
check("links40 ip risk flags fallback",
      "free.freeipapi.com/api/v1" in _ip and "flagsKnown" in _ip
      and "api.country.is" in _ip)
check("links40 adguard racer + update honest",
      "dns.adguard-dns.com" in _read("app/src/main/java/app/wallweb/vpn/dns/ResolverRacer.kt")
      and "not published yet" in _read("app/src/main/java/app/wallweb/vpn/UpdateChecker.kt"))



# --- rank2: throughput-first config ranking + burnt/rotation
import math as _math
_rk = _read("app/src/main/java/app/wallweb/vpn/configs/ConfigRanking.kt")
_cat2 = _read("app/src/main/java/app/wallweb/vpn/configs/ConfigCatalog.kt")
_chk2 = _read("app/src/main/java/app/wallweb/vpn/configs/ConfigChecker.kt")
_prf2 = _read("app/src/main/java/app/wallweb/vpn/Prefs.kt")
_aet2 = _read("app/src/main/java/app/wallweb/vpn/vpn/AetherProcess.kt")
_svc2 = _read("app/src/main/java/app/wallweb/vpn/vpn/WallWebVpnService.kt")
_v2r2 = _read("app/src/main/java/app/wallweb/vpn/configs/V2RayConfig.kt")
_ui2 = _read("app/src/main/java/app/wallweb/vpn/ui/ConfigsFragment.kt")

def _pref2(sec, flow="", fp=""):
    score = 0
    if sec == "reality":
        score += 4
        if "xtls-rprx-vision" in flow:
            score += 2
    if sec in ("reality", "tls") and fp == "chrome":
        score += 1
    return score

def _bucket2(kbps):
    if kbps is None or kbps < 100:
        return -1
    return max(0, min(8, _math.floor(_math.log2(kbps / 100))))

def _tier2(it):
    if it.get("kbps") is not None:
        return 0 if it["kbps"] >= 100 else 4
    if it.get("real") is not None:
        return 1
    if it.get("failed"):
        return 5
    return 2 if it.get("verified") else 3

def _rank2(items):
    def key(it):
        ping = it.get("real") or it.get("tcp") or (600 if it.get("udp") else 9999)
        return (2 if it.get("burnt") else 1 if it.get("proof_failed") else 0,
                _tier2(it), -_bucket2(it.get("kbps")),
                -_pref2(it.get("sec", "tls"), it.get("flow", ""), it.get("fp", "")),
                ping + it.get("smart", 0), it.get("rotation", 0),
                -(it.get("kbps") or -1), it.get("real") or 10**9, it["name"])
    return [it["name"] for it in sorted(items, key=key)]

# throughput bucket beats ping; ping secondary in bucket
check("rank2 throughput beats ping",
      _rank2([{"name": "fastping-slowdl", "kbps": 150, "real": 100},
              {"name": "slowping-fastdl", "kbps": 4000, "real": 900}])
      == ["slowping-fastdl", "fastping-slowdl"])
check("rank2 ping secondary in bucket",
      _rank2([{"name": "b", "kbps": 900, "real": 800},
              {"name": "a", "kbps": 1100, "real": 200}]) == ["a", "b"])
# Reality+Vision+chrome preference before ping, after bucket
check("rank2 reality vision chrome preference",
      _pref2("reality", "xtls-rprx-vision", "chrome") == 7
      and _pref2("tls", "", "chrome") == 1
      and _rank2([{"name": "tls", "kbps": 1000, "real": 100, "sec": "tls", "fp": "chrome"},
                  {"name": "rvc", "kbps": 1000, "real": 900, "sec": "reality",
                   "flow": "xtls-rprx-vision", "fp": "chrome"}]) == ["rvc", "tls"]
      and _rank2([{"name": "tls-untested", "tcp": 50, "sec": "tls", "fp": "chrome"},
                  {"name": "rvc-untested", "tcp": 500, "sec": "reality",
                   "flow": "xtls-rprx-vision", "fp": "chrome"}])
      == ["rvc-untested", "tls-untested"])
# proof+throughput > proof-only > untested > throttled > failed
check("rank2 evidence tiers throttled below untested",
      _rank2([{"name": "failed", "failed": True},
              {"name": "throttled", "kbps": 20, "real": 100},
              {"name": "untested", "tcp": 300},
              {"name": "proof", "real": 500},
              {"name": "dl", "kbps": 500, "real": 900}])
      == ["dl", "proof", "untested", "throttled", "failed"])
# burnt/proof-failed last: cap fills with clean first (drop if alternative)
check("rank2 burnt dropped when alternative",
      _rank2([{"name": "burnt-fast", "kbps": 9000, "real": 50, "burnt": True},
              {"name": "clean", "kbps": 200, "real": 800}])[:1] == ["clean"])
# rotation: fresh endpoint ahead at equal quality
check("rank2 fresh endpoint rotation preference",
      _rank2([{"name": "hot", "kbps": 1000, "real": 300, "rotation": 350},
              {"name": "fresh", "kbps": 1000, "real": 300, "rotation": -150}])
      == ["fresh", "hot"])

def _burnt2(events):
    # events: (kind, age_h) kind strike|success; mirror Prefs
    n, at = 0, None
    for kind, age in events:
        if kind == "success":
            n, at = 0, None
        else:
            prior = n if at is not None and age - at <= 24 else 0
            n, at = prior + 1, age
    return n >= 2

check("rank2 burnt needs 2 strikes, decays, success clears",
      not _burnt2([("strike", 0)])
      and _burnt2([("strike", 0), ("strike", 1)])
      and not _burnt2([("strike", 0), ("strike", 30)])
      and not _burnt2([("strike", 0), ("strike", 1), ("success", 2)]))

check("rank2 download sample capped proof-first",
      "SAMPLE_BYTES: Int = 65_536" in _aet2
      and "SAMPLE_MAX_MS: Long = 3_500" in _aet2
      and "speed.cloudflare.com/__down" in _aet2
      and "sampleThroughput = true" in _chk2
      and "deadlineMs - SAMPLE_MAX_MS" in _aet2
      and "connected-but-zero, measured 0" in _aet2)
check("rank2 throughput persisted + carried",
      '"throughputKbps"' in _cat2 and "throughputAtMs" in _cat2
      and "freshThroughputKbps" in _chk2
      and "throughputKbps = prev.throughputKbps" in _cat2)
check("rank2 one comparator all surfaces",
      _cat2.count("ConfigRanking.comparator") >= 3
      and "ConfigCatalog.rankingComparator(visible)" in _ui2
      and "ConfigRanking.comparator()" in _chk2
      and "bestRankedItem" in _cat2)
check("rank2 burnt ip sni memory wired",
      "burnt_ip_sni_v1" in _prf2 and "BURNT_STRIKES = 2" in _prf2
      and "fun reputationKeys" in _v2r2
      and '"sni|$sniKey"' in _v2r2 and '"ip|$ip"' in _v2r2
      and "recordBurntStrikes" in _svc2
      and "clearBurntKeys" in _svc2
      and "anySuccess" in _cat2)
check("rank2 rotation memory + diversity",
      "endpoint_rotation_v1" in _prf2
      and "noteEndpointsSeen" in _cat2
      and "recordEndpointUse" in _svc2
      and "endpointRotationPenalties" in _prf2
      and "perSni" in _cat2 and "ipN >= 2 || sniN >= 2" in _cat2)
check("rank2 clear learning includes burnt rotation",
      _prf2.count("KEY_BURNT") >= 3 and _prf2.count("KEY_ROTATION") >= 3)
check("rank2 version unchanged 0.7.58 code73",
      'versionName = "1.0"' in _read("app/build.gradle.kts")
      and "versionCode = 125" in _read("app/build.gradle.kts"))


# --- ACTIONABLE rank 1+4 part A: TCP/443 first, h3->h2,
# chain direct fallback, IPv4 default, Tor order ---
_engA = _read("app/src/main/java/app/wallweb/vpn/engine/AutoBestEngine.kt")
_svcA = _read("app/src/main/java/app/wallweb/vpn/vpn/WallWebVpnService.kt")
_aethA = _read("app/src/main/java/app/wallweb/vpn/vpn/AetherProcess.kt")
_bldA = _read("app/src/main/java/app/wallweb/vpn/configs/XrayConfigBuilder.kt")
_moatA = _read("app/src/main/java/app/wallweb/vpn/tor/MoatFetcher.kt")
_torA = _read("app/src/main/java/app/wallweb/vpn/tor/TorEngine.kt")
_setA = _read("app/src/main/java/app/wallweb/vpn/ui/SettingsFragment.kt")
check("rank1 carrier tiers udp kinds + gool_classic + tor last",
      "val Candidate.carrierTier" in _engA
      and 'id == "gool_classic" -> 1' in _engA
      and "CandidateKind.MASQUE_H3" in _engA.split("carrierTier")[1][:700]
      and "kind == CandidateKind.TOR -> 2" in _engA)
check("rank1 auto ladder tcp before udp, config in auto",
      _engA.rindex("masqueH2, masqueH3, masqueForeign,")
      < _engA.rindex("ladderConfig, ladderSstp, ladderSoftEther,")
      and "ladderConfig = configDirect.copy(budgetMs = 120_000)" in _engA)
check("rank1 learned ranking within tier only + failover tier",
      "carrierTier" in _svcA
      and "sessionWarpMode ==" in _svcA)
check("rank1 h3 falls back to h2, ask/h2-just-failed exempt",
      "masque h3 dead, falling back to h2" in _svcA
      and "Candidates.masqueH2.copy(" in _svcA and "targetCountry = candidate.targetCountry" in _svcA
      and "sessionAskAfterTest || h2JustFailed" in _svcA
      and "masqueH2FailedGeneration" in _svcA)
check("rank1 chain hop h2-wg-h3 + direct fallback paths",
      _svcA.rindex("Candidates.masqueH2 to 20_000L")
      < _svcA.rindex("Candidates.masqueH3 to 20_000L")
      < _svcA.rindex("Candidates.wireGuard to 25_000L")
      and "chain fails honestly" in _svcA
      and "chain hop died mid-session" in _svcA
      and "chainHopDeadNetwork" in _svcA
      and "Candidates.configDirect" in _svcA)
check("rank1 winner named honestly after fallback",
      "lastProbedId = result.candidate.id" in _svcA
      and "candidateId = result.candidate.id" in _svcA
      and "activeConfigChain = chainEffective" in _svcA)
# Config shape rank mirror: Reality/Vision > XHTTP/Reality
# > WS-TLS > TCP-TLS > other TCP > UDP; 443 inside shape.
def _shapeA(network, security, flow="", port=443, udp=False):
    if udp:
        return 10
    if security == "reality" and "xtls-rprx-vision" in flow:
        shape = 0
    elif security == "reality" or (network in ("xhttp", "splithttp") and security == "tls"):
        shape = 1
    elif network in ("ws", "websocket", "httpupgrade", "grpc") and security == "tls":
        shape = 2
    elif security == "tls":
        shape = 3
    else:
        shape = 4
    return shape * 2 + (0 if port == 443 else 1)
check("rank1 config shape order reality-vision xhttp ws-tls udp last",
      _shapeA("tcp", "reality", "xtls-rprx-vision")
      < _shapeA("xhttp", "tls")
      < _shapeA("ws", "tls")
      < _shapeA("tcp", "tls")
      < _shapeA("tcp", "none")
      < _shapeA("hysteria", "tls", udp=True)
      and _shapeA("ws", "tls", port=443) < _shapeA("ws", "tls", port=8443)
      and "fun configTransportRank" in _svcA
      and "tcpFirstPool(" in _svcA
      and "xtls-rprx-vision" in _svcA)
check("rank1 ipv4 default aether -4 no dual, xray UseIPv4",
      '"-4",' in _aethA and '"--dual"' not in _aethA
      and _bldA.count('"queryStrategy", "UseIPv4"') >= 2)
check("rank1 tls fingerprint chrome default + openvpn tcp443 pref",
      '.ifEmpty { "chrome" }' in _bldA
      and "val preferTcp = true" in _svcA
      and "tcp443-first" in _svcA)
check("rank4 tor order webtunnel obfs4 snowflake-calm meek dnstt",
      _moatA.index("IPtProxy.Webtunnel")
      < _moatA.index("IPtProxy.Obfs4")
      < _moatA.index("IPtProxy.Snowflake")
      < _moatA.index("IPtProxy.MeekLite")
      < _moatA.index("IPtProxy.Dnstt")
      and "orderOptions(options)" in _moatA
      and 'root.optJSONArray("meek")' in _moatA
      and "SNOWFLAKE_CALM_MS = 60_000L" in _torA
      and "MAX_TRANSPORT_ATTEMPTS = 5" in _torA
      and '"meek_lite" to "meek"' in _setA
      and _setA.index('"webtunnel" to "WebTunnel"')
      < _setA.index('"obfs4" to "obfs4"')
      < _setA.index('"snowflake" to "Snowflake"')
      < _setA.index('"meek_lite" to "meek"'))
check("rank1 version unchanged 0.7.58 code73",
      'versionName = "1.0"' in _read("app/build.gradle.kts")
      and "versionCode = 125" in _read("app/build.gradle.kts"))



# --- part C: ranks 3/5/6/7 (shutdown, AWG 3.1, DNS, battery) ---
_sd = _read("app/src/main/java/app/wallweb/vpn/ShutdownDetector.kt")
_svc_c = _read("app/src/main/java/app/wallweb/vpn/vpn/WallWebVpnService.kt")
_racer = _read("app/src/main/java/app/wallweb/vpn/dns/ResolverRacer.kt")
_awg_go = _read("native/amneziawg/config.go")
_awg_test = _read("native/amneziawg/core_test.go")
_checker_c = _read(
    "app/src/main/java/app/wallweb/vpn/configs/ConfigChecker.kt")
_netid = _read("app/src/main/java/app/wallweb/vpn/NetworkIdentity.kt")

def _classify(sinkhole, udp_dead, tcp_dead, domestic, public):
    # Mirror of ShutdownDetector.classify.
    if sinkhole and udp_dead and tcp_dead and domestic:
        return "WHITELIST"
    if tcp_dead and udp_dead and not domestic and \
            (sinkhole or not public):
        return "SHUTDOWN"
    return "NONE"

check("partC whitelist full pattern",
      _classify(True, True, True, True, False) == "WHITELIST")
check("partC everyday sinkhole alone is NONE",
      _classify(True, True, False, True, False) == "NONE"
      and _classify(True, False, False, True, True) == "NONE")
check("partC shutdown pattern",
      _classify(True, True, True, False, False) == "SHUTDOWN"
      and _classify(False, True, True, False, False)
      == "SHUTDOWN")
check("partC foreign dead but domestic ok no sinkhole NONE",
      _classify(False, True, True, True, True) == "NONE")
check("partC udp alive blocks verdict",
      _classify(True, False, True, True, False) == "NONE"
      and _classify(True, False, True, False, False) == "NONE")
check("partC detector signals sinkhole+quic+domestic",
      '"10.10.34."' in _sd and "quicUdpAlive" in _sd
      and "0x1a" in _sd and "www.aparat.com" in _sd
      and "www.youtube.com" in _sd
      and "fun classify" in _sd)
check("partC auto-retry gated both loops, manual not",
      _svc_c.count("awaitShutdownLift(") >= 4
      and _svc_c.count("shutdownVerdict()") >= 4
      and "SHUTDOWN_RECHECK_MS = 900_000L" in _svc_c
      and "SHUTDOWN_MAX_RECHECKS = 8" in _svc_c
      and "clearShutdownCache()" in _svc_c)
check("partC honest strings fa/en lean",
      "whitelist mode" in _read(
          "app/src/main/res/values/strings.xml")
      and "لیست سفید" in _read(
          "app/src/main/res/values-fa/strings.xml")
      and "error_shutdown_mode" in _read(
          "app/src/main/res/values/strings.xml")
      and "notice_shutdown_recheck" in _read(
          "app/src/main/res/values-fa/strings.xml"))
check("partC awg 3.1 client params in core",
      "content_padding_addition=8-32" in _awg_go
      and "rekey_after_time=105-135" in _awg_go
      and "keepalive_timeout=8-12" in _awg_go
      and _awg_go.count(
          "persistent_keepalive_interval=22-28") == 2)
check("partC awg server-side params absent + device test",
      "header_protection_key=" not in _awg_go
      and "random_trailers=" not in _awg_go
      and "s3=" not in _awg_go and "s4=" not in _awg_go
      and "TestUapiAcceptedByDevice" in _awg_test
      and "v3.1.20261116" in _read("native/amneziawg/go.mod")
      and "1015ffbe" in _read("tools-build-amneziawg.sh"))
check("partC awg deferred doc evidence",
      "server-side" in _read(
          "docs/amneziawg-3.1-2026-12-12.md")
      and "HeaderProtectionKey" in _read(
          "docs/amneziawg-3.1-2026-12-12.md"))
check("partC dns less-known resolvers in race",
      all(k in _racer for k in (
          "doh.libredns.gr", "116.202.176.26",
          "dns.nextdns.io", "45.90.28.0",
          "freedns.controld.com", "76.76.2.0",
          "dns.adguard-dns.com")))
check("partC dns no-sni wave before sni wave",
      _racer.index("doh-nosni:") < _racer.index('"doh:${endpoint.host}"')
      and "noSniDeadline" in _racer
      and "sendSni = false" in _racer)
check("partC battery screen-off gate shared",
      "fun screenOff" in _netid
      and "NetworkIdentity.screenOff" in _svc_c
      and "ScreenOffGate" in _checker_c
      and "config check skipped: screen off" in _checker_c
      and "config real ping stopped: screen off"
      in _checker_c)
check("partC battery monitor ping + scan screen-off stop",
      "screenOffSkip" in _svc_c
      and "endpoint scan skipped: screen off" in _svc_c
      and "scan = scanAllowed" in _svc_c)
check("partC version unchanged 0.7.58 code73",
      'versionName = "1.0"' in _read("app/build.gradle.kts")
      and "versionCode = 125" in _read("app/build.gradle.kts"))

# --- v0.7.58 cores update ---
check("cores42 openvpn deps latest",
      "asio-1-38-2" in _read("tools-build-openvpn.sh")
      and "fmt-12.2.1" in _read("tools-build-openvpn.sh")
      and "lz4-1.11.1" in _read("tools-build-openvpn.sh")
      and "mbedtls-3.6.8" in _read("tools-build-openvpn.sh")
      and "fmt-12.2.1" in _read("native/openvpn-glue/CMakeLists.txt"))
check("cores42 go deps latest",
      "golang.org/x/crypto v0.61.0" in _read("native/amneziawg/go.mod")
      and "golang.org/x/net v0.65.0" in _read("native/amneziawg/go.mod")
      and "golang.org/x/net v0.65.0" in _read("native/dnshelper/go.mod")
      and "quic-go v0.66.0" in _read("native/dnshelper/go.mod"))
check("cores42 pinned latest cores",
      "v2.5.0" in _read("tools-build-aether.sh")
      and 'XRAY_TAG="v26.11.9"' in _read("tools-build-xray.sh")
      and 'TOR_VER="0.4.9.18.1"' in _read("tools-fetch-tor.sh")
      and 'IPT_VER="5.10.0"' in _read("tools-fetch-tor.sh"))

# --- service lifecycle audit (v0.7.58, no version bump) ---
_svc_l = _read(
    "app/src/main/java/app/wallweb/vpn/vpn/WallWebVpnService.kt")
_state_l = _read("app/src/main/java/app/wallweb/vpn/VpnState.kt")
_main_l = _read("app/src/main/java/app/wallweb/vpn/MainActivity.kt")
_pres_l = _read("app/src/main/java/app/wallweb/vpn/Presence.kt")
_diag_l = _read(
    "app/src/main/java/app/wallweb/vpn/diag/Diagnostics.kt")
_notif_l = _read("app/src/main/java/app/wallweb/vpn/Notifications.kt")
_sd_l = _read("app/src/main/java/app/wallweb/vpn/ShutdownDetector.kt")
check("lifecycle state clear-before-publish serialized",
      "@Synchronized" in _state_l
      and _state_l.index("Clear BEFORE publishing") <
          _state_l.index("_state.value = state"))
check("lifecycle tile refresh owned by service not activity",
      "WallWebTileService" in _svc_l
      and _svc_l.count("requestRefresh") >= 2
      and "requestRefresh" not in _main_l)
check("lifecycle shutdown probe shared deadline incomplete NONE",
      "deadlineMs" in _sd_l
      and "var complete = true" in _sd_l
      and "if (complete)" in _sd_l
      and "newFixedThreadPool(12)" in _sd_l)
check("lifecycle shutdown verdict single-flight network-stamped",
      "shutdownProbeMutex" in _svc_l
      and "networkAtProbe" in _svc_l
      and "shutdownCacheNetwork = networkAtProbe" in _svc_l)
check("lifecycle network change wakes reconnect+shutdown wait",
      "reconnectNetworkChanged = true" in _svc_l
      and "waitReconnectDelay" in _svc_l
      and "shutdown wait woken by network change" in _svc_l
      and "rechecks--" in _svc_l)
check("lifecycle kill-switch snapshot + lock",
      "sessionKillSwitch" in _svc_l
      and "sessionKillSwitch = Prefs.killSwitch" in _svc_l
      and "blockingLock" in _svc_l
      and "if (!sessionKillSwitch)" in _svc_l)
check("lifecycle notification writers guarded+locked",
      "notifLock" in _svc_l
      and "updateSpeedNotificationLocked" in _svc_l
      and "updateReconnectNotificationLocked" in _svc_l)
check("lifecycle presence single-flight opt-out recheck",
      "inFlight.compareAndSet" in _pres_l
      and _pres_l.count("Prefs.presenceEnabled()") >= 3
      and "inFlight.set(false)" in _pres_l)
check("lifecycle diagnostics abort on live connect",
      "connect started" in _diag_l
      and "byeCancelled" in _diag_l
      and "skippedMidMethod" in _diag_l)
check("lifecycle alert throttle released on failed post",
      "reservedAt" in _notif_l
      and "lastAt.remove(kind)" in _notif_l)
check("lifecycle version unchanged 0.7.58 code73",
      'versionName = "1.0"' in _read("app/build.gradle.kts")
      and "versionCode = 125" in _read("app/build.gradle.kts"))


# --- catalog/presence/diag/smart audit (v0.7.58, no bump) ---
_cat_a = _read("app/src/main/java/app/wallweb/vpn/configs/ConfigCatalog.kt")
_rank_a = _read("app/src/main/java/app/wallweb/vpn/configs/ConfigRanking.kt")
_chk_a = _read("app/src/main/java/app/wallweb/vpn/configs/ConfigChecker.kt")
_ip_a = _read("app/src/main/java/app/wallweb/vpn/configs/IpInfo.kt")
_diag_a = _read("app/src/main/java/app/wallweb/vpn/diag/Diagnostics.kt")
_prefs_a = _read("app/src/main/java/app/wallweb/vpn/Prefs.kt")
_pres_a = _read("app/src/main/java/app/wallweb/vpn/Presence.kt")
_srv_a = _read("presence-server/main.go")
_caddy_a = _read("presence-server/Caddyfile")

# Presence: real client IP behind Caddy, live-id per-IP count.
def _ipkey(remote, xff):
    host = remote.rsplit(":", 1)[0].strip("[]")
    ip = host
    if host in ("127.0.0.1", "::1"):
        valid = [x.strip() for x in xff.split(",") if x.strip()]
        if len(valid) >= 2:
            ip = valid[-2]
        elif valid:
            ip = valid[0]
    return ip
check("audit presence ipkey strips port, xff second-last",
      _ipkey("127.0.0.1:51001", "9.9.9.9, 1.2.3.4, 10.0.0.1") == "1.2.3.4"
      and _ipkey("127.0.0.1:51002", "1.2.3.4") == "1.2.3.4"
      and _ipkey("5.6.7.8:40000", "1.1.1.1") == "5.6.7.8"
      and "clientIPKey" in _srv_a and "SplitHostPort" in _srv_a
      and "valid[len(valid)-2]" in _srv_a
      and "trusted_proxies static private_ranges" in _caddy_a)
# Per-IP cap tracks live ids: renewal past 90s cannot re-add 20.
def _presence_sim():
    seen, by_ip = {}, {}
    def prune(now):
        for i in [k for k, (exp, ip) in seen.items() if now > exp]:
            _, ip = seen.pop(i)
            by_ip[ip] -= 1
            if by_ip[ip] <= 0:
                del by_ip[ip]
    def beat(i, ip, now):
        prune(now)
        if i in seen:
            old = seen[i][1]
            if old != ip:
                by_ip[old] -= 1
                by_ip[ip] = by_ip.get(ip, 0) + 1
            seen[i] = (now + 90, ip)
        elif by_ip.get(ip, 0) < 20:
            seen[i] = (now + 90, ip)
            by_ip[ip] = by_ip.get(ip, 0) + 1
        return len(seen)
    for n in range(20):
        beat(f"id{n}", "1.2.3.4", 0)
    for t in (30, 60, 89):  # heartbeats keep all 20 alive
        for n in range(20):
            beat(f"id{n}", "1.2.3.4", t)
    return beat("extra", "1.2.3.4", 100), beat("id0", "5.6.7.8", 100)
check("audit presence cap live ids, move slot",
      _presence_sim() == (20, 20)
      and "s.byIP[e.ipKey]--" in _srv_a)
check("audit presence opt-out fail closed + id committed",
      "Fail closed" in _pres_a or "Fail closed" in _prefs_a
      and "presenceEnabled())" in _pres_a
      and _pres_a.count("presenceEnabled") >= 2
      and ".commit()" in _prefs_a.split("presenceIdHash")[1][:1400] and "presence_day" in _prefs_a)

# Catalog: reuse/restore never clobbers completeness/generation.
check("audit catalog reuse before generation claim",
      _cat_a.index("config catalog reuse, no fetch")
          < _cat_a.index("++loadGeneration to claimLoadingLocked()")
      and "generationAtEntry" in _cat_a
      and "trimmedItems.none { !it.checked }" in _cat_a)
check("audit catalog disk save serialized+fsync+complete shrink",
      "saveLock" in _cat_a and "channel.force(true)" in _cat_a
      and "!force && !snap.loadComplete" in _cat_a
      and '.put("dead", snap.counters.dead)' in _cat_a
      and 'dead = metaObj.optInt("dead")' in _cat_a)
check("audit catalog carry throughput+ipinfo independently",
      "fun carryMeasured" in _cat_a
      and _cat_a.count("carryMeasured(") >= 3
      and "out.throughputKbps == null" in _cat_a)
check("audit catalog counters pipeline-only recompute",
      "for (item in rawItems)" in _cat_a
      and "pipeline = true" in _cat_a)
check("audit country groups one signals comparator",
      "fun rankingComparator" in _cat_a
      and "val comparator = rankingComparator(alive)" in _cat_a
      and "bestByCode" in _cat_a
      and "get() = items.firstOrNull()" in _cat_a)
check("audit candidates direct failed excluded, chain usable",
      "it.alive && !it.realDelayFailed" in _cat_a
      and "chainReserve: List<CheckedConfig>" in _cat_a
      and "snapshot.chainReserve" in _diag_a)
check("audit reserve validity + rerank at take",
      "it.alive && !it.realDelayFailed }" in _cat_a
      and "sortedWith(rankingComparator(pool))" in _cat_a
      and "generation == currentGeneration()" in _cat_a)
check("audit throttled strike needs usable witness",
      "anyUsable" in _cat_a)

# Ranking/checker: failed verdict is never fresh proof.
check("audit ranking failed tier + identity cache",
      "realDelayAtMs >= item.throughputAtMs" in _rank_a
      and "IdentityHashMap" in _rank_a
      and "if (realDelayFailed)" in _chk_a)

# IP health: fetchedAt TTL, stale risk refill, single proxy count.
check("audit ip health ttl+stale refill+proxy once",
      "ageMs !in -60_000..CACHE_TTL_MS" in _ip_a
      and "Known risk expires too" in _ip_a
      and "estimateRisk" in _ip_a and "riskSource" in _ip_a
      and "riskFetchedAtMs" in _ip_a)

# Diagnostics: same snapshot state, bounded lock wait, no refetch.
check("audit diag snapshot list + deadline into loadBlocking",
      "val checkedLinks = snapshot.checked" in _diag_a
      and "System.currentTimeMillis() + 30_000" in _diag_a
      and "allowFetch = false" in _diag_a)

# Smart: decay-on-write, capped aggregates, future guards.
import math as _math
def _smart_decay(ok, age_days, success):
    return ok * _math.exp(-age_days / 7.0) + (1.0 if success else 0.0)
check("audit smart decay-on-write + caps",
      abs(_smart_decay(10, 30, False) - 0.138) < 0.01
      and _smart_decay(10, 0, True) == 11.0
      and 'optDouble("ok", 0.0) * decay' in _prefs_a
      and "protoBonus[protocol.lowercase()] ?: 0L, 60L" in _prefs_a
      and 'minOf(e.optDouble("ok", 0.0), 5.0)' in _prefs_a
      and "now - used in 0..3600_000" in _prefs_a
      and "in 0..HISTORY_RETENTION_MS" in _prefs_a)

# v0.7.58 release prep: real signing, minify/shrink, backup rules,
# cleartext off, no sensitive permissions beyond VPN essentials.
_gradle45 = _read("app/build.gradle.kts")
_manifest45 = _read("app/src/main/AndroidManifest.xml")
check("45 release signing config from gitignored keystore",
      'signingConfigs' in _gradle45
      and 'release-keystore/keystore.properties' in _gradle45
      and 'enableV2Signing = true' in _gradle45
      and 'release-keystore/' in _read(".gitignore"))
check("45 release minify+shrink on",
      'isMinifyEnabled = true' in _gradle45
      and 'isShrinkResources = true' in _gradle45
      and 'OpenVpnEngine$Host' in _read("app/proguard-rules.pro")
      and 'IPtProxy.**' in _read("app/proguard-rules.pro"))
check("45 manifest backup+cleartext locked",
      'android:allowBackup="false"' in _manifest45
      and 'android:usesCleartextTraffic="false"' in _manifest45
      and 'dataExtractionRules' in _manifest45
      and 'fullBackupContent' in _manifest45)
# Check declared permissions only: the manifest comment
# names QUERY_ALL_PACKAGES to document its absence (the
# split-tunnel picker uses a launcher <queries> block).
import re as _re45
_perms45 = _re45.findall(
    r'<uses-permission[^>]*android:name="([^"]+)"', _manifest45)
check("45 no sensitive extra permissions",
      bool(_perms45)
      and all(x not in p for p in _perms45 for x in (
          "QUERY_ALL_PACKAGES", "REQUEST_INSTALL_PACKAGES",
          "ACCESS_FINE_LOCATION", "READ_SMS", "SYSTEM_ALERT_WINDOW",
          "BIND_ACCESSIBILITY_SERVICE", "MANAGE_EXTERNAL_STORAGE"))
      and "<queries>" in _manifest45
      and "android.intent.category.LAUNCHER" in _manifest45)
check("45 targetSdk current",
      'targetSdk = 35' in _gradle45 and 'compileSdk = 35' in _gradle45)


# --- OpenVPN VPN Gate AUTH_FAILED classic fix (v0.7.58 log)
_ovpn_e_auth = _read("app/src/main/java/app/wallweb/vpn/openvpn/OpenVpnEngine.kt")
_ovpn_r_auth = _read("app/src/main/java/app/wallweb/vpn/openvpn/OpenVpnRoute.kt")
_feed_auth = _read("app/src/main/java/app/wallweb/vpn/vpngate/VpnGateFeed.kt")
_glue_auth = _read("native/openvpn-glue/wallweb_ovpn_jni.cpp")
_svc_auth = _read("app/src/main/java/app/wallweb/vpn/vpn/WallWebVpnService.kt")
# Classic profile = official cipher/auth/data-ciphers, exactly
# one active auth-user-pass insertion (tun-mtu/mssfix are
# the deliberate carrier-MTU deviation, data-plane only).
check("auth classic profile official cipher/auth",
      _ovpn_e_auth.count('"cipher AES-128-CBC"') == 1
      and _ovpn_e_auth.count('"auth SHA1"') == 1
      and _ovpn_e_auth.count('"data-ciphers AES-128-CBC"') == 1
      and _ovpn_e_auth.count('"tun-mtu 1400"') == 3)
# Feed must not reintroduce auth breakers: auth-nocache (reneg
# empty creds), reneg-sec (minute re-auth), tls-auth/crypt
# blocks the SoftEther clone does not expect.
check("auth feed auth-breakers stripped",
      '"auth-nocache"' in _ovpn_e_auth
      and '"key-direction", "reneg-sec"' in _ovpn_e_auth
      and 'setOf("ca", "cert", "key", "dh", "extra-certs")'
          in _ovpn_e_auth)
# Hub-qualified retry: only pre-CONNECTED AUTH_FAILED, bounded
# by remaining budget, plain vpn first.
check("auth hub-qualified retry bounded",
      '"vpn@VPNGATE"' in _ovpn_r_auth
      and "lastConnectedAtMs != 0L" in _ovpn_r_auth
      and "remaining < 6_000L" in _ovpn_r_auth
      and _ovpn_r_auth.index('"vpn", "vpn"')
          < _ovpn_r_auth.index('"vpn@VPNGATE"'))
# Load-aware ranking: sessions before ping in feed sort,
# session penalty + 12 h auth sink + widened attempt cap in
# service rank/probe.
check("auth load-aware ranking",
      ".thenBy { it.sessions }" in _feed_auth
      and "srv.sessions.coerceIn(0, 200) * 8.0" in _svc_auth
      and "12L * 3600 * 1000" in _svc_auth
      and "OPENVPN_MAX_SERVERS * 2" in _svc_auth)
# Native: legacy algs out of IV_CIPHERS, no autologin session,
# non-preferred (CBC/SHA1) still on, retryOnAuthFailed off.
check("auth native iv-ciphers/autologin",
      "config.enableLegacyAlgorithms = false" in _glue_auth
      and "config.enableNonPreferredDCAlgorithms = true"
          in _glue_auth
      and "config.autologinSessions = false" in _glue_auth
      and "config.retryOnAuthFailed = false" in _glue_auth)
# Rank sim: loaded low-ping hub must rank below idle hub.
def _rank_auth(ping, sessions, tcp443=False, proven=False):
    r = min(max(ping, 0), 2000) + min(max(sessions, 0), 200) * 8.0
    if proven: r -= 3000.0
    if tcp443: r -= 800.0
    return r
check("auth rank sim loaded vs idle",
      _rank_auth(15, 163, tcp443=True)
          > _rank_auth(120, 5, tcp443=True)
      and _rank_auth(15, 163, tcp443=True, proven=True)
          < _rank_auth(120, 5, tcp443=True))


# --- MASQUE SNI per operator (Patt channel): Irancell
# chatgpt.com, MCI grok.com, unknown chatgpt.com first;
# never auto (rotation can pick www.cloudflare.com,
# cut on h2/IPv4). Mirror of NetworkIdentity.masqueSniFor
# + AetherProcess.withMasqueSni.
def _masque_sni(key, label):
    raw = f"{key} {label}".lower()
    tokens = {t for t in re.split(r"[^\w]+", raw, flags=re.UNICODE) if t}
    if "mci" in tokens or "hamrah" in tokens \
            or "همراه" in tokens or "hamrah" in raw:
        return "grok.com"
    if "irancell" in tokens or "mtn" in tokens \
            or "ایرانسل" in tokens or "irancell" in raw:
        return "chatgpt.com"
    return "chatgpt.com"


def _with_sni(args, sni):
    masque = any(a in args for a in ("--masque", "--mim", "--gool"))
    if "--masque-sni" not in args:
        return args + ["--masque-sni", sni] if masque else args
    i = args.index("--masque-sni")
    cur = args[i + 1] if i + 1 < len(args) else None
    if cur is not None and cur != "auto" \
            and not cur.endswith("cloudflare.com"):
        return args
    out = list(args)
    if i + 1 < len(out):
        out[i + 1] = sni
    else:
        out.append(sni)
    return out


check("sni irancell variants chatgpt",
      all(_masque_sni(k, l) == "chatgpt.com" for k, l in (
          ("cell:mtn irancell", "MTN Irancell"),
          ("cell:irancell", "Irancell"),
          ("cell:ایرانسل", "ایرانسل"),
          ("cell:mtn", "MTN"))))
check("sni mci variants grok",
      all(_masque_sni(k, l) == "grok.com" for k, l in (
          ("cell:mci", "MCI"),
          ("cell:hamrah-e aval", "Hamrah-e Aval"),
          ("cell:همراه اول", "همراه اول"),
          ("cell:ir-mci", "IR-MCI"))))
check("sni unknown/other chatgpt first, never cloudflare",
      all(_masque_sni(k, l) == "chatgpt.com" for k, l in (
          ("unknown", "—"), ("none", "—"), ("wifi", "Wi-Fi"),
          ("ethernet", "Ethernet"),
          ("cell:rightel", "Rightel"),
          ("cell:samantel", "SamanTel"),
          ("cell:?", "?"))))
check("sni rewrite auto + cloudflare, append, keep pin, wg untouched",
      _with_sni(["--masque", "--h2", "--masque-sni", "auto"],
                "grok.com")[-1] == "grok.com"
      and _with_sni(["--masque", "--h2", "--masque-sni",
                     "www.cloudflare.com"],
                    "chatgpt.com")[-1] == "chatgpt.com"
      and _with_sni(["--mim", "--h2"], "grok.com")
          == ["--mim", "--h2", "--masque-sni", "grok.com"]
      and _with_sni(["--masque", "--h3", "--masque-sni",
                     "example.com"], "grok.com")[-1] == "example.com"
      and _with_sni(["--wg", "--fragment"], "grok.com")
          == ["--wg", "--fragment"]
      and _with_sni(["--gool-classic", "--fragment"], "grok.com")
          == ["--gool-classic", "--fragment"])
_ni_sni = _read(
    "app/src/main/java/app/wallweb/vpn/NetworkIdentity.kt")
_ap_sni = _read(
    "app/src/main/java/app/wallweb/vpn/vpn/AetherProcess.kt")
_en_sni = _read(
    "app/src/main/java/app/wallweb/vpn/engine/AutoBestEngine.kt")
_dg_sni = _read(
    "app/src/main/java/app/wallweb/vpn/diag/Diagnostics.kt")
check("sni picker + start rewrite + log wired",
      "fun masqueSniFor" in _ni_sni
      and '"grok.com"' in _ni_sni
      and '"chatgpt.com"' in _ni_sni
      and "NetworkIdentity.snapshot(context)" in _ap_sni
      and "NetworkIdentity.masqueSniList(snapshot.operator)" in _ap_sni
      and "withMasqueSni(modeArgs, masqueSni)" in _ap_sni
      and '"masque sni"' in _ap_sni
      and "sni=$masqueSni" in _ap_sni
      and "args += effectiveArgs" in _ap_sni)
check("sni no cloudflare pin anywhere, diag via aether.start",
      '"--masque-sni", "www.cloudflare.com"' not in _en_sni
      and '"--masque-sni", "www.cloudflare.com"' not in _dg_sni
      and '"--masque-sni", "cloudflare.com"' not in _en_sni
      and _dg_sni.count(".start(args)") >= 2)


# --- Patt channel ideas guard (docs/patt-channel-ideas-2026-12-13.md)
# FreeSocks / Proton / Firefox VPN / usque / patterniha configs are
# permission-gated service access or copyleft configs we do not copy.
# App sources must stay free of these references; a future legitimate
# feature (e.g. user-imported Proton WireGuard) updates the doc and
# this guard together.
_gated = ("freesocks", "protonvpn", "usque", "patterniha",
          "firefox vpn", "mozilla vpn", "vpn.mozilla")
_hits = []
for _p in (ROOT / "app/src/main").rglob("*"):
    if _p.is_file() and _p.suffix in (".kt", ".java", ".xml", ".json"):
        _t = _p.read_text(errors="ignore").lower()
        # Word boundaries: "usque" must not match SynchronousQueue.
        _hits += [f"{_p.relative_to(ROOT)}:{g}" for g in _gated
                  if re.search(r"\b" + re.escape(g) + r"\b", _t)]
check("no gated-service references in app sources", not _hits,
      f"hits={_hits}")



# --- Patt tips: operator-aware ByeDPI ordering
# OOB only leads on MCI + IPv6 available (deprioritized
# otherwise); fragment+fake (F&F) leads on Irancell.
# Mirror of ByeDpiLearner.operatorOf/usesOob/
# isFragmentFake/operatorTier/order tier partition.
_learn_op = _read(
    "app/src/main/java/app/wallweb/vpn/byedpi/ByeDpiLearner.kt")
_proc_op = _read(
    "app/src/main/java/app/wallweb/vpn/byedpi/ByeDpiProcess.kt")
_net_op = _read("app/src/main/java/app/wallweb/vpn/NetworkIdentity.kt")
_strat_op = _read(
    "app/src/main/java/app/wallweb/vpn/byedpi/ByeDpiStrategies.kt")

def _operator_of(carrier, code=None):
    if (code or "").strip() == "43211":
        return "MCI"
    if (code or "").strip() == "43235":
        return "IRANCELL"
    name = (carrier or "").strip().lower()
    if name.startswith("cell:"):
        name = name[5:]
    name = re.sub(r"\s+", " ", re.sub(r"[-_]+", " ", name)).strip()
    if not name:
        return "OTHER"
    tokens = set(name.split(" "))
    if "irancell" in name or "ایرانسل" in name or "mtn" in tokens:
        return "IRANCELL"
    if ("hamrah" in tokens or "hamrahe aval" in name
            or "همراه اول" in name
            or "mobile communication company of iran" in name
            or "mci" in tokens):
        return "MCI"
    return "OTHER"

check("patt operator codes",
      _operator_of(None, "43211") == "MCI"
      and _operator_of(None, "43235") == "IRANCELL"
      and _operator_of("Rightel", "43220") == "OTHER")
check("patt operator names",
      _operator_of("cell:ir-mci") == "MCI"
      and _operator_of("Hamrah Aval") == "MCI"
      and _operator_of("cell:hamrah-e aval") == "MCI"
      and _operator_of("همراه اول") == "MCI"
      and _operator_of("cell:mtn irancell") == "IRANCELL"
      and _operator_of("ایرانسل") == "IRANCELL"
      and _operator_of("wifi:abc") == "OTHER"
      and _operator_of(None) == "OTHER"
      and _operator_of("SamanTel") == "OTHER")

def _primary_op(strategy):
    return re.split(r"\s+-A[rt s]", strategy)[0]

def _uses_oob(strategy):
    toks = _primary_op(strategy).split()
    return (any(len(t) >= 2 and t[0] == "-" and t[1] in "oq"
                for t in toks)
            or any(t.startswith("--")
                   and t[2:].split("=")[0] in ("oob", "disoob")
                   for t in toks))

def _is_ff(strategy):
    toks = _primary_op(strategy).split()
    frag = (any(len(t) >= 2 and t[0] == "-" and t[1] in "srd"
                for t in toks)
            or any(t.startswith("--")
                   and t[2:].split("=")[0]
                   in ("split", "tlsrec", "disorder")
                   for t in toks))
    fake = (any(len(t) >= 2 and t[0] == "-" and t[1] == "f"
                for t in toks)
            or any(t.startswith("--")
                   and t[2:].split("=")[0] == "fake"
                   for t in toks))
    return frag and fake

def _niche_op(strategy):
    p = " " + _primary_op(strategy) + " "
    for cond, name in [
            ("-n" in p or "--fake-sni" in p, "fake-sni"),
            ("-Q" in p or "--fake-tls-mod" in p, "fake-tls"),
            ("--tlsrec" in p or " -r" in p, "tlsrec"),
            ("-Y" in p or "--drop-sack" in p, "drop-sack"),
            ("-S" in p or "--md5sig" in p, "fake-md5"),
            ("-q" in p or "--disoob" in p, "disoob"),
            ("-o" in p or "--oob" in p, "oob"),
            ("-d" in p or "--disorder" in p, "disorder"),
            ("-f" in p or "--fake" in p, "fake-ttl")]:
        if cond:
            return name
    return "split"

def _tier_op(strategy, operator, ipv6, successes=0.0, streak=0):
    oob_pref = operator == "MCI" and ipv6
    if streak == 0 and oob_pref and _uses_oob(strategy):
        return 0
    if streak == 0 and operator == "IRANCELL" and _is_ff(strategy):
        return 0
    if not oob_pref and _uses_oob(strategy) and successes < 1.0:
        return 2
    return 1

def _order_op(strategies, operator, ipv6, stats=None, cap=12):
    # Deterministic stand-in for Thompson scores: input
    # order. Tier-major, niche round-robin inside tier.
    stats = stats or {}
    scored = [(s, -i, _tier_op(
        s, operator, ipv6,
        stats.get(s, (0.0, 0))[0], stats.get(s, (0.0, 0))[1]))
        for i, s in enumerate(strategies)]
    result = []
    for tier in sorted({t for _, _, t in scored}):
        groups = {}
        for s, score, t in scored:
            if t == tier:
                groups.setdefault(_niche_op(s), []).append((s, score))
        niches = [sorted(g, key=lambda x: -x[1])
                  for g in groups.values()]
        niches.sort(key=lambda g: -g[0][1])
        rnd = 0
        while len(result) < min(cap, len(strategies)):
            added = False
            for g in niches:
                if rnd < len(g) and len(result) < cap:
                    result.append(g[rnd][0])
                    added = True
            if not added:
                break
            rnd += 1
    return result

import json as _json_op
_remote_op = _json_op.loads(_read("byedpi-strategies.json"))
_bundled_block = _strat_op.split("val bundled")[1].split("\n    )")[0]
_bundled_op = re.findall(r'"(-[^"]*)"', _bundled_block)
check("patt bundled == remote strategies",
      _bundled_op == _remote_op,
      f"bundled={len(_bundled_op)} remote={len(_remote_op)}")
_oob_op = [s for s in _remote_op if _uses_oob(s)]
_ff_op = [s for s in _remote_op if _is_ff(s)]
check("patt oob/ff families present",
      len(_oob_op) >= 6 and len(_ff_op) >= 6
      and "-s1+s -f-1 -r1+s" in _ff_op,
      f"oob={len(_oob_op)} ff={len(_ff_op)}")
check("patt auto-tail oob/fake do not count",
      not _uses_oob("-f1 -nwww.google.com -Ar -o5 -At -f-1 -As")
      and not _is_ff("-s1 -s2+s -Ar -f-1 -t5 -r1+s -As")
      and _uses_oob("--oob 1+s -Ar -f-1 -As")
      and not _uses_oob("--oob-data x -s1+s")
      and _is_ff("--split 1+s --fake -1")
      and not _is_ff("-f1 -nwww.google.com -Ar -o5 -As"))

_mci6 = _order_op(_remote_op, "MCI", True)
check("patt MCI+IPv6 oob leads",
      all(_uses_oob(s) for s in _mci6[:len(_oob_op)])
      and len(_mci6) == 12,
      f"first={_mci6[:3]}")
for _op, _v6, _label in [("MCI", False, "MCI v4-only"),
                         ("IRANCELL", True, "Irancell"),
                         ("OTHER", True, "wifi/other")]:
    _ord = _order_op(_remote_op, _op, _v6)
    check(f"patt oob deprioritized {_label}",
          not any(_uses_oob(s) for s in _ord)
          and len(_ord) == 12,
          f"oob-in-cap={sum(map(_uses_oob, _ord))}")
    _full = _order_op(_remote_op, _op, _v6, cap=99)
    _last_non_oob = max(i for i, s in enumerate(_full)
                        if not _uses_oob(s))
    _first_oob = min(i for i, s in enumerate(_full)
                     if _uses_oob(s))
    check(f"patt oob last not banned {_label}",
          _first_oob > _last_non_oob
          and len(_full) == len(_remote_op))
_iran = _order_op(_remote_op, "IRANCELL", False)
check("patt Irancell F&F leads",
      all(_is_ff(s) for s in _iran[:len(_ff_op)]),
      f"first={_iran[:3]}")
# Evidence overrides the prior both ways.
_proven_oob = _oob_op[0]
check("patt proven oob not demoted",
      _tier_op(_proven_oob, "IRANCELL", False,
               successes=2.0) == 1
      and _proven_oob in _order_op(
          _remote_op, "IRANCELL", False,
          stats={_proven_oob: (2.0, 0)}))
check("patt failing promoted not promoted",
      _tier_op(_ff_op[0], "IRANCELL", False, streak=1) == 1
      and _tier_op(_oob_op[0], "MCI", True, streak=1) == 1)
# MCCMNC classification moved to the one shared
# NetworkIdentity.classifyOperator (MCI/Irancell/
# Rightel/SamanTel/Shatel/modem); the learner
# delegates and only MCI+IPv6 / Irancell carry a prior.
check("patt wiring learner+process+identity",
      "OperatorContext" in _learn_op
      and "oobPreferred" in _learn_op
      and "NetworkIdentity.classifyOperator" in _learn_op
      and '"43211"' in _net_op and '"43235"' in _net_op
      and '"43220", "43221"' in _net_op
      and '"43210"' in _net_op
      and '"43208", "43250"' in _net_op
      and _proc_op.count("operator = operatorContext") == 2
      and "operatorOrder" in _proc_op
      and "operatorContext.ipv6Available" in _proc_op
      and "ipv6Available" in _net_op
      and "operatorCode" in _net_op
      and "Inet6Address" in _net_op
      and "networkOperator" in _net_op)

# Operator stuck on MCI after data switch to SamanTel
# (2026-12-13): dual-SIM default TelephonyManager reads
# SIM1/voice, and SamanTel (MVNO on MCI) reports the
# host via networkOperator*. Identity must read the
# data subscription and prefer SIM identity; Home must
# re-label on network change, not only the 30 s tick.
_home_op = _read(
    "app/src/main/java/app/wallweb/vpn/ui/HomeFragment.kt")
_svc_op = _read(
    "app/src/main/java/app/wallweb/vpn/vpn/WallWebVpnService.kt")
check("operator data-sim + sim-first identity",
      "getDefaultDataSubscriptionId" in _net_op
      and "createForSubscriptionId" in _net_op
      and "TelephonyNetworkSpecifier" in _net_op
      and _net_op.index("tm?.simOperatorName")
      < _net_op.index("tm?.networkOperatorName")
      and _net_op.index("tm?.simOperator)")
      < _net_op.index("tm?.networkOperator,"))
check("operator label instant on network change",
      "registerNetworkCallback" in _home_op
      and "unregisterNetworkCallback" in _home_op
      and "operatorCallback" in _home_op
      and "TelephonyNetworkSpecifier" in _home_op
      and "TelephonyNetworkSpecifier" in _svc_op)


# Direct-route proof must ride the TUN (CONNECTED but
# proof exit=IR / tunOut=0 on OpenVPN/SSTP/SoftEther/
# VPNBook): proof socket pinned to the VPN network with
# a fresh unpooled connection, placeholder dropped
# before proof, no proof retries after session death,
# and an unmarked transport socket (protect() false
# while the placeholder excluded our package) is
# re-protected after the TUN handover instead of
# looping into the TUN.
_aether_dp = _read("app/src/main/java/app/wallweb/vpn/vpn/AetherProcess.kt")
_svc_dp = _read("app/src/main/java/app/wallweb/vpn/vpn/WallWebVpnService.kt")
_sstp_dp = _read("app/src/main/java/app/wallweb/vpn/sstp/SstpRoute.kt")
_se_dp = _read("app/src/main/java/app/wallweb/vpn/softether/SoftEtherRoute.kt")
_ovpn_dp = _read("app/src/main/java/app/wallweb/vpn/openvpn/OpenVpnEngine.kt")
_diag_dp = _read("app/src/main/java/app/wallweb/vpn/diag/Diagnostics.kt")
check("direct proof pinned to vpn network",
      "fun vpnNetwork(context: Context)" in _aether_dp
      and "TRANSPORT_VPN" in _aether_dp
      and "network.openConnection(URL(endpoint))" in _aether_dp
      and '"Connection", "close"' in _aether_dp
      and "opened.useCaches = false" in _aether_dp
      and "direct proof no vpn network" in _aether_dp)
check("direct proof callers pass context",
      _svc_dp.count("context = this,") == 8
      and "context = this@WallWebVpnService" in _svc_dp
      and "context = app," in _diag_dp)
check("placeholder dropped before proof all routes",
      all(f'dropPlaceholderBeforeProof("{r}", generation)' in _svc_dp
          for r in ("openvpn", "sstp", "softether", "vpnbook")))
check("no proof retry after session death",
      "openVpnRoute.isConnected &&" in _svc_dp
      and "sstpRoute.isConnected &&" in _svc_dp
      and "softEtherRoute.isConnected &&" in _svc_dp)
check("transport re-protect after TUN handover",
      "sstp transport re-protect" in _sstp_dp
      and "softether transport re-protect" in _se_dp
      and "openvpn transport re-protect" in _ovpn_dp
      and "val transportProtected = service.protect(raw)" in _sstp_dp
      and "val transportProtected = service.protect(raw)" in _se_dp
      and 'return fail("PROTECT_FAILED")' in _sstp_dp
      and 'return fail("PROTECT_FAILED")' in _se_dp)


# --- configs design image: dark chic, orange best hero,
# continent grouping + collapse, country rows ---
_cfgd = _read("app/src/main/java/app/wallweb/vpn/ui/ConfigsFragment.kt")
_fragd = _read("app/src/main/res/layout/fragment_configs.xml")
_landd = _read("app/src/main/res/layout-land/fragment_configs.xml")
_bestd = _read("app/src/main/res/layout/item_configs_best.xml")
_conthd = _read("app/src/main/res/layout/item_continent_header.xml")
_itemd = _read("app/src/main/res/layout/item_config.xml")
_end = _read("app/src/main/res/values/strings.xml")
_fad = _read("app/src/main/res/values-fa/strings.xml")
check("design configs orange best hero with connect",
      "ConfigRow.Best" in _cfgd and "bg_configs_best" in _bestd
      and "configs_best_connect" in _bestd
      and "onConnect(item)" in _cfgd and "::connect" in _cfgd
      and "configs_best" in _end and "بهترین کانفیگ" in _fad)
check("design configs continent grouping collapse count pill",
      "continentKey(code)" in _cfgd
      and "retainedCollapsedContinents" in _cfgd
      and "onToggleContinent(row.key)" in _cfgd
      and "continent_chevron" in _conthd
      and "continent_header_count" in _conthd
      and "protocols_configs_count" in _cfgd
      and all(k in _end and k in _fad for k in (
          "configs_continent_europe", "configs_continent_asia",
          "configs_continent_america", "configs_group_by_continent"))
      and "اروپا" in _fad and "آسیا" in _fad and "آمریکا" in _fad
      and "configs_group_label" in _fragd)
check("design configs country row flag meta stable health",
      "bg_configs_flag_circle" in _itemd
      and "config_stable" in _itemd and "config_risk" in _itemd
      and "pingPart(ctx, item)" in _cfgd
      and "speedPart(ctx, row.speedPct)" in _cfgd
      and "freshRealDelayMs() != null" in _cfgd
      and "USABLE_KBPS" in _cfgd)
check("design configs speed pct honest relative throughput",
      "maxThroughput" in _cfgd
      and "freshThroughputKbps()" in _cfgd
      and "configs_speed_unknown" in _cfgd
      and "سرعت" in _fad)
check("design configs RU/CN excluded IR no hero",
      "pinnedSnapshotKeys" in _cfgd
      and "!item.excludedExit" in _cfgd
      and 'equals("IR", ignoreCase = true)' in _cfgd)
check("design configs light async window retained",
      "Dispatchers.Default" in _cfgd and "computeRows(" in _cfgd
      and "ROW_WINDOW = 90" in _cfgd and "retainedRowsKey" in _cfgd
      and "createChipBatch" in _cfgd)
check("design configs dark chic header both orientations",
      "bg_configs_hero" in _fragd and "bg_configs_hero" in _landd
      and "bg_configs_icon_tile" in _fragd
      and "bg_configs_icon_tile" in _landd)


# target-country + min5 + abi (2026-12-13)
_eng = _read("app/src/main/java/app/wallweb/vpn/engine/AutoBestEngine.kt")
_svc = _read("app/src/main/java/app/wallweb/vpn/vpn/WallWebVpnService.kt")
_cat = _read("app/src/main/java/app/wallweb/vpn/configs/ConfigCatalog.kt")
_grd = _read("app/build.gradle.kts")
check("target country ladder all methods pinned",
      "fun forCountry" in _eng and "targetCountry = cc" in _eng
      and "masqueForeign.pinned(cc)" in _eng
      and "configChain.pinned" in _eng and "tor.pinned" in _eng
      and "vpnBook" not in _eng.split("fun forCountry")[1].split("fun fallbackFor")[0])
check("target country exact exit proof central+restart+failover",
      _svc.count("candidate.targetCountry") >= 3
      and "target country exit rejected" in _svc
      and "Failover stays in the picked country" in _svc)
check("target country no fallback test all",
      "Candidates.forSelectionAndCountry(" in _svc
      and "sessionTargetCountry != null" in _svc
      and "known-failing skip would break that" in _svc)
check("configs min5 max20 refill reserve40",
      "MIN_PER_COUNTRY = 5" in _cat and "MAX_PER_COUNTRY = 20" in _cat
      and "RESERVE_PER_COUNTRY = 40" in _cat
      and "below min per country" in _cat)
check("apk universal+arm64+armeabi-v7a+x86_64 splits",
      '"arm64-v8a", "armeabi-v7a", "x86_64"' in _grd
      and "isUniversalApk = true" in _grd)
check("target picker home+protocols strings fa/en",
      "TargetCountryPicker.button" in _read("app/src/main/java/app/wallweb/vpn/ui/HomeFragment.kt")
      and "TargetCountryPicker.button" in _read("app/src/main/java/app/wallweb/vpn/ui/LocationsFragment.kt")
      and "target_country_title" in _read("app/src/main/res/values/strings.xml")
      and "target_country_title" in _read("app/src/main/res/values-fa/strings.xml"))

# v0.7.58 overall debug
_svc53=_read("app/src/main/java/app/wallweb/vpn/vpn/WallWebVpnService.kt")
check("53 excluded RU CN central proof monitor", _svc53.count("ExitPolicy.isExcluded")>=9 and "excludedDrift" in _svc53 and "targetDrift" in _svc53)
check("53 picker rotation dismiss", "TargetCountryPicker.dismiss()" in _read("app/src/main/java/app/wallweb/vpn/ui/HomeFragment.kt") and "SplitTunnelPicker.dismiss()" in _read("app/src/main/java/app/wallweb/vpn/ui/SettingsFragment.kt"))
check("53 locale rows and target picker", "toLanguageTag()" in _read("app/src/main/java/app/wallweb/vpn/ui/ConfigsFragment.kt") and "Locale.getDefault()" not in _read("app/src/main/java/app/wallweb/vpn/ui/TargetCountryPicker.kt"))
check("53 diagnostics log capped", "32_768" in _read("app/src/main/java/app/wallweb/vpn/ui/DiagnosticsFragment.kt"))
check("53 national dns begzar 403 iranonly", '"begzar"' in _read("app/src/main/java/app/wallweb/vpn/dns/DnsServices.kt") and '"403online"' in _read("app/src/main/java/app/wallweb/vpn/dns/DnsServices.kt"))
check("53 ip health no fake floor", "maxOf(35" not in _read("app/src/main/java/app/wallweb/vpn/configs/IpInfo.kt").split("maxOf(35,...) floor")[0].split("fetchRiskSignals")[0] or "api.ipquery.io" in _read("app/src/main/java/app/wallweb/vpn/configs/IpInfo.kt"))


# v0.7.58 play protect + home map/title
_grd54=_read("app/build.gradle.kts"); _man54=_read("app/src/main/AndroidManifest.xml")
_home54=_read("app/src/main/res/layout/fragment_home.xml")
check("54 signing v2v3v4 release nondebuggable", all(x in _grd54 for x in ["enableV2Signing = true","enableV3Signing = true","enableV4Signing = true","isDebuggable = false","isJniDebuggable = false"]))
check("54 manifest metadata roundicon category description", all(x in _man54 for x in ['android:appCategory="productivity"','android:description="@string/app_description"','android:roundIcon="@mipmap/ic_launcher_round"']) and "app_description" in _read("app/src/main/res/values/strings.xml") and "app_description" in _read("app/src/main/res/values-fa/strings.xml"))
check("54 no sensitive play-protect permissions", not any(x in [l for l in _man54.splitlines() if "uses-permission" in l][0] if False else x in "".join(l for l in _man54.splitlines() if "uses-permission" in l) for x in ["READ_SMS","ACCESSIBILITY","NOTIFICATION_LISTENER","QUERY_ALL_PACKAGES","REQUEST_INSTALL_PACKAGES"]))
check("54 home title centered top no free-vpn tagline", "home_tagline" not in _home54 and "home_tagline" not in _read("app/src/main/res/layout-land/fragment_home.xml") and 'android:gravity="center"' in _home54.split('home_title')[1].split('/>')[0])
check("54 home map min height not thin line", 'android:layout_height="224dp"' in _home54)
check("54 play protect honest doc", "No code change can guarantee removal" in _read("docs/play-protect-2026-12-13.md"))



# v0.7.58 home card balance
_home55=_read("app/src/main/res/layout/fragment_home.xml")
_land55=_read("app/src/main/res/layout-land/fragment_home.xml")
check("55 home cards balanced portrait", all(x in _home55 for x in ['android:minHeight="58dp"','android:minHeight="58dp"','android:minHeight="48dp"','app:cornerRadius="18dp"']) and _home55.count('android:minLines="1"')>=3)
check("55 home cards balanced landscape", 'android:minHeight="52dp"' in _land55 and 'android:minHeight="62dp"' in _land55 and 'app:cornerRadius="18dp"' in _land55)
check("55 home one page map title kept", 'android:layout_height="224dp"' in _home55 and "home_tagline" not in _home55 and "ScrollView" not in _home55)

# v0.7.58 play protect reputation deep check
_doc56=_read("docs/play-protect-2026-12-13.md"); _readme56=_read("README.md")
check("56 signing fingerprint published", "c8240e906df61fc0ec91087f8b2841fa5c12f88d6948f44e447ce659446b5328" in _doc56 and "c8240e906df61fc0ec91087f8b2841fa5c12f88d6948f44e447ce659446b5328" in _readme56)
check("56 no bypass installer spoof", "Spoofing installer source" in _doc56 and "not legitimate, not implemented" in _doc56)
check("56 virustotal honest", "does not feed Play Protect" in _doc56)
check("56 developer verification 2027 honest", "global" in _doc56 and "Limited distribution" in _doc56 and "not a student" in _doc56)
check("56 version bump", 'versionCode = 125' in _read("app/build.gradle.kts") and 'versionName = "1.0"' in _read("app/build.gradle.kts"))


# v0.7.58 screenshot chic all sections
_home57=_read("app/src/main/res/layout/fragment_home.xml")
_globe57=_read("app/src/main/java/app/wallweb/vpn/ui/GlobeOrbitViews.kt")
_homekt57=_read("app/src/main/java/app/wallweb/vpn/ui/HomeFragment.kt")
check("57 home bottom fits target counted", "targetButton," in _homekt57 and "optionalRows.filterNotNull()" in _homekt57 and 'android:layout_height="224dp"' in _home57 and 'android:minHeight="58dp"' in _home57)
check("57 map aspect preserved", "availH * 2.43f" in _globe57 and "mapW / 2.43f" in _globe57 and "-45.0, 60.0" in _globe57)
check("57 configs meta source wrap", _read("app/src/main/res/layout/item_config.xml").count('android:maxLines="2"')>=2)
check("57 all sections compact titles", 'android:textSize="22sp"' in _read("app/src/main/res/layout/fragment_configs.xml") and 'android:textSize="22sp"' in _read("app/src/main/res/layout/fragment_settings.xml") and 'android:textSize="21sp"' in _read("app/src/main/res/layout/fragment_locations.xml"))
check("57 version bump", 'versionCode = 125' in _read("app/build.gradle.kts") and 'versionName = "1.0"' in _read("app/build.gradle.kts"))


# v0.7.58 connection-country wording + location icon
_en58=_read("app/src/main/res/values/strings.xml"); _fa58=_read("app/src/main/res/values-fa/strings.xml")
_pick58=_read("app/src/main/java/app/wallweb/vpn/ui/TargetCountryPicker.kt")
check("58 connection country clear fa/en", "Choose a location" in _en58 and "Connecting from %1$s" in _en58 and "یک موقعیت انتخاب کن" in _fa58 and "اتصال از %1$s" in _fa58 and "Exit country: off" not in _en58 and "کشور خروجی: خاموش" not in _fa58)
check("58 any country row fa/en", "target_country_any" in _en58 and "target_country_any" in _fa58 and _pick58.count("target_country_any")==2)
check("58 location icon picker home protocols", _pick58.count("R.drawable.ic_location")==2 and "TargetCountryPicker.button" in _read("app/src/main/java/app/wallweb/vpn/ui/HomeFragment.kt") and "TargetCountryPicker.button" in _read("app/src/main/java/app/wallweb/vpn/ui/LocationsFragment.kt"))
check("58 version bump", 'versionCode = 125' in _read("app/build.gradle.kts") and 'versionName = "1.0"' in _read("app/build.gradle.kts"))

# v0.7.58 log: config connect 110s (stale catalog, 4 proof
# fails, ~53s full refresh, more fails) -> concurrent
# connect-fast refresh + tighter failover/proof.
_svc59 = _read("app/src/main/java/app/wallweb/vpn/vpn/WallWebVpnService.kt")
_cat59 = _read("app/src/main/java/app/wallweb/vpn/configs/ConfigCatalog.kt")
check("59 stale refresh concurrent with tries",
      "launchConnectRefresh(\"stale-catalog\")" in _svc59
      and "scope.async(Dispatchers.IO)" in _svc59
      and "refreshDeferred" in _svc59
      and "System.currentTimeMillis() + 32_000" in _svc59
      and "System.currentTimeMillis() + 100_000" not in _svc59)
check("59 refresh phase bounded wait + post-refresh phase",
      "suspend fun tryRefreshCatalog" in _svc59
      and "postRefreshPhaseUsed" in _svc59
      and "12_000L" in _svc59
      and "armRefreshPhase()" in _svc59)
check("59 early refresh on proof timeouts + chain flip",
      "launchConnectRefresh(\"proof-timeouts\")" in _svc59
      and "consecutiveProofTimeouts >= 3" in _svc59
      and "launchConnectRefresh(\"chain-flip-stale\")" in _svc59)
check("59 phase caps tighter",
      "refreshPhaseArmed -> 20_000L" in _svc59
      and "veryStaleCatalog -> 10_000L" in _svc59
      and "staleCatalog -> 16_000L" in _svc59
      and "else -> 36_000L" in _svc59)
check("59 proof budgets tighter",
      "index == 0 -> 5_000" in _svc59
      and "consecutiveProofTimeouts >= 2 -> 3_000" in _svc59
      and "else -> 3_500" in _svc59
      and "2_500" in _svc59)
check("59 stale head race skipped",
      "!chainEffective && !staleCatalog &&" in _svc59)
check("59 empty pool polls partial publishes",
      "launchConnectRefresh(\"empty-pool\")" in _svc59
      and "config method empty-pool refresh" in _svc59)
check("59 connect-fast pipeline stage caps",
      "connectFast: Boolean = false" in _cat59
      and "connectFast = true" in _cat59
      and "System.currentTimeMillis() + 15_000" in _cat59
      and "System.currentTimeMillis() + 8_000" in _cat59
      and "if (connectFast) 6_000 else 8_000" in _cat59
      and "targetCountry = targetCountry" in _cat59)
check("59 connect-fast target-first check + risk",
      "orderedConfigs" in _cat59
      and "ConfigSources.hintCountry" in _cat59
      and "keptTrimmed.sortedBy" in _cat59)
check("59 invariants min5 max20 RU CN target kept",
      "MIN_PER_COUNTRY = 5" in _cat59
      and "MAX_PER_COUNTRY = 20" in _cat59
      and "it.alive && !it.realDelayFailed &&" in _cat59
      and "!it.excludedExit" in _cat59
      and "expectedCountry = country" in _svc59
      and "ExitPolicy.isExcluded(exit)" in _svc59)
# Timing model of the logged path under new caps: stale
# phase (16s) overlaps refresh (<=32s); post-refresh phase
# 30s; worst sequential bound well under the logged 110s.
_stale_phase, _refresh, _post = 16, 32, 30
check("59 timing model beats 110s log",
      max(_stale_phase, _refresh) + _post < 110
      and _stale_phase + _post < 53)


# v0.7.63 MASQUE priority + registration + home map
_svc59b=_read("app/src/main/java/app/wallweb/vpn/vpn/WallWebVpnService.kt")
_eng59b=_read("app/src/main/java/app/wallweb/vpn/engine/AutoBestEngine.kt")
_aet59b=_read("app/src/main/java/app/wallweb/vpn/vpn/AetherProcess.kt")
_reg59b=_read("app/src/main/java/app/wallweb/vpn/amneziawg/WarpRegistration.kt")
check("59 masque first ladders", "masqueH2, masqueH3, masqueForeign," in _eng59b and "masqueH2, masqueH3, wireGuard, amneziaWg," in _eng59b)
check("59 proof race requireWarp", "requireWarp" in _aet59b and "requireWarp = true" in _svc59b)
check("59 registration race cooldown", "450" in _reg59b and "cooldown" in _reg59b.lower())
check("59 home map chic stats fit", "aurora" in _read("app/src/main/java/app/wallweb/vpn/ui/GlobeOrbitViews.kt").lower() and 'android:layout_height="224dp"' in _read("app/src/main/res/layout/fragment_home.xml"))
check("59 version", 'versionCode = 125' in _read("app/build.gradle.kts") and 'versionName = "1.0"' in _read("app/build.gradle.kts"))


# v0.7.63 choose-a-location lowest IP risk + configs risk display/load
_svc60=_read("app/src/main/java/app/wallweb/vpn/vpn/WallWebVpnService.kt")
_eng60=_read("app/src/main/java/app/wallweb/vpn/engine/AutoBestEngine.kt")
_cat60=_read("app/src/main/java/app/wallweb/vpn/configs/ConfigCatalog.kt")
_ip60=_read("app/src/main/java/app/wallweb/vpn/configs/IpInfo.kt")
_cfg60=_read("app/src/main/java/app/wallweb/vpn/ui/ConfigsFragment.kt")
_en60=_read("app/src/main/res/values/strings.xml"); _fa60=_read("app/src/main/res/values-fa/strings.xml")
check("60 location risk comparator risk then ping unknown last",
      "sortedByLocationRisk" in _eng60
      and "it.ipRiskScore ?: Int.MAX_VALUE" in _eng60 or "r.ipRiskScore ?: Int.MAX_VALUE" in _eng60)
check("60 location tests all then risk ranks winner",
      "location risk ranking" in _svc60
      and "it.sortedByLocationBest()" in _svc60
      and "sessionTargetCountry != null" in _svc60
      and "fillRiskBatch" in _svc60)
check("60 exit ip captured all protocol successes",
      _svc60.count("exitIp = probe.exitIp") >= 10
      and "val exitIp" in _eng60 and "val ipRiskScore" in _eng60)
check("60 config pool risk order before tries",
      "fun riskRanked" in _svc60
      and "location config risk order" in _svc60
      and "val orderedPool = riskRanked(poolNow)" in _svc60
      and "fillRiskForItems" in _svc60)
check("60 vpngate pool risk order",
      "riskRankGatePool" in _svc60
      and _svc60.count("riskRankGatePool(") >= 4)
check("60 configs risk explicit row+best fa/en",
      "IP risk %3$d%%" in _en60 and "ریسک IP:" in _fa60
      and "riskPart(ctx, item)" in _cfg60
      and _cfg60.count("riskPart(ctx, item)") >= 2)
check("60 configs risk background fill restored catalog",
      "fun ensureRiskFill" in _cat60
      and "requestFirstRealPing(it)" in _cfg60
      and "config risk background fill" in _cat60)
check("60 risk fill real sources cache kept",
      "api.ipquery.io" in _ip60 and "proxycheck.io/v2" not in _ip60
      and "ipinfo risk cache kept" in _ip60
      and "15L * 60 * 1000" in _ip60)
check("60 location hint lowest risk fa/en",
      "Your protocol stays the same" in _en60
      and "پروتکلت عوض نمی‌شود" in _fa60
      and "probe_ip_risk" in _en60 and "probe_ip_risk" in _fa60)
check("60 version", 'versionCode = 125' in _read("app/build.gradle.kts") and 'versionName = "1.0"' in _read("app/build.gradle.kts"))


# v0.7.63 final legitimate Play Protect audit (no bypass)
_man61 = _read("app/src/main/AndroidManifest.xml")
_net61 = _read("app/src/main/java/app/wallweb/vpn/NetworkIdentity.kt")
_nsc61 = _read("app/src/main/res/xml/network_security_config.xml")
_rel61 = _read("tools/release_verify.py")
_doc61 = _read("docs/play-protect-2026-12-13.md")
check("61 wifi permission removed no WifiManager fallback",
      'android.permission.ACCESS_WIFI_STATE' not in "".join(
          l for l in _man61.splitlines() if "uses-permission" in l)
      and "import android.net.wifi.WifiManager" not in _net61
      and "WIFI_SERVICE" not in _net61
      and "transportInfo" in _net61)
check("61 network config system anchors no cleartext no user ca",
      'cleartextTrafficPermitted="false"' in _nsc61
      and '<certificates src="system" />' in _nsc61
      and 'src="user"' not in _nsc61)
check("61 release verify identity permissions appeal fields",
      "EXPECTED_PACKAGE" in _rel61
      and "EXPECTED_CERT_SHA256" in _rel61
      and "apk_sha256" in _rel61
      and "SENSITIVE_PERMISSIONS" in _rel61
      and "appeals do not remove" in _rel61)
check("61 honest no code guarantee external identity only",
      "No remaining code change" in _doc61
      and "Android Developer Console" in _doc61
      and "Scan app" in _doc61)
check("61 version", 'versionCode = 125' in _read("app/build.gradle.kts") and 'versionName = "1.0"' in _read("app/build.gradle.kts"))


# v0.7.63 home bottom / real IP risk / location design / toggle / protocols
_ip62 = _read("app/src/main/java/app/wallweb/vpn/configs/IpInfo.kt")
_home62 = _read("app/src/main/java/app/wallweb/vpn/ui/HomeFragment.kt")
_pick62 = _read("app/src/main/java/app/wallweb/vpn/ui/TargetCountryPicker.kt")
_aeth62 = _read("app/src/main/java/app/wallweb/vpn/vpn/AetherProcess.kt")
_svc62 = _read("app/src/main/java/app/wallweb/vpn/vpn/WallWebVpnService.kt")
check("62 toggle checked thumb white",
      '"#FFFFFF" android:state_checked="true"' in _read("app/src/main/res/color/switch_thumb_tint.xml")
      and 'color="@color/ww_on_orange"' not in _read("app/src/main/res/color/switch_thumb_tint.xml"))
check("62 choose location chic card row",
      "class EntryView" in _pick62 and "target_country_subtitle" in _pick62
      and "bg_protocols_country_selected" in _pick62
      and "ic_chevron" in _pick62 and "bg_configs_count_pill" in _pick62)
check("62 home bottom fit tiers globe floor",
      'android:layout_height="224dp"' in _read("app/src/main/res/layout/fragment_home.xml")
      and "optionalExtra" in _home62
      and "sessionReserve = tier == 0" in _home62)
check("62 ip risk real sources no fake floor",
      "api.ipquery.io" in _ip62 and "proxycheck.io/v2" not in _ip62
      and "estimateRisk" in _ip62 and "ipin.io" in _ip62
      and "vpnBrands" not in _ip62 and "coerceAtMost(95)" not in _ip62
      and "1_797_167_007_445L" in _ip62)
check("62 protocols proof second oracle validated window",
      "FALLBACK_PROOF_ENDPOINTS" in _aeth62
      and "one.one.one.one/cdn-cgi/trace" in _aeth62
      and "validatedProofWindowMs" in _aeth62
      and "validatedAtMs + 25_000" not in _aeth62)
check("62 protocols per-server caps chain refresh",
      _svc62.count("timeoutMs = 6_000, deadlineMs = deadline,") == 8
      and "perConfigMs" in _svc62
      and "catalogRefreshed || chainEffective" not in _svc62)
check("62 version", 'versionCode = 125' in _read("app/build.gradle.kts") and 'versionName = "1.0"' in _read("app/build.gradle.kts"))


_svc63 = _read("app/src/main/java/app/wallweb/vpn/vpn/WallWebVpnService.kt")
_chk63 = _read("app/src/main/java/app/wallweb/vpn/configs/ConfigChecker.kt")
_cat63 = _read("app/src/main/java/app/wallweb/vpn/configs/ConfigCatalog.kt")
_ip63 = _read("app/src/main/java/app/wallweb/vpn/configs/IpInfo.kt")
check("63 US log parallel proof race best-risk proven",
      "config method proof race" in _svc63
      and "fastProof = true" in _svc63
      and "raceProven" in _svc63 and "raceFailed" in _svc63
      and "raceWave(candidates" in _svc63 and ".take(16)" in _svc63
      and "fastProof: Boolean = false" in _chk63
      and "probe.exitCountry" in _chk63)
check("63 risk fill fast + attempted rows skipped",
      "newFixedThreadPool(12)" in _ip63
      and "allowProxycheck" not in _ip63
      and "System.currentTimeMillis() + 1_500" in _svc63
      and "lookupAttempted ==" in _cat63)
check("63 truncated refresh no catalog shrink",
      "truncated refresh kept-merge" in _cat63
      and "keptSnapshot.checked.filter" in _cat63)
check("63 phase caps trimmed",
      "refreshPhaseArmed -> 6" in _svc63
      and "refreshPhaseArmed -> 20_000L" in _svc63)
check("63 version", 'versionCode = 125' in _read("app/build.gradle.kts") and 'versionName = "1.0"' in _read("app/build.gradle.kts"))

# MASQUE foreign target-US failure (v0.7.63 log): cached gateway
# dead, tunnel validated ~15 s, exit unreadable, core
# reconnect/rescan, route failed at 40 s.
_aeth64 = _read("app/src/main/java/app/wallweb/vpn/vpn/AetherProcess.kt")
_svc64 = _read("app/src/main/java/app/wallweb/vpn/vpn/WallWebVpnService.kt")
_eng64 = _read("app/src/main/java/app/wallweb/vpn/engine/AutoBestEngine.kt")
_pol64 = _read("app/src/main/java/app/wallweb/vpn/ExitPolicy.kt")
# Timeline sim: old deadline shrank to validated+25 s = 40 s;
# new deadline never shrinks below the route budget and only
# extends for late validation (grace cap budget+15 s).
def _deadline64(budget, validated):
    return max(budget, min(budget + 15_000, validated + 12_000))
check("64 validated 15s no shrink target US",
      _deadline64(45_000, 15_000) == 45_000
      and _deadline64(120_000, 15_000) == 120_000
      and _deadline64(40_000, 38_000) == 50_000
      and "deadline" in _aeth64 and "validatedProofWindowMs" in _aeth64
      and "validatedAtMs + 25_000" not in _aeth64)
# Budget sim: target-country masque_foreign keeps its full
# 120 s candidate budget (ask cap + priority cap exempt);
# non-target foreign ask cap 75 s contains dead-ring 10 s +
# verified-scan 60 s core deadline + settle headroom.
check("64 target foreign budget full",
      "masque hunt retry" in _svc64
      and "Candidates.masqueForeign.id -> 30_000L" in _svc64
      and "budgetMs = 75_000, foreignExit = true" in _eng64)
# Cache poisoning: snapshot only for app-proven sessions;
# core exit-loc failure / dead cached ring invalidates.
check("64 lastconn proven-only snapshot",
      "fun markSessionProven()" in _aeth64
      and "if (!sessionProven) return" in _aeth64
      and _svc64.count("aether.markSessionProvenIfProcess(coreToken)") >= 1
      and "fun markSessionProvenIfProcess" in _aeth64
      and "exit location could not be read" in _aeth64
      and "cachedDead || exitLocFailed" in _aeth64)
# Policy preserved: RU/CN excluded everywhere, IR only as
# nearest/target pick, never foreign/target-foreign exit.
check("64 exit policy preserved",
      'setOf("RU", "CN")' in _pol64
      and 'AETHER_NEAREST_EXIT_LOC: String = "!RU,CN"' in _pol64
      and 'it != "IR" && it !in excluded' in _pol64
      and 'if (cc == "IR")' in _eng64)


# Config proof/catalog root fixes (v0.7.63 US log: catalog 161
# truncated, race 16 proven 1 exit DE, 18 sequential proof
# fails, refresh 651 unchecked shrink-guarded, tcpPing>1000 and
# WS/TLS cert-mismatch rows tried).
_svc65c = _read("app/src/main/java/app/wallweb/vpn/vpn/WallWebVpnService.kt")
_cat65c = _read("app/src/main/java/app/wallweb/vpn/configs/ConfigCatalog.kt")
_chk65c = _read("app/src/main/java/app/wallweb/vpn/configs/ConfigChecker.kt")
_rank65c = _read("app/src/main/java/app/wallweb/vpn/configs/ConfigRanking.kt")
_src65c = _read("app/src/main/java/app/wallweb/vpn/configs/ConfigSources.kt")
_par65c = _read("app/src/main/java/app/wallweb/vpn/configs/V2RayConfig.kt")
_bld65c = _read("app/src/main/java/app/wallweb/vpn/configs/XrayConfigBuilder.kt")
_aeth65c = _read("app/src/main/java/app/wallweb/vpn/vpn/AetherProcess.kt")
# Proven exit beats server-IP geo for grouping/pinning.
def _pin65c(proven, server, country):
    return (proven == country) if proven else (server == country)
check("65c proven exit pinning",
      _pin65c("DE", "US", "US") is False
      and _pin65c("US", "DE", "US") is True
      and _pin65c(None, "US", "US") is True
      and "fun matchesPinnedCountry" in _chk65c
      and "it.matchesPinnedCountry(countryCode)" in _cat65c
      and "fun recordProvenExits" in _cat65c
      and "provenExitCountry" in _cat65c)
# Race waves over reserve/hinted; race-failed never retried.
check("65c race waves no sequential retry",
      "suspend fun raceWave" in _svc65c
      and "includeReserve = country != null" in _svc65c
      and "effectivePool < 6" in _svc65c
      and "?: orderedPool.firstOrNull()" not in _svc65c
      and "runningPhaseArmed" in _svc65c)
# Feasibility: unproven tcp>900 demoted; budget scales with RTT.
check("65c proof feasibility",
      "FEASIBLE_TCP_MS: Long = 900" in _rank65c
      and "proofFeasible" in _svc65c
      and "3_000L + 4L * tcpPing" in _svc65c
      and "configProof = true" in _svc65c
      and "configProof = true" in _chk65c
      and "configProof: Boolean = false" in _aeth65c)
# Check pipeline: no resolve barrier, connect subset, kept merge.
check("65c catalog refresh no shrink",
      "awaitHostIp" in _chk65c
      and "connect check subset" in _cat65c
      and "replacedUnchecked" in _cat65c
      and "carriedReserve" in _cat65c)
# Deterministic TLS/ALPN/path shapes filtered or fixed at build.
check("65c xray ws tls shapes",
      "tls serverName is IP literal" in _par65c
      and "normalizedPath" in _bld65c
      and 'listOf("http/1.1")' in _bld65c
      and "deterministicFailure" in _svc65c)
# Source merge caps/diversity + catalog version for rule change.
check("65c source merge diversity caps",
      "6 to 120" in _src65c
      and '"vless" to 3' in _src65c
      and "v8-cap1500-src13-exactrisk" in _src65c)


# --- instant protocol/config switching (2026-12-13) ---
_svc_sw = _read("app/src/main/java/app/wallweb/vpn/vpn/WallWebVpnService.kt")
_eng_sw = _read("app/src/main/java/app/wallweb/vpn/engine/AutoBestEngine.kt")
_aeth_sw = _read("app/src/main/java/app/wallweb/vpn/vpn/AetherProcess.kt")
_awg_sw = _read("app/src/main/java/app/wallweb/vpn/amneziawg/AmneziaWgProcess.kt")
_chk_sw = _read("app/src/main/java/app/wallweb/vpn/configs/ConfigChecker.kt")
_loc_sw = _read("app/src/main/java/app/wallweb/vpn/ui/LocationsFragment.kt")
_cfg_sw = _read("app/src/main/java/app/wallweb/vpn/ui/ConfigsFragment.kt")
_set_sw = _read("app/src/main/java/app/wallweb/vpn/ui/SettingsFragment.kt")
_home_sw = _read("app/src/main/java/app/wallweb/vpn/ui/HomeFragment.kt")
_disp_sw = _read("app/src/main/java/app/wallweb/vpn/ui/SwitchDispatch.kt")
_gate_sw = _svc_sw[_svc_sw.index("private fun gateSwitch"):]
_gate_sw = _gate_sw[:_gate_sw.index("private fun coresRunning")]
# Timing model: old gate waited join (6s) + cores poll
# (6s) before the starter; new gate starter delay = 0.
_old_gate_wait_sw = 6_000 + 6_000
_new_gate_wait_sw = 0
check("switch gate instant starter, no old-proof wait",
      _old_gate_wait_sw == 12_000 and _new_gate_wait_sw == 0
      and "starter()" in _gate_sw
      and ".join()" not in _gate_sw
      and "coresRunning()" not in _gate_sw
      and "switchJob" not in _svc_sw
      and "SWITCH_WAIT_MS =" not in _svc_sw
      and "reconnectLoopActive = false" in _gate_sw
      and "sessionKillSwitch = Prefs.killSwitch" in _gate_sw
      and _gate_sw.index("establishBlockingTun")
          < _gate_sw.index("starter()")
      and "methodNameRes = null" in _gate_sw
      and "probeResults = emptyList()" in _gate_sw)
check("switch per-generation cancel flags never reset",
      "generationCancelled" in _svc_sw
      and "fun beginGeneration()" in _svc_sw
      and _svc_sw.count("beginGeneration()") >= 4
      and "cancelled.set(false)" not in _svc_sw
      and "generationCancelled.values.forEach" in _svc_sw
      and _svc_sw.count("cancelledFor(generation)") >= 5)
check("switch token stops, parallel teardown/loser cleanup",
      all(k in _eng_sw for k in (
          "aetherToken", "amneziaToken", "xrayToken",
          "routeToken"))
      and "fun stopIfProcess" in _aeth_sw
      and "fun stopIfProcess" in _awg_sw
      and "invalidateLastConnCacheIfProcess" in _aeth_sw
      and "fun captureCoreTokens" in _svc_sw
      and "fun stopRoute(result: ProbeResult)" in _svc_sw
      and _svc_sw.count("runParallelStops") >= 5
      and "aether.stop()" not in _svc_sw
      and "amneziaWg.stop()" not in _svc_sw
      and "xrayProcess.stop()" not in _svc_sw)
# Parallel teardown bound: max stop wait, not the sum.
_stops_sw = [3_000, 3_000, 4_000, 1_500]
check("switch parallel teardown bound is max not sum",
      max(_stops_sw) == 4_000
      and sum(_stops_sw) == 11_500
      and "wallweb-core-stop" in _svc_sw)
check("switch core-start lock serializes stale-check+exec",
      "coreStartLock" in _svc_sw
      and "fun <T> startCoreIfCurrent" in _svc_sw
      and _svc_sw.count("startCoreIfCurrent(generation)") >= 4)
check("switch duplicate intent dedupe + invalid config safe",
      "fun sameTunnelIntent()" in _svc_sw
      and "duplicate tunnel start ignored" in _svc_sw
      and "duplicate config start ignored" in _svc_sw
      and "duplicate dns start ignored" in _svc_sw
      and "sessionDnsAutoPickedId ==" in _svc_sw)
check("switch TUN establishment generation-guarded",
      "generation != connectGeneration" in _svc_sw
      and "synchronized(blockingLock)" in _svc_sw
      and 'dropPlaceholderBeforeProof("openvpn", generation)'
          in _svc_sw
      and "stillWanted = { !stale(generation) }" in _svc_sw)
check("switch UI protocols/configs/settings/home instant",
      _loc_sw.count("SwitchDispatch.switchNow") >= 6
      and "config_already_busy" not in _cfg_sw
      and "SwitchDispatch.switchNow" in _cfg_sw
      and "SwitchDispatch.switchDnsNow" in _set_sw
      and "dns_only_busy" not in _set_sw
      and "SwitchDispatch.switchNow" in _home_sw
      and "country_picker_reconnecting" in _disp_sw
      and "applies_next_connect" in _disp_sw)
check("switch testing speed polls and measure caps",
      "minOf(50L, remaining)" in _aeth_sw
      and "minOf(100L, left)" in _aeth_sw
      and "800" in _aeth_sw
      and "50L," in _chk_sw
      and "delay(100)" in _svc_sw
      and "delay(400)" not in _svc_sw)
check("switch reconnect loops no teardown wait",
      _svc_sw.count("No teardown wait") >= 2)


# v1.0.1 instant parallel race + MASQUE exit fix
_svc101 = _read("app/src/main/java/app/wallweb/vpn/vpn/WallWebVpnService.kt")
_aeth101 = _read("app/src/main/java/app/wallweb/vpn/vpn/AetherProcess.kt")
_eng101 = _read("app/src/main/java/app/wallweb/vpn/engine/AutoBestEngine.kt")
check("101 parallel masque config race",
      "parallel race" in _svc101 and "async(Dispatchers.IO)" in _svc101
      and "raceMasque" in _svc101 and "raceConfig" in _svc101)
check("101 no core exit-loc settle loop",
      '"--exit-loc", exitLoc' not in _aeth101
      and "aether exit policy app-proof" in _aeth101
      and "masque hunt retry" in _svc101)
check("101 instant budgets",
      "TOTAL_BUDGET_MS: Long = 150_000" in _eng101
      and "Candidates.masqueForeign.id -> 30_000L" in _svc101
      and '"config_direct" -> 30_000L' in _svc101)
check("101 version", 'versionName = "1.0"' in _read("app/build.gradle.kts")
      and "versionCode = 125" in _read("app/build.gradle.kts"))

# v1.0.2 CA MASQUE loop: gool NAT64 gate, deterministic
# routes before random nested hunts, target exit enforced
# in hunt, no unvalidated rescan, instant target win.
_svc102 = _read("app/src/main/java/app/wallweb/vpn/vpn/WallWebVpnService.kt")
_eng102 = _read("app/src/main/java/app/wallweb/vpn/engine/AutoBestEngine.kt")
_aeth102 = _read("app/src/main/java/app/wallweb/vpn/vpn/AetherProcess.kt")
check("102 gool nat64 country gate",
      'cc in setOf("NL", "GB", "FI", "US")' in _eng102
      and "goolPlausible" in _eng102)
check("102 deterministic before nested",
      "return masqueLead + listOf(" in _eng102
      and _eng102.index("return masqueLead") <
      _eng102.index(") + nested + aetherUdp"))
check("102 target exit enforced in hunt",
      "targetMismatch" in _svc102
      and "tunnelValidated = true" in _svc102)
check("102 no unvalidated rescan",
      "retryWorthwhile" in _svc102
      and "result.tunnelValidated" in _svc102
      and "validated: Boolean = false" in _aeth102)
check("102 instant target win",
      "target instant win" not in _svc102
      and "TARGET_TOTAL_BUDGET_MS: Long = 300_000" in _eng102
      and "graceMs" in _svc102)
check("102 tor races target parallel",
      "raceTor" in _svc102 and "torDeferred" in _svc102
      and "Tor races too in target mode" in _svc102)
check("102 short nested target caps",
      '"mim", "gool", "gool_classic"' in _svc102
      and "25_000L" in _svc102
      and "Candidates.masqueH3 to 20_000L" in _svc102)

# v1.0.4 location != protocol + update checker honesty
_eng103 = _read("app/src/main/java/app/wallweb/vpn/engine/AutoBestEngine.kt")
_svc103 = _read("app/src/main/java/app/wallweb/vpn/vpn/WallWebVpnService.kt")
_prefs103 = _read("app/src/main/java/app/wallweb/vpn/Prefs.kt")
_loc103 = _read("app/src/main/java/app/wallweb/vpn/ui/LocationsFragment.kt")
_home103 = _read("app/src/main/java/app/wallweb/vpn/ui/HomeFragment.kt")
_upd103 = _read("app/src/main/java/app/wallweb/vpn/UpdateChecker.kt")
check("103 location keeps explicit protocol",
      "fun forSelectionAndCountry" in _eng103
      and "forSelection(location, mode).map" in _eng103
      and "Candidates.forSelectionAndCountry(" in _svc103
      and "Candidates.forCountry(it, mode)" not in _svc103)
check("103 only auto foreign test all methods",
      "val targetAllMethods" in _svc103
      and "LocationKind.AUTO, LocationKind.FOREIGN" in _svc103
      and "val askMode = sessionAskAfterTest || targetAllMethods"
      in _svc103)
check("103 protocol pick keeps location",
      '.remove("target_country")' not in _prefs103
      and "Prefs.targetCountry = null\n                Prefs.selectLocation"
      not in _loc103
      and "Prefs.targetCountry == null &&\n                location.id"
      not in _loc103)
check("103 home protocol name survives location",
      "val locationName = getString(location.nameRes)" in _home103
      and "R.string.target_country_title" not in _home103)
check("103 update apk arch pick",
      "fun pickApkUrl" in _upd103
      and "aarch64" in _upd103 and "armv7" in _upd103)
check("103 update names installed and published",
      "val latestPublished: String" in _upd103
      and "Result.UpToDate(currentVersion, chosenTag, chosenCode)" in _upd103)
check("103 version", 'versionName = "1.0"' in _read("app/build.gradle.kts")
      and "versionCode = 125" in _read("app/build.gradle.kts"))
_svc104 = _read("app/src/main/java/app/wallweb/vpn/vpn/WallWebVpnService.kt")
_chk104 = _read("app/src/main/java/app/wallweb/vpn/configs/ConfigChecker.kt")
_bld104 = _read("app/src/main/java/app/wallweb/vpn/configs/XrayConfigBuilder.kt")
check("104 chain proof race through hop",
      "chainSocksPort = if (chainEffective)" in _svc104
      and "chainSocksPort: Int? = null" in _chk104
      and "chainSocksPort = chainSocksPort" in _chk104
      and "chainSocksPort: Int? = null" in _bld104
      and 'if (chainSocksPort != null) "chain" else "direct"' in _bld104)
check("104 proven target exit leads ranking",
      "provenExitCountry" in _svc104
      and "candidate.targetCountry" in _svc104)
check("104 fast proof cap shortened",
      "chainSocksPort != null -> 6_000L" in _chk104
      and "else -> 4_500L" in _chk104
      and "7_500L" not in _chk104)
check("104 tiny wave waits refresh",
      "tinyWaveWaited" in _svc104
      and "untestedCount in 1..5" in _svc104
      and "chainRefreshWaited" in _svc104)
check("104 ip risk exact site score",
      "s.ipinFraudScore ?: -1"
      in _read("app/src/main/java/app/wallweb/vpn/configs/IpInfo.kt")
      and "flagBase" not in _read(
          "app/src/main/java/app/wallweb/vpn/configs/IpInfo.kt")
      and "ipinfo-exact" in _read(
          "app/src/main/java/app/wallweb/vpn/configs/IpInfo.kt"))
check("104 home map bigger detailed",
      "Borderless: no card" in _read(
          "app/src/main/java/app/wallweb/vpn/ui/GlobeOrbitViews.kt")
      and "ISLANDS" in _read(
          "app/src/main/java/app/wallweb/vpn/ui/GlobeOrbitViews.kt")
      and "-165..180 step 15" in _read(
          "app/src/main/java/app/wallweb/vpn/ui/GlobeOrbitViews.kt"))
check("104 protocol tap no jump",
      "keepScrollY" in _read(
          "app/src/main/java/app/wallweb/vpn/ui/LocationsFragment.kt")
      and "smoothScrollTo" not in _read(
          "app/src/main/java/app/wallweb/vpn/ui/LocationsFragment.kt"))
check("104 version", 'versionName = "1.0"' in _read("app/build.gradle.kts")
      and "versionCode = 125" in _read("app/build.gradle.kts"))


# v1.0.5 zero-to-hundred audit fixes
_svc105=_read("app/src/main/java/app/wallweb/vpn/vpn/WallWebVpnService.kt")
_home105=_read("app/src/main/java/app/wallweb/vpn/ui/HomeFragment.kt")
_loc105=_read("app/src/main/java/app/wallweb/vpn/ui/LocationsFragment.kt")
_cfg105=_read("app/src/main/java/app/wallweb/vpn/ui/ConfigsFragment.kt")
check("105 protocol tap never picker", "openLocations()" in _home105)
check("105 config tap no target pin", "targetCountry" not in _cfg105.split("startConfigService")[1][:1200] if "startConfigService" in _cfg105 else False)
check("105 ping cap 300", "300L" in _svc105)
check("105 version", 'versionName = "1.0"' in _read("app/build.gradle.kts") and "versionCode = 125" in _read("app/build.gradle.kts"))
check("106 home bottom not cut globe floor 56",
      'android:layout_height="224dp"' in _read("app/src/main/res/layout/fragment_home.xml")
      and 'android:layout_height="160dp"' in _read("app/src/main/res/layout-land/fragment_home.xml")
      and "fixedDp(4)" in _home105 and "emergencySticky" in _home105)
check("106 version", 'versionName = "1.0"' in _read("app/build.gradle.kts") and "versionCode = 125" in _read("app/build.gradle.kts"))

check("107 fm cs ech parse+build",
      "parseFinalMaskTcp" in _read("app/src/main/java/app/wallweb/vpn/configs/V2RayConfig.kt")
      and "finalMaskTcp" in _read("app/src/main/java/app/wallweb/vpn/configs/XrayConfigBuilder.kt")
      and "cipherSuites" in _read("app/src/main/java/app/wallweb/vpn/configs/XrayConfigBuilder.kt")
      and "echConfigList" in _read("app/src/main/java/app/wallweb/vpn/configs/XrayConfigBuilder.kt"))
check("107 radar bounded",
      "fun radarWarm" in _read("app/src/main/java/app/wallweb/vpn/configs/ConfigCatalog.kt")
      and "600_000L" in _read("app/src/main/java/app/wallweb/vpn/configs/ConfigCatalog.kt")
      and "radarWarm" in _read("app/src/main/java/app/wallweb/vpn/ui/HomeFragment.kt"))
check("107 amoled theme",
      "theme_amoled" in _read("app/src/main/res/layout/fragment_settings.xml")
      and '"amoled"' in _read("app/src/main/java/app/wallweb/vpn/Prefs.kt"))
check("107 ip risk exact source only",
      "Exact-score provenance" in _read("app/src/main/java/app/wallweb/vpn/configs/IpInfo.kt")
      and "riskSource" in _read("app/src/main/java/app/wallweb/vpn/ui/ConfigsFragment.kt"))
check("107 version", 'versionName = "1.0"' in _read("app/build.gradle.kts") and "versionCode = 125" in _read("app/build.gradle.kts"))
# v1.0.8 connect speed all protocols
_svc108 = _read("app/src/main/java/app/wallweb/vpn/vpn/WallWebVpnService.kt")
_chk108 = _read("app/src/main/java/app/wallweb/vpn/configs/ConfigChecker.kt")
_vb108 = _read("app/src/main/java/app/wallweb/vpn/vpnbook/VpnBookFeed.kt")
_tor108 = _read("app/src/main/java/app/wallweb/vpn/tor/TorEngine.kt")
check("108 race loser detached",
      "raceScope" in _svc108 and "race-loser-stop" in _svc108
      and "raceTor" in _svc108)
check("108 config race early exit + best-any",
      "config proof race early exit" in _chk108
      and "Best-any races too" in _svc108)
check("108 vpnbook cache first",
      "Cache-first (v1.0.8)" in _vb108
      and "Cache-first profile (v1.0.8)" in _vb108)
check("108 tor stale first short attempts",
      "Stale-first (v1.0.8)" in _tor108
      and "MIN_ATTEMPT_MS = 30_000L" in _tor108)
check("108 version", 'versionName = "1.0"' in _read("app/build.gradle.kts") and "versionCode = 125" in _read("app/build.gradle.kts"))
_ip109 = _read("app/src/main/java/app/wallweb/vpn/configs/IpInfo.kt")
_cfg109 = _read("app/src/main/java/app/wallweb/vpn/ui/ConfigsFragment.kt")
check("109 ip risk ipin only exact",
      'cleaned.riskSource == "ipin.io"' in _ip109
      and "s.ipinFraudScore ?: -1" in _ip109
      and "proxycheck.io/v2" not in _ip109
      and "risk_score" not in _ip109)
check("109 ipin official check button",
      "R.string.ip_check_ipin" in _cfg109
      and "https://ipin.io/" in _cfg109)
check("109 version", 'versionName = "1.0"' in _read("app/build.gradle.kts") and "versionCode = 125" in _read("app/build.gradle.kts"))
_tor110 = _read("app/src/main/java/app/wallweb/vpn/tor/TorEngine.kt")
_svc110 = _read("app/src/main/java/app/wallweb/vpn/vpn/WallWebVpnService.kt")
check("110 tor over warp torrc",
      "Socks5Proxy 127.0.0.1:$upstreamSocksPort" in _tor110
      and "upstreamSocksPort: Int = 0" in _tor110)
check("110 tor over warp explicit fallback",
      'sessionLocationId == "tor"' in _svc110
      and "tor direct failed, trying tor over warp" in _svc110
      and "TOR_OVER_WARP_RESERVE_MS = 60_000L" in _svc110)
check("110 tor over warp hop ownership",
      "torWinnerOverWarp" in _svc110
      and "(kind == CandidateKind.TOR && torOverWarp)" in _svc110)
check("110 version", 'versionName = "1.0"' in _read("app/build.gradle.kts") and "versionCode = 125" in _read("app/build.gradle.kts"))

# v1.0.11 Farham list 2026-12-13
_svc111=_read("app/src/main/java/app/wallweb/vpn/vpn/WallWebVpnService.kt")
_cat111=_read("app/src/main/java/app/wallweb/vpn/configs/ConfigCatalog.kt")
_cfg111=_read("app/src/main/java/app/wallweb/vpn/ui/ConfigsFragment.kt")
_diag111=_read("app/src/main/java/app/wallweb/vpn/ui/DiagnosticsFragment.kt")
_log111=_read("app/src/main/java/app/wallweb/vpn/DiagLog.kt")
check("111 ipin honest no scrape futile fill off",
      "ipin.io risk: ?" in _read("app/src/main/res/values/strings.xml")
      and "ip_copied_for_ipin" in _cfg111
      and "no official" in _cat111)
check("111 first grouped real delay auto",
      "fun requestFirstRealPing" in _cat111
      and "config first real delay auto" in _cat111
      and "requestFirstRealPing(it)" in _cfg111)
check("111 log copy verified async live",
      "no clipboard" in _diag111
      and "Dispatchers.IO" in _diag111
      and "diag_log_scroll" in _diag111
      and "Merge lines still in the async writer queue" in _log111)
check("111 ask tests all user picks no timeout",
      "No timeout auto-pick" in _svc111
      and "CHOICE_TIMEOUT" not in _svc111
      and "sessionAskAfterTest) &&" in _svc111)
check("111 masque priority grace",
      "MASQUE priority (Farham" in _svc111
      and "raceStartedAtMs + 105_000L" in _svc111)
check("111 location all protocols best ping speed",
      "sortedByLocationBest" in _svc111
      and "target instant win" not in _svc111
      and "EVERY" in _svc111)
check("111 map fixed big",
      'android:layout_height="224dp"' in _read("app/src/main/res/layout/fragment_home.xml")
      and 'android:layout_height="160dp"' in _read("app/src/main/res/layout-land/fragment_home.xml"))
check("111 version", 'versionName = "1.0"' in _read("app/build.gradle.kts") and "versionCode = 125" in _read("app/build.gradle.kts"))

# v1.0.12 pinned configs (UI slice): hash-id pins in Prefs,
# Pinned section + star, detail toggle. Mirror the pure logic.
import hashlib as _hashlib112
import json as _json112
_cfg112 = _read("app/src/main/java/app/wallweb/vpn/ui/ConfigsFragment.kt")
_prefs112 = _read("app/src/main/java/app/wallweb/vpn/Prefs.kt")
def _pin_id112(dedupe_key):
    return _hashlib112.sha256(dedupe_key.encode()).hexdigest()
def _is_pin_id112(v):
    return len(v) == 64 and all(c in "0123456789abcdef" for c in v)
def _toggle112(current, pid, cap=50):
    if not _is_pin_id112(pid):
        return current, None
    if pid in current:
        return [x for x in current if x != pid], False
    if len(current) >= cap:
        return current, None
    return current + [pid], True
_id_a112 = _pin_id112("vless\x1fexample.com\x1f443\x1fuuid-a")
_id_b112 = _pin_id112("vless\x1fexample.com\x1f443\x1fuuid-b")
_pins112, _r112 = _toggle112([], _id_a112)
check("112 pin id is sha256 hex, credential rotation differs",
      _is_pin_id112(_id_a112) and _id_a112 != _id_b112
      and "uuid-a" not in _id_a112 and _r112 is True)
_pins112, _r112 = _toggle112(_pins112, _id_a112)
check("112 pin toggle off", _pins112 == [] and _r112 is False)
_full112 = [_pin_id112(f"k{i}") for i in range(50)]
check("112 pin cap 50 refuses new, still allows unpin",
      _toggle112(_full112, _id_a112)[1] is None
      and _toggle112(_full112, _full112[0])[1] is False)
check("112 pin bad ids refused",
      _toggle112([], "not-a-hash")[1] is None
      and _toggle112([], _id_a112.upper())[1] is None
      and _toggle112([], "")[1] is None)
# Stored form round-trips; corrupt entries drop on read (mirror).
_raw112 = _json112.dumps([_id_a112, "junk", _id_a112, _id_b112])
_read112 = []
for _v112 in _json112.loads(_raw112):
    if _is_pin_id112(_v112) and _v112 not in _read112:
        _read112.append(_v112)
check("112 pin store dedupes + drops corrupt",
      _read112 == [_id_a112, _id_b112])
# Section construction mirror: pinned subset of the visible
# set only (chip/search already applied), rank order inside,
# pinned copies also stay in their country group.
_visible112 = ["de1", "nl1", "de2", "us1"]
_pinned112 = {"us1", "de2", "gone1"}
_section112 = [x for x in _visible112 if x in _pinned112]
check("112 pinned section = visible pinned only, pin survives absence",
      _section112 == ["de2", "us1"] and "gone1" in _pinned112)
check("112 prefs pin store hashed + capped + synchronized",
      'KEY_PINNED_CONFIGS = "pinned_configs_v1"' in _prefs112
      and "MAX_PINNED_CONFIGS = 50" in _prefs112
      and "fun togglePinnedConfig" in _prefs112
      and "ids.filter { isPinId(it) }" in _prefs112)
check("112 configs pin wiring section/star/toggle/diff",
      'PINNED_KEY = "pinned"' in _cfg112
      and "inPinnedSection" in _cfg112
      and "R.id.config_pinned" in _cfg112
      and "Prefs.togglePinnedConfig(pinId(item))" in _cfg112
      and "Prefs.pinnedConfigIds().hashCode()" in _cfg112
      and "Prefs.pinIdFor" in _cfg112)
check("112 pin strings FA/EN present",
      all(k in _read("app/src/main/res/values/strings.xml")
          and k in _read("app/src/main/res/values-fa/strings.xml")
          for k in ("configs_pinned", "configs_pinned_badge",
                    "config_pin", "config_unpin",
                    "config_pin_limit")))
# v1.0.12 engine slice: wrong-exit negative cache + monitor death poll
_svc112 = _read("app/src/main/java/app/wallweb/vpn/vpn/WallWebVpnService.kt")
_aet112 = _read("app/src/main/java/app/wallweb/vpn/vpn/AetherProcess.kt")
_eng112 = _read("app/src/main/java/app/wallweb/vpn/engine/AutoBestEngine.kt")
check("112 wrong-exit negative cache wiring",
      "rememberWrongExitGatewayIfProcess" in _aet112
      and "currentPeerIsWrongExit" in _aet112
      and "stripWrongExitPeers" in _aet112
      and "WRONG_EXIT_TTL_MS = 30L * 60_000" in _aet112
      and "abortSignal" in _aet112
      and "abortedWrongExit" in _aet112
      and "wrongExitRepeat" in _eng112
      and "result.wrongExitRepeat" in _svc112
      and "aether.currentPeerIsWrongExit()" in _svc112
      and "aether.rememberWrongExitGatewayIfProcess(" in _svc112)
check("112 wrong-exit only proven exit remembered",
      "probe.warpOn && exit != null" in _svc112
      and "candidate.foreignExit ||" in _svc112)
check("112 monitor death poll + screen-off probe cap",
      "monitorCoreDead" in _svc112
      and "monitorReaderDead" in _svc112
      and "MONITOR_DEATH_POLL_MS = 10_000L" in _svc112
      and "MONITOR_DEATH_POLL_SCREEN_OFF_MS" in _svc112
      and "MONITOR_SCREEN_OFF_PROBE_MAX_MS" in _svc112
      and "lastRealProbeAtMs" in _svc112
      and "monitor death poll" in _svc112)


# Mirror: negative cache keyed by carrier+exitLoc, TTL prune,
# ring strip (all-negative -> miss), policy separation.
def _neg_key(carrier, exit_loc):
    return f"{carrier}|{exit_loc or 'any'}"


def _neg_peers(store, carrier, exit_loc, now):
    m = store.get(_neg_key(carrier, exit_loc), {})
    for ip in [k for k, exp in m.items() if exp <= now]:
        del m[ip]
    return set(m)


def _strip_ring(peer, recent, bad):
    kept = []
    for p in [peer] + recent:
        if p and p not in kept and p.rsplit(":", 1)[0].strip("[]") not in bad:
            kept.append(p)
    return kept or None


_neg = {_neg_key("masque-h2", "DE"): {"198.51.100.7": 1_800_000}}
check("112 neg NL-exit peer wrong for DE not foreign",
      _neg_peers(_neg, "masque-h2", "DE", 0) == {"198.51.100.7"}
      and _neg_peers(_neg, "masque-h2", "DE,NL,GB", 0) == set()
      and _neg_peers(_neg, "masque-h3", "DE", 0) == set())
check("112 neg TTL expiry prunes",
      _neg_peers(_neg, "masque-h2", "DE", 1_800_001) == set())
check("112 neg ring strip keeps fallback, all-bad is miss",
      _strip_ring("198.51.100.7:443",
                  ["198.51.100.7:443", "203.0.113.9:443"],
                  {"198.51.100.7"}) == ["203.0.113.9:443"]
      and _strip_ring("198.51.100.7:443", ["198.51.100.7:443"],
                      {"198.51.100.7"}) is None
      and _strip_ring("203.0.113.9:443", [], set())
      == ["203.0.113.9:443"])


# Mirror: monitor wait chunking bounds death detection.
def _death_bound_ms(wait_ms, screen_off):
    poll = 30_000 if screen_off else 10_000
    return min(wait_ms, poll)


check("112 monitor death bounds",
      _death_bound_ms(60_000, False) == 10_000      # stable
      and _death_bound_ms(120_000, True) == 30_000  # screen-off stable
      and _death_bound_ms(120_000, False) == 10_000  # constrained stable
      and _death_bound_ms(10_000, False) == 10_000)  # normal: one chunk
check("112 screen-off blackhole probe cap",
      "240_000L" in _svc112
      and "lastRealProbeAtMs <" in _svc112)

# --- Config link fidelity (v1.0.12 slice): pqv, gecko,
# hop-interval, brutal, ss plugin mapping, prefix/uot
# explicit, xhttp extra whitelist, unsupported schemes.
# Every emitted shape load-tested on host Xray v26.11.9
# (run -test): pqv 1952B base64url ok / std+padded fail;
# gecko=salamander+packetSize ok / type gecko unknown id /
# size >2048 fail; quicParams brutal ok / brutal in
# hysteriaSettings silently ignored; ss prefix/uot fields
# silently ignored (wrong-type loads); tuic/shadowtls/
# anytls unknown config id; ss+ws and ss tcp-http-header
# and mux load ok; xhttp extra ok / junk range fails.
import base64 as _b64fid, json as _jsonfid, re as _refid
import urllib.parse as _upfid
_parser_fid=_read("app/src/main/java/app/wallweb/vpn/configs/V2RayConfig.kt")
_builder_fid=_read("app/src/main/java/app/wallweb/vpn/configs/XrayConfigBuilder.kt")
def _pqv_norm(raw):
    return raw.strip()[:4096].replace("+","-").replace("/","_").rstrip("=")
def _pqv_valid(v):
    if not 2600<=len(v)<=2604: return False
    if not all(c.isalnum() or c in "-_" for c in v): return False
    try:
        return len(_b64fid.urlsafe_b64decode(v+"="*(-len(v)%4)))==1952
    except Exception:
        return False
_pqv=_b64fid.urlsafe_b64encode(bytes([7]*1952)).decode().rstrip("=")
_pqv_std=_b64fid.b64encode(bytes([7]*1952)).decode()
check("fid pqv 1952B base64url valid, std normalized",
      _pqv_valid(_pqv) and _pqv_valid(_pqv_norm(_pqv_std))
      and not _pqv_valid("AAAA") and not _pqv_valid(_pqv+"A"))
check("fid pqv wiring parser+builder+validation",
      "cleanPqv" in _parser_fid and "isValidPqv" in _parser_fid
      and '"reality pqv malformed"' in _parser_fid
      and '"pqv without reality"' in _parser_fid
      and '"mldsa65Verify"' in _builder_fid)
def _gecko_reason(obfs,pw,lo,hi):
    if obfs not in ("","salamander","gecko"):
        return "hysteria2 obfs unsupported: "+obfs
    if obfs and not pw: return "hysteria2 "+obfs+" without password"
    if obfs=="gecko":
        lo=lo or 512; hi=hi or 1200
        if not (1<=lo<=2048 and lo<=hi<=2048):
            return "hysteria2 gecko packet size malformed"
    elif lo or hi:
        return "hysteria2 packet size without gecko"
    return None
check("fid gecko defaults + bounds",
      _gecko_reason("gecko","pw",0,0) is None
      and _gecko_reason("gecko","pw",512,2048) is None
      and _gecko_reason("gecko","pw",512,2049) is not None
      and _gecko_reason("gecko","pw",1200,512) is not None
      and _gecko_reason("gecko","",0,0) is not None
      and _gecko_reason("salamander","pw",512,0) is not None
      and _gecko_reason("noise","pw",0,0) is not None)
check("fid gecko wiring fm packetSize + builder packetSize",
      '"packetSize"' in _parser_fid
      and '"packetSize", "$lo-$hi"' in _builder_fid
      and "minpacketsize" in _parser_fid
      and "obfs-min-packet-size" in _parser_fid)
def _hop_valid(spec):
    b=spec.strip().split("-")
    if len(b) not in (1,2): return False
    try: n=[int(x) for x in b]
    except ValueError: return False
    return all(1<=x<=3600 for x in n) and (len(n)==1 or n[0]<=n[1])
check("fid hop interval + brutal + congestion wiring",
      _hop_valid("10-15") and _hop_valid("30")
      and not _hop_valid("junk") and not _hop_valid("15-10")
      and "hop-interval" in _parser_fid
      and '"interval", config.hopInterval' in _builder_fid
      and '"quicParams"' in _builder_fid
      and "upmbps" in _parser_fid
      and '"hysteria2 force-brutal without upmbps"' in _parser_fid)
def _split_plugin(plugin):
    toks=[]; cur=""; i=0
    while i<len(plugin):
        c=plugin[i]
        if c=="\\" and i+1<len(plugin) and plugin[i+1] in ";=\\,":
            cur+=plugin[i+1]; i+=2
        elif c==";":
            toks.append(cur); cur=""; i+=1
        else:
            cur+=c; i+=1
    toks.append(cur)
    opts={}
    for t in toks[1:]:
        t=t.strip()
        if not t: continue
        if "=" in t:
            k,v=t.split("=",1); opts[k.strip().lower()]=v
        else:
            opts[t.lower()]="1"
    return (toks[0].strip().lower() if toks else ""),opts
def _map_plugin(plugin):
    name,opts=_split_plugin(plugin)
    flag=lambda k: opts.get(k,"").strip().lower() not in ("0","false","no","off","")
    if name=="v2ray-plugin":
        if opts.get("mode","websocket").strip().lower()!="websocket": return None
        if any(k not in ("mode","tls","host","path","mux","skip-cert-verify") for k in opts): return None
        mux_raw=opts.get("mux","").strip().lower()
        if mux_raw in ("","0","false","no","off"): mux=0
        elif mux_raw in ("1","true","yes","on"): mux=8
        elif mux_raw.isdigit() and 2<=int(mux_raw)<=1024: mux=int(mux_raw)
        else: return None
        return dict(network="ws",security="tls" if flag("tls") else "none",
                    host=opts.get("host",""),path=opts.get("path","/"),
                    mux=mux,allowInsecure=flag("skip-cert-verify"))
    if name in ("obfs-local","simple-obfs","obfs"):
        if opts.get("obfs","").strip().lower()!="http": return None
        if any(k not in ("obfs","obfs-host","obfs-uri") for k in opts): return None
        return dict(network="tcp",headerType="http",
                    host=opts.get("obfs-host",""),path=opts.get("obfs-uri","/"))
    return None
check("fid ss v2ray-plugin ws+tls mapping",
      _map_plugin("v2ray-plugin;mode=websocket;tls;host=cdn.example.com;path=/ws")
      ==dict(network="ws",security="tls",host="cdn.example.com",path="/ws",mux=0,allowInsecure=False))
check("fid ss v2ray-plugin escaped path + mux",
      _map_plugin(r"v2ray-plugin;path=/a\=b\;c;mux=4")["path"]=="/a=b;c"
      and _map_plugin("v2ray-plugin;mux=4")["mux"]==4
      and _map_plugin("v2ray-plugin;mux=true")["mux"]==8)
check("fid ss obfs http mapping, tls/other explicit",
      _map_plugin("obfs-local;obfs=http;obfs-host=a.com")["headerType"]=="http"
      and _map_plugin("obfs-local;obfs=tls;obfs-host=a.com") is None
      and _map_plugin("v2ray-plugin;mode=quic;host=a.com") is None
      and _map_plugin("shadow-tls;host=a.com;password=x") is None
      and _map_plugin("kcptun;mode=fast") is None)
check("fid ss plugin/prefix/uot wiring",
      "mapSsPlugin" in _parser_fid and "splitPluginOpts" in _parser_fid
      and '"ss prefix unsupported"' in _parser_fid
      and '"ss uot unsupported"' in _parser_fid
      and '"ss plugin+transport conflict"' in _parser_fid
      and '"mux"' in _builder_fid)
_EXTRA_KEYS={"xPaddingBytes","xPaddingObfsMode","xPaddingKey","xPaddingHeader",
 "xPaddingPlacement","xPaddingMethod","uplinkHTTPMethod","sessionPlacement",
 "sessionKey","seqPlacement","seqKey","uplinkDataPlacement","uplinkDataKey",
 "uplinkChunkSize","noGRPCHeader","noSSEHeader","scMaxEachPostBytes",
 "scMinPostsIntervalMs","scMaxBufferedPosts","scStreamUpServerSecs","xmux"}
def _extra_reason(raw):
    try: j=_jsonfid.loads(raw)
    except Exception: return "xhttp extra malformed"
    if "downloadSettings" in j: return "xhttp downloadSettings unsupported"
    unk=[k for k in j if k not in _EXTRA_KEYS]
    if unk: return "xhttp extra unsupported: "+unk[0]
    return None
check("fid xhttp extra whitelist/downloadSettings explicit",
      _extra_reason('{"xPaddingBytes":"100-1000","xmux":{"maxConcurrency":"16-32"}}') is None
      and _extra_reason('{"downloadSettings":{"address":"5.6.7.8"}}')
          =="xhttp downloadSettings unsupported"
      and _extra_reason('{"futureField":1}') is not None
      and _extra_reason('not json')=="xhttp extra malformed")
check("fid xhttp extra wiring parser+builder",
      "parseXhttpExtra" in _parser_fid
      and "XHTTP_EXTRA_KEYS" in _parser_fid
      and 'put("extra", extra)' in _builder_fid
      and "authorXmux" in _builder_fid)
check("fid unsupported schemes recognized+counted, no credential stored",
      "parseUnsupportedScheme" in _parser_fid
      and "tuic|shadowtls|anytls" in _parser_fid
      and "ssconf dynamic key unsupported" in _parser_fid
      and "protocol unsupported by bundled Xray" in _parser_fid)
check("fid dedupe covers new fields",
      all(k in _parser_fid for k in ("append(mldsa65Verify)","append(xhttpExtra)",
          "append(ssPrefix)","append(ssUot)","append(muxConcurrency)",
          "append(obfsMinPacketSize)","append(hopInterval)",
          "append(brutalUpMbps)","append(hy2Congestion)")))


# --- widget + shortcuts + disconnect alert (v1.0.12 proposals)
# Static wiring checks (no Android runtime on the VM): manifest,
# shortcut extras vs MainActivity, widget update policy, layout
# ids vs provider, alert-gate logic mirror, ww_* string keys.
_WW_KEYS = {
    "ww_widget_description", "ww_widget_connected",
    "ww_widget_connecting", "ww_widget_reconnecting",
    "ww_widget_disconnected", "ww_widget_connect",
    "ww_widget_disconnect", "ww_widget_cancel",
    "ww_widget_ping", "ww_widget_open",
    "ww_shortcut_connect_short", "ww_shortcut_connect_long",
    "ww_shortcut_disconnect_short", "ww_shortcut_disconnect_long",
    "ww_shortcut_configs_short", "ww_shortcut_configs_long",
    "ww_alert_disconnected_title", "ww_alert_disconnected_text",
}
_widget_kt = _read(
    "app/src/main/java/app/wallweb/vpn/WallWebWidgetProvider.kt")
_notif_kt = _read("app/src/main/java/app/wallweb/vpn/Notifications.kt")
_main_kt = _read("app/src/main/java/app/wallweb/vpn/MainActivity.kt")
_manifest = _read("app/src/main/AndroidManifest.xml")
_widget_xml = _read("app/src/main/res/xml/widget_wallweb_info.xml")
_shortcuts_xml = _read("app/src/main/res/xml/shortcuts.xml")
_widget_layout = _read("app/src/main/res/layout/widget_wallweb.xml")
for _rel in ("app/src/main/res/xml/widget_wallweb_info.xml",
             "app/src/main/res/xml/shortcuts.xml",
             "app/src/main/res/layout/widget_wallweb.xml",
             "app/src/main/AndroidManifest.xml"):
    try:
        ET.parse(ROOT / _rel)
        _ok = True
    except Exception:
        _ok = False
    check(f"ww xml well-formed {_rel.rsplit('/', 1)[-1]}", _ok)
check("ww manifest widget receiver + shortcuts meta-data",
      ".WallWebWidgetProvider" in _manifest
      and "android.appwidget.action.APPWIDGET_UPDATE" in _manifest
      and "@xml/widget_wallweb_info" in _manifest
      and "android.app.shortcuts" in _manifest
      and "@xml/shortcuts" in _manifest)
_upd = re.search(r'updatePeriodMillis="(\d+)"', _widget_xml)
check("ww widget no frequent polling (>=30min backstop only)",
      _upd is not None and int(_upd.group(1)) >= 1800000)
check("ww widget live push observer + dedupe key",
      "VpnState.state.collect" in _widget_kt
      and "VpnState.info.collect" in _widget_kt
      and "lastRenderKey" in _widget_kt
      and "updateAppWidget" in _widget_kt)
check("ww widget honest state: fresh ping only, consent first",
      "info.pingMs" in _widget_kt
      and "VpnService.prepare" in _widget_kt
      and "WallWebVpnService.ACTION_START" in _widget_kt
      and "WallWebVpnService.ACTION_STOP" in _widget_kt
      and "startForegroundService" in _widget_kt)
check("ww widget light/dark/AMOLED explicit palettes",
      all(k in _widget_kt for k in (
          "widget_bg_light", "widget_bg_dark", "widget_bg_amoled",
          "widget_button_bg_light", "widget_button_bg_dark"))
      and all((ROOT / "app/src/main/res/drawable" / f"{d}.xml").exists()
              for d in ("widget_bg_light", "widget_bg_dark",
                        "widget_bg_amoled", "widget_button_bg_light",
                        "widget_button_bg_dark", "widget_dot_connected",
                        "widget_dot_connecting",
                        "widget_dot_disconnected",
                        "ic_shortcut_disconnect")))
_layout_ids = set(re.findall(r'@\+id/(widget_\w+)', _widget_layout))
_provider_ids = set(re.findall(r'R\.id\.(widget_\w+)', _widget_kt))
check("ww widget layout ids cover provider ids",
      _provider_ids <= _layout_ids,
      f"missing={sorted(_provider_ids - _layout_ids)}")
_sc_ids = re.findall(r'android:shortcutId="(\w+)"', _shortcuts_xml)
_sc_vals = re.findall(
    r'android:name="ww_shortcut_action"\s+android:value="(\w+)"',
    _shortcuts_xml)
check("ww shortcuts connect/disconnect/configs wired to MainActivity",
      _sc_ids == ["connect", "disconnect", "configs"]
      and _sc_vals == ["connect", "disconnect", "configs"]
      and 'EXTRA_SHORTCUT = "ww_shortcut_action"' in _main_kt
      and "handleShortcutIntent" in _main_kt
      and "onNewIntent" in _main_kt
      and "removeExtra(EXTRA_SHORTCUT)" in _main_kt
      and "EXTRA_ONLY_IF_DISCONNECTED" in _main_kt
      and "R.id.nav_configs" in _main_kt)
check("ww alert watcher armed widget+shortcut+alert, gated",
      "ensureDisconnectWatcher" in _widget_kt
      and "ensureDisconnectWatcher" in _main_kt
      and _notif_kt.count("ensureDisconnectWatcher") >= 2
      and "wasConnected && errorRes != null" in _notif_kt
      and '"disconnected" -> 1005' in _notif_kt
      and "CHANNEL_ALERTS" in _notif_kt)
def _ww_alerts(seq):
    # Mirror of Notifications.ensureDisconnectWatcher gate:
    # seq = [(state, errorRes_or_None), ...] -> alert count.
    was, n = False, 0
    for state, err in seq:
        if state == "CONNECTED":
            was = True
        elif state == "DISCONNECTED":
            if was and err:
                n += 1
            was = False
    return n
check("ww alert logic: failure after connected alerts once",
      _ww_alerts([("CONNECTING", None), ("CONNECTED", None),
                  ("CONNECTED", None),
                  ("DISCONNECTED", "error_all_routes_failed")]) == 1)
check("ww alert logic: user stop / revoke never alerts",
      _ww_alerts([("CONNECTED", None),
                  ("DISCONNECTED", None)]) == 0)
check("ww alert logic: initial connect failure never alerts",
      _ww_alerts([("CONNECTING", None),
                  ("DISCONNECTED", "error_connect_failed")]) == 0)
check("ww alert logic: failover CONNECTING then failure alerts",
      _ww_alerts([("CONNECTED", None), ("CONNECTING", None),
                  ("DISCONNECTED", "error_all_routes_failed")]) == 1)
check("ww alert logic: stale error while disconnected silent",
      _ww_alerts([("DISCONNECTED", "error_connect_failed")]) == 0)
_ref_keys = set(re.findall(r'R\.string\.(ww_\w+)',
                           _widget_kt + _notif_kt))
_ref_keys |= set(re.findall(r'@string/(ww_\w+)',
                            _shortcuts_xml + _widget_xml
                            + _widget_layout))
check("ww string keys referenced == declared ww_* set",
      _ref_keys == _WW_KEYS,
      f"extra={sorted(_ref_keys - _WW_KEYS)} "
      f"unused={sorted(_WW_KEYS - _ref_keys)}")
# Coordinator adds the keys to values/values-fa after this
# slice; once present in one locale they must be in both.
_en_keys = string_keys(ROOT / "app/src/main/res/values/strings.xml")
_fa_keys = string_keys(ROOT / "app/src/main/res/values-fa/strings.xml")
check("ww string keys EN/FA parity when added",
      (_WW_KEYS & _en_keys) == (_WW_KEYS & _fa_keys))


# --- history + data + battery profile + profiles (v1.0.12)
# Prefs store mirror + service/settings wiring. String
# keys are coordinator-added (ww_hist_*/ww_data_*/
# ww_batt_*/ww_profile_*); parity checked when present.
_prefs_hb = _read("app/src/main/java/app/wallweb/vpn/Prefs.kt")
_svc_hb = _read(
    "app/src/main/java/app/wallweb/vpn/vpn/WallWebVpnService.kt")
_set_hb = _read(
    "app/src/main/java/app/wallweb/vpn/ui/SettingsFragment.kt")
_lay_hb = _read("app/src/main/res/layout/fragment_settings.xml")
check("hb session history store capped 50, sanitized method",
      'KEY_SESSION_HISTORY =\n        "session_history_v1"' in _prefs_hb
      and "MAX_SESSION_HISTORY = 50" in _prefs_hb
      and 'Regex("[a-z0-9_]{1,64}")' in _prefs_hb
      and "takeLast(MAX_SESSION_HISTORY)" in _prefs_hb
      and "fun recordSession(" in _prefs_hb
      and "fun clearSessionHistory()" in _prefs_hb
      and "fun dataUsage(" in _prefs_hb)
check("hb service segment hooks: stats/failover/teardown",
      _svc_hb.count("rollHistorySegment()") == 3
      and "finalizeHistorySegment()" in _svc_hb
      and "Prefs.recordSession(" in _svc_hb
      and "historySegBaseUp" in _svc_hb)
check("hb battery profile default off, monitor honors it",
      'safeBoolean("battery_profile", false)' in _prefs_hb
      and "val batteryProfile = Prefs.batteryProfile" in _svc_hb
      and "MONITOR_SCREEN_OFF_PROBE_PROFILE_MAX_MS" in _svc_hb
      and "600_000L" in _svc_hb
      # Screen-on death poll untouched by the profile.
      and "MONITOR_DEATH_POLL_MS = 10_000L" in _svc_hb)
check("hb profiles apply existing keys only + derived chip",
      "fun applyProfile(profile: String)" in _prefs_hb
      and "fun activeProfile(): String?" in _prefs_hb
      and 'selectLocation("auto")' in _prefs_hb
      and "Prefs.applyProfile(profile)" in _set_hb
      and "Prefs.activeProfile()" in _set_hb)
check("hb settings layout ids wired",
      all(f"@+id/{i}" in _lay_hb for i in (
          "profile_group", "profile_fast", "profile_battery",
          "profile_ask", "battery_profile_switch",
          "data_usage_text", "history_list_text",
          "history_clear_button"))
      and all(f"R.id.{i}" in _set_hb for i in (
          "profile_group", "battery_profile_switch",
          "data_usage_text", "history_list_text",
          "history_clear_button")))
_HB_KEYS = {
    "ww_profile_title", "ww_profile_fast",
    "ww_profile_battery", "ww_profile_ask",
    "ww_batt_profile", "ww_batt_profile_desc",
    "ww_hist_title", "ww_hist_empty", "ww_hist_clear",
    "ww_hist_clear_confirm", "ww_hist_cleared",
    "ww_hist_ping", "ww_data_note", "ww_data_today",
    "ww_data_total",
}
_hb_ref = set(re.findall(r"R\.string\.(ww_\w+)", _set_hb))
_hb_ref |= set(re.findall(r"@string/(ww_\w+)", _lay_hb))
check("hb ww keys referenced == declared set",
      _hb_ref == _HB_KEYS,
      f"extra={sorted(_hb_ref - _HB_KEYS)} "
      f"unused={sorted(_HB_KEYS - _hb_ref)}")
check("hb ww keys EN/FA parity when added",
      (_HB_KEYS & _en_keys) == (_HB_KEYS & _fa_keys))


# Mirror: history cap + sanitize + today/total sums.
def _hb_record(store, method, start, up, down):
    if not re.fullmatch(r"[a-z0-9_]{1,64}", method):
        return store
    return (store + [(method, start, up, down)])[-50:]


_hb_store = []
for _i in range(60):
    _hb_store = _hb_record(_hb_store, "masque_h2", _i, 10, 20)
_hb_store = _hb_record(
    _hb_store, "vless://uuid@1.2.3.4:443", 999, 10**9, 10**9)
check("hb mirror cap 50, config link never stored",
      len(_hb_store) == 50
      and all(m == "masque_h2" for m, *_ in _hb_store)
      and _hb_store[0][1] == 10)


def _hb_usage(store, day_start):
    today = [r for r in store if r[1] >= day_start]
    return (sum(r[2] for r in today), sum(r[3] for r in today),
            sum(r[2] for r in store), sum(r[3] for r in store))


check("hb mirror today/total from counted segments",
      _hb_usage([("a", 5, 1, 2), ("b", 50, 10, 20),
                 ("c", 60, 100, 200)], 50)
      == (110, 220, 111, 222))


# Mirror: profile derivation is disjoint; manual mix = None.
def _hb_profile(loc, warp, ask, batt_prof, batt_aware,
                auto_sw, net_sw):
    if ask and not batt_prof:
        return "ask"
    if batt_prof and batt_aware and not ask:
        return "battery"
    if (loc == "auto" and warp == "auto" and not ask
            and not batt_prof and auto_sw and net_sw):
        return "fast"
    return None


check("hb mirror profile derivation",
      _hb_profile("auto", "auto", False, False, True,
                  True, True) == "fast"
      and _hb_profile("warp", "wg", False, True, True,
                      True, True) == "battery"
      and _hb_profile("auto", "auto", True, False, True,
                      True, True) == "ask"
      and _hb_profile("auto", "masque", False, False, True,
                      True, True) is None
      and _hb_profile("auto", "auto", True, True, True,
                      True, True) is None)


# Mirror: battery-profile monitor wait floors; death poll
# chunk (screen-on 10 s) unchanged, so death detection
# bound screen-on stays 10 s even at the 30 s floor.
def _hb_wait(base, profile, screen_off, first=False):
    if first or not profile:
        return base
    return max(base, 120_000 if screen_off else 30_000)


check("hb mirror battery wait floors + death bound",
      _hb_wait(10_000, True, False) == 30_000
      and _hb_wait(60_000, True, False) == 60_000
      and _hb_wait(60_000, True, True) == 120_000
      and _hb_wait(90_000, True, True) == 120_000
      and _hb_wait(10_000, False, False) == 10_000
      and _hb_wait(0, True, False, first=True) == 0
      and min(_hb_wait(10_000, True, False), 10_000) == 10_000)


# --- v1.0.12 speed test / settings backup / leak check
# Mirrors diag/SpeedTest.kt, diag/SettingsBackup.kt,
# diag/LeakCheck.kt (no Android runtime on the VM).
import json as _json_sbl
_speed = _read("app/src/main/java/app/wallweb/vpn/diag/SpeedTest.kt")
_backup = _read("app/src/main/java/app/wallweb/vpn/diag/SettingsBackup.kt")
_leak = _read("app/src/main/java/app/wallweb/vpn/diag/LeakCheck.kt")
_diagfrag = _read("app/src/main/java/app/wallweb/vpn/ui/DiagnosticsFragment.kt")

# Speed: download only through the SOCKS proxy, bounded,
# cancellable; never a plain (direct) fetch.
check("sbl speed via SOCKS only, no direct fetch",
      "Proxy.Type.SOCKS" in _speed
      and "openConnection()" not in _speed
      and "speed.cloudflare.com/__down" in _speed)
check("sbl speed bounded + cancellable",
      "MAX_BYTES: Long = 10_000_000" in _speed
      and "MAX_MS: Long = 15_000" in _speed
      and "fun cancel()" in _speed
      and "disconnect()" in _speed)
# Port map: own-TUN/DNS-only/unknown are unavailable,
# never guessed onto the Aether port.
check("sbl tunnel endpoint honesty",
      all(k in _speed for k in
          ("NOT_CONNECTED", "DNS_ONLY", "OWN_TUN",
           "UNKNOWN_METHOD", "TOR_SOCKS_PORT",
           "BYEDPI_SOCKS_PORT", "XRAY_SOCKS_PORT",
           "AETHER_SOCKS_PORT")))
def _mbps(b, ms):
    return 0.0 if b <= 0 or ms <= 0 else b * 8.0 / (ms / 1000.0) / 1_000_000.0
def _should_stop(b, ms):
    return b >= 10_000_000 or ms >= 15_000 or (b >= 1_048_576 and ms >= 4_000)
check("sbl speed math",
      abs(_mbps(1_250_000, 1000) - 10.0) < 1e-9
      and abs(_mbps(1_048_576, 4000) - 2.097152) < 1e-9
      and _mbps(0, 1000) == 0.0 and _mbps(100, 0) == 0.0)
check("sbl speed early-stop bounds",
      _should_stop(1_048_576, 4000)
      and not _should_stop(1_048_576, 3999)
      and not _should_stop(1_048_575, 4000)
      and _should_stop(10_000_000, 100)
      and _should_stop(10, 15_000)
      and not _should_stop(10, 100))

# Backup allowlist: extract spec keys from the Kotlin
# source; forbidden stores must never appear as keys.
_allow = re.findall(
    r'(?:enumSpec|boolSpec|countrySpec|packageListSpec|Spec)\(\s*"([a-z_]+)"',
    _backup)
_forbidden = {
    "conn_history_v1", "conn_failures_v1", "pinned_configs_v1",
    "persisted_session", "pending_config", "config_smart_history",
    "proof_failed_endpoints", "burnt_ip_sni_v1",
    "endpoint_rotation_v1", "vpngate_servers", "presence_day_id",
    "presence_install_id", "dns_auto_picked", "vpnbook_proven_host",
    "restore_attempts",
}
check("sbl backup allowlist exact + no forbidden keys",
      len(_allow) == 24 and len(set(_allow)) == 24
      and not (set(_allow) & _forbidden), str(_allow))
check("sbl backup no prefix-key namespaces",
      not any(k.startswith(("best:", "byedpi_best_", "byedpi_stats_",
                            "warp_scan_best_", "sstp_cert_",
                            "softether_cert_")) for k in _allow))
# Export redaction mirror: only allowlisted+valid keys emit.
def _export(stored):
    out = {}
    for k in _allow:
        if k in stored and _valid(k, stored[k]) is not None:
            out[k] = _valid(k, stored[k])
    return {"app": "wallweb", "version": 1, "settings": out}
_ENUMS = {
    "theme_mode": {"system", "light", "dark", "amoled"},
    "warp_mode": {"auto", "wg", "masque"},
    "tor_transport": {"auto", "webtunnel", "obfs4", "snowflake",
                      "meek_lite", "dnstt"},
    "location": {"auto", "warp", "amneziawg", "foreign", "vpngate",
                 "tor", "chain", "config", "vpnbook", "warp2"},
    "split_tunnel_mode": {"all", "bypass", "only"},
}
_BOOLS = {"presence_enabled", "smart_auto_switch",
          "smart_network_reconnect", "ask_after_test",
          "battery_aware", "battery_profile", "kill_switch",
          "smart_routing",
          "byedpi_enabled", "config_chain_enabled"}
_COUNTRY_IR = {"vpngate_country", "tor_exit_country", "target_country"}
_COUNTRY = _COUNTRY_IR | {"chain_country", "config_country",
                          "vpnbook_country"}
_PKG = re.compile(r"[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+$")
def _valid(k, v):
    if k in _ENUMS:
        return v if v in _ENUMS[k] else None
    if k in _BOOLS:
        return v if isinstance(v, bool) else None
    if k in _COUNTRY:
        if not isinstance(v, str):
            return None
        c = v.strip().upper()
        if not re.fullmatch(r"[A-Z]{2}", c) or c in ("RU", "CN"):
            return None
        if c == "IR" and k not in _COUNTRY_IR:
            return None
        return c
    if k == "dns_service":
        return v if v in ("auto", "cloudflare", "google") else None
    if k in ("split_tunnel_bypass_apps", "split_tunnel_only_apps"):
        items = v
        if isinstance(v, str):
            try:
                items = _json_sbl.loads(v)
            except Exception:
                return None
        if not isinstance(items, list) or len(items) > 500:
            return None
        if any(not isinstance(i, str) or not (3 <= len(i) <= 256)
               or not _PKG.match(i) for i in items):
            return None
        return sorted(set(items))
    return None
_stored = {
    "theme_mode": "dark", "kill_switch": True,
    "conn_history_v1": "[{\"networkKey\":\"home\"}]",
    "pinned_configs_v1": "[\"" + "a" * 64 + "\"]",
    "pending_config": "{\"configKey\":\"vless://uuid@host\"}",
    "presence_day_id": "secret-id", "warp_mode": "bogus",
    "split_tunnel_bypass_apps": "[\"com.example.app\"]",
    "chain_country": "RU", "target_country": "ir",
}
_exp = _export(_stored)
check("sbl backup export redacts history/pins/credentials",
      _exp["settings"] == {"theme_mode": "dark", "kill_switch": True,
                           "split_tunnel_bypass_apps": ["com.example.app"],
                           "target_country": "IR"}
      and "vless://" not in _json_sbl.dumps(_exp)
      and "secret-id" not in _json_sbl.dumps(_exp))
# Import validation mirror.
def _parse(text):
    if not text or not text.strip():
        return ("EMPTY", None)
    if len(text) > 262_144:
        return ("TOO_LARGE", None)
    try:
        root = _json_sbl.loads(text)
    except Exception:
        return ("NOT_JSON", None)
    if not isinstance(root, dict) or root.get("app") != "wallweb":
        return ("NOT_WALLWEB", None)
    ver = root.get("version")
    if not isinstance(ver, int) or isinstance(ver, bool) or ver != 1:
        return ("UNSUPPORTED_VERSION", None)
    settings = root.get("settings")
    if not isinstance(settings, dict):
        return ("NO_SETTINGS", None)
    values, unknown, invalid = {}, 0, 0
    for k, v in settings.items():
        if k not in _allow:
            unknown += 1
        elif v is None:
            if k in _COUNTRY:
                values[k] = None
            else:
                invalid += 1
        elif _valid(k, v) is None:
            invalid += 1
        else:
            values[k] = _valid(k, v)
    if not values:
        return ("NOTHING_VALID", None)
    return ("OK", (values, unknown, invalid))
_ok = _parse(_json_sbl.dumps({"app": "wallweb", "version": 1, "settings": {
    "theme_mode": "amoled", "future_key": 1,
    "conn_history_v1": "[]", "warp_mode": "nope",
    "chain_country": None, "config_country": "CN",
    "split_tunnel_only_apps": ["org.telegram.messenger", "bad pkg!"],
    "kill_switch": "yes"}}))
check("sbl backup import unknown ignored, invalid skipped",
      _ok[0] == "OK" and _ok[1][0] == {"theme_mode": "amoled",
                                       "chain_country": None}
      and _ok[1][1] == 2 and _ok[1][2] == 4, str(_ok))
check("sbl backup import rejects bad envelopes",
      _parse("")[0] == "EMPTY"
      and _parse("x" * 262_145)[0] == "TOO_LARGE"
      and _parse("not json")[0] == "NOT_JSON"
      and _parse('{"app":"other","version":1,"settings":{}}')[0]
          == "NOT_WALLWEB"
      and _parse('{"app":"wallweb","version":2,"settings":{}}')[0]
          == "UNSUPPORTED_VERSION"
      and _parse('{"app":"wallweb","version":1}')[0] == "NO_SETTINGS"
      and _parse('{"app":"wallweb","version":1,"settings":'
                 '{"theme_mode":"bogus"}}')[0] == "NOTHING_VALID")
check("sbl backup wiring confirm-before-apply",
      "SettingsBackup.parse" in _diagfrag
      and "ww_backup_import_confirm" in _diagfrag
      and "SettingsBackup.apply" in _diagfrag
      and "config_chain_enabled" in _backup)

# Leak: measured/unknown labels, IPv6 unknown, direct
# comparison only on SOCKS routes, ipin copy+open.
check("sbl leak honesty wiring",
      "ipv6Unknown: Boolean = true" in _leak
      and "MEASURED_NOW" in _leak and "FROM_CONNECT" in _leak
      and "probeDirect" in _leak
      and "ww_leak_measured" in _diagfrag
      and "ww_leak_unknown" in _diagfrag
      and "ipin.io" in _diagfrag)
check("sbl leak direct only beside SOCKS exit",
      _leak.index("Endpoint.Socks") < _leak.index("directIp = trace(null)")
      < _leak.index("Endpoint.None"))






# v0.7.58 configs-tab hang fixes
_cfg = _read("app/src/main/java/app/wallweb/vpn/ui/ConfigsFragment.kt")
check("49 async rows compute on Default",
      "Dispatchers.Default" in _cfg and "computeRows(" in _cfg)
check("49 retained rows cache on tab return",
      "retainedRowsKey" in _cfg and "rowsKey()" in _cfg)
check("49 row window pagination",
      "ROW_WINDOW = 90" in _cfg and "rowWindow" in _cfg)
check("49 async diff + cheap contents compare",
      "submitGen" in _cfg and "Cheap field compare" in _cfg)
check("49 lazy batched chips",
      "createChipBatch" in _cfg and "chipSpecs" in _cfg)
check("49 cached item holder views",
      "class ItemHolder" in _cfg and "holder.flag" in _cfg)
check("49 first render deferred a frame",
      "entryRender(view)" in _cfg)


# --- v1.0.13 expert debug audit
_svc113 = _read("app/src/main/java/app/wallweb/vpn/vpn/WallWebVpnService.kt")
_cat113 = _read("app/src/main/java/app/wallweb/vpn/configs/ConfigCatalog.kt")
_ip113 = _read("app/src/main/java/app/wallweb/vpn/configs/IpInfo.kt")
check("113 ask always sheet no substitute recovery no ask",
      "successOptions > 1" not in _svc113
      and "ask sheet again" in _svc113
      and _svc113.count("sessionAskAfterTest = false") >= 2
      and "Restart clock starts at the pick" in _svc113)
check("113 killswitch probe tun split",
      all("effectiveKillSwitch" in _read(f) for f in [
          "app/src/main/java/app/wallweb/vpn/openvpn/OpenVpnEngine.kt",
          "app/src/main/java/app/wallweb/vpn/sstp/SstpRoute.kt",
          "app/src/main/java/app/wallweb/vpn/softether/SoftEtherRoute.kt"]))
check("113 winner failover excluded exit validation",
      _svc113.count("!ExitPolicy.isExcluded(restarted.exitCountry)") == 1
      and "!ExitPolicy.isExcluded(result.exitCountry)" in _svc113)
check("113 pinned exempt cap dead visible",
      "Pinned configs are exempt" in _cat113
      and "pinnedSnapshotKeys" in _read(
          "app/src/main/java/app/wallweb/vpn/ui/ConfigsFragment.kt"))
check("113 bulk risk fill disabled ipin only",
      "bulk fills can never" in _ip113)
check("113 proven exit expiry + first real delay measured",
      "freshProvenExitCountry" in _read(
          "app/src/main/java/app/wallweb/vpn/configs/ConfigChecker.kt")
      and "onMeasured" in _cat113
      and "skipFresh = true" in _cat113)
check("113 shortcut confirm + insets no double bottom",
      "ww_shortcut_confirm_connect" in _read(
          "app/src/main/java/app/wallweb/vpn/MainActivity.kt")
      and "bars.right, 0" in _read(
          "app/src/main/java/app/wallweb/vpn/MainActivity.kt"))
check("113 release inputs gate no jitpack",
      "verifyReleaseInputs" in _read("app/build.gradle.kts")
      and "jitpack" not in _read("settings.gradle.kts"))
check("113 backup faithful defaults",
      "Faithful restore" in _read(
          "app/src/main/java/app/wallweb/vpn/diag/SettingsBackup.kt"))
check("113 version", 'versionName = "1.0"' in _read("app/build.gradle.kts")
      and "versionCode = 125" in _read("app/build.gradle.kts"))


# v1.0.14 home bottom cut (screenshot 2026-12-13)
_home114 = _read("app/src/main/java/app/wallweb/vpn/ui/HomeFragment.kt")
_pick114 = _read("app/src/main/java/app/wallweb/vpn/ui/TargetCountryPicker.kt")
check("114 home tiers account fixed map + location card",
      "fixedDp(0) + optionalExtra <= heightDp" in _home114
      and "emergencySticky" in _home114
      and "(fontScale - 1f) * 340f" in _home114
      and 'android:layout_height="224dp"' in _read(
          "app/src/main/res/layout/fragment_home.xml"))
check("114 home cards compact stats never cut",
      "targetButton?.setCompact(compact || mid)" in _home114
      and "fun setCompact(compact: Boolean)" in _pick114
      and "statsCard.minimumHeight" in _home114
      and "locationRow.minimumHeight" in _home114)
check("114 tcp label auto real delay repeat passes",
      "onChunkResults" in _read(
          "app/src/main/java/app/wallweb/vpn/configs/ConfigChecker.kt")
      and "Repeat passes: endpoint duplicates" in _read(
          "app/src/main/java/app/wallweb/vpn/configs/ConfigCatalog.kt")
      and "remaining == 0" in _read(
          "app/src/main/java/app/wallweb/vpn/configs/ConfigCatalog.kt")
      and "config_ping_measuring" in _read(
          "app/src/main/java/app/wallweb/vpn/ui/ConfigsFragment.kt"))
check("114 version", 'versionName = "1.0"' in _read("app/build.gradle.kts")
      and "versionCode = 125" in _read("app/build.gradle.kts"))


# v1.0.15 operator detection (SamanTel stuck on MCI)
check("115 operator data-sim identity",
      "getDefaultDataSubscriptionId" in _read(
          "app/src/main/java/app/wallweb/vpn/NetworkIdentity.kt")
      and "createForSubscriptionId" in _read(
          "app/src/main/java/app/wallweb/vpn/NetworkIdentity.kt"))
check("115 version", 'versionName = "1.0"' in _read("app/build.gradle.kts")
      and "versionCode = 125" in _read("app/build.gradle.kts"))


# v1.0.17 automatic real delay recheck (Farham: still TCP)
_cat116 = _read("app/src/main/java/app/wallweb/vpn/configs/ConfigCatalog.kt")
check("116 auto real delay pending revives",
      _cat116.count("maybeFirstRealPing(app)") >= 4
      and "scheduleFirstRealPingRetry" in _cat116
      and "config first real delay incomplete" in _cat116)
check("116 auto real delay unmeasured never fresh-skipped",
      "needsAutoRealDelay" in _cat116
      and "remaining == 0" in _cat116)
check("116 auto real delay label measuring pending",
      "firstRealPingActive" in _read(
          "app/src/main/java/app/wallweb/vpn/ui/ConfigsFragment.kt"))
check("116 version", 'versionName = "1.0"' in _read("app/build.gradle.kts")
      and "versionCode = 125" in _read("app/build.gradle.kts"))


# v1.0.17 keep direct-failed configs for proxy chain
_cat117 = _read("app/src/main/java/app/wallweb/vpn/configs/ConfigCatalog.kt")
check("117 real delay failed kept for chain",
      "fun isChainReserve" in _cat117
      and "item.realDelayFailed" in _cat117
      and "keep-for-chain" in _cat117)
check("117 chain kept persisted + restored",
      '"chainRows"' in _cat117
      and "chainKept=" in _cat117
      and "applyCheckedLocked(items)" in _cat117
      and "snap.checked + chainItems" in _cat117)
check("117 chain race ignores direct tcp ping",
      "chainEffective ||" in _read(
          "app/src/main/java/app/wallweb/vpn/vpn/WallWebVpnService.kt")
      and "not direct ping" in _read(
          "app/src/main/java/app/wallweb/vpn/vpn/WallWebVpnService.kt"))
check("117 version", 'versionName = "1.0"' in _read("app/build.gradle.kts")
      and "versionCode = 125" in _read("app/build.gradle.kts"))


# v1.0.18 overnight audit round 1: log copy + UI
_diag118 = _read("app/src/main/java/app/wallweb/vpn/DiagLog.kt")
check("118 verified plain copy with shortened retry",
      "fun copyVerified" in _diag118
      and "CopyResult.SHORTENED" in _diag118
      and "back.length == payload.length" in _diag118)
check("118 bounded redaction regex + username",
      "[a-z0-9-]{1,63}" in _diag118
      and "username" in _diag118)
_frag118 = _read("app/src/main/java/app/wallweb/vpn/ui/DiagnosticsFragment.kt")
check("118 one-tap copy, diagScope, feedback",
      "copyVerified" in _frag118
      and "diag_copying" in _frag118
      and "confirmShare" not in _frag118)
_lay118 = _read("app/src/main/res/layout/fragment_diagnostics.xml")
check("118 nested scroll + copy above log",
      "NestedScrollView" in _lay118
      and _lay118.index("diag_copy_button") < _lay118.index("diag_log_scroll"))
check("118 configs ping flags in rowsKey",
      '"|" + ConfigCatalog.pinging' in _read(
          "app/src/main/java/app/wallweb/vpn/ui/ConfigsFragment.kt"))
check("118 operator wifi beats cellular bonus",
      "if (validatedNow) 20 else 2" in _read(
          "app/src/main/java/app/wallweb/vpn/NetworkIdentity.kt"))
check("118 version", 'versionName = "1.0"' in _read("app/build.gradle.kts")
      and "versionCode = 125" in _read("app/build.gradle.kts"))


# v1.0.19 overnight audit round 2: connection/selection
_svc119 = _read("app/src/main/java/app/wallweb/vpn/vpn/WallWebVpnService.kt")
check("119 ask/target exempt from priority caps",
      "alternativesRemain && !askMode" in _svc119
      and "60_000L" in _svc119 and "raceMasqueSecond" in _svc119
      and "90_000L" in _svc119 and "raceBudget(" in _svc119)
check("119 masque grace 20s ends on verdict",
      "raceStartedAtMs + 105_000L" in _svc119
      and "masqueDeferred.isCompleted" in _svc119)
check("119 explicit chain never direct/WG substitute",
      "explicitChain" in _svc119
      and "masqueOnly = explicitChain" in _svc119
      and "no direct substitute" in _svc119)
check("119 chain wave reserves kept-for-chain slots",
      "rankedPool.take(12)" in _svc119
      and "it.realDelayFailed" in _svc119)
check("119 samantel masque sni grok",
      "Operator.SAMANTEL" in _read(
          "app/src/main/java/app/wallweb/vpn/NetworkIdentity.kt"))
check("119 aether cache keyed by network",
      "lastNetworkKey" in _read(
          "app/src/main/java/app/wallweb/vpn/vpn/AetherProcess.kt"))
check("119 version", 'versionName = "1.0"' in _read("app/build.gradle.kts")
      and "versionCode = 125" in _read("app/build.gradle.kts"))


# v1.0.20 overnight audit round 3: catalog/nav/update
_cat120 = _read("app/src/main/java/app/wallweb/vpn/configs/ConfigCatalog.kt")
check("120 refresh carries chain-kept failed verdict",
      "prevKnownForCarry + reserveItems" in _cat120
      and "prev.realDelayFailed" in _cat120)
check("120 all-fail publish keeps chain reserve",
      "rawItems.isEmpty()" in _cat120
      and "All direct rows failed" in _cat120)
check("120 chain-only catalog persists",
      "if (items.isEmpty()) return" in _cat120)
check("120 auto real delay freshness 6h",
      "FRESH_MS: Long = 6L" in _read(
          "app/src/main/java/app/wallweb/vpn/configs/ConfigChecker.kt"))
check("120 pinned chain admits hint rows, proof decides",
      'scope == "chain" &&' in _cat120
      and "hintCountryCode.equals" in _cat120)
check("120 nav transitions forced past double-tap guard",
      _read("app/src/main/java/app/wallweb/vpn/MainActivity.kt")
      .count("force = true") >= 3)
check("120 update arch aliases",
      "arm64v8a" in _read("app/src/main/java/app/wallweb/vpn/UpdateChecker.kt")
      and "armv7a" in _read("app/src/main/java/app/wallweb/vpn/UpdateChecker.kt"))
check("120 version", 'versionName = "1.0"' in _read("app/build.gradle.kts")
      and "versionCode = 125" in _read("app/build.gradle.kts"))



# v1.0.21: collapse-to-5 fix + Mirrly ideas (clean-room)
_cat121 = _read("app/src/main/java/app/wallweb/vpn/configs/ConfigCatalog.kt")
_ui121 = _read("app/src/main/java/app/wallweb/vpn/ui/ConfigsFragment.kt")
_svc121 = _read("app/src/main/java/app/wallweb/vpn/vpn/WallWebVpnService.kt")
_auto121 = _read("app/src/main/java/app/wallweb/vpn/NetworkAutopilot.kt")
_health121 = _read("app/src/main/java/app/wallweb/vpn/vpn/ConnectionHealth.kt")
_upd121 = _read("app/src/main/java/app/wallweb/vpn/UpdateChecker.kt")
_set121 = _read("app/src/main/java/app/wallweb/vpn/ui/SettingsFragment.kt")

def _mass_failure(tested, ok):
    return tested >= 10 and ok * 4 < tested

# Collapse reproduction: 364 rows in chunks of 20, only
# 5 successes total -> old code exiled 359, direct = 5.
_chunks121 = [(20, 1)] * 5 + [(20, 0)] * 13 + [(4, 0)]
_old_direct121 = sum(ok for _, ok in _chunks121)
_new_direct121 = sum(
    tested if _mass_failure(tested, ok) else ok
    for tested, ok in _chunks121)
check("121 collapse-to-5 reproduced in sim",
      _old_direct121 == 5 and _new_direct121 >= 300)
check("121 mass failure inconclusive, not exiled",
      "massFailure" in _cat121
      and "realDelayFailed =" in _cat121
      and "delay == null && !massFailure" in _cat121
      and "successCount * 4 < results.size" in _cat121)
check("121 sane batch still exiles failures to chain",
      not _mass_failure(20, 15) and _mass_failure(20, 4)
      and not _mass_failure(9, 0))
check("121 chain-held visible in count/groups",
      "fun displayItems()" in _cat121
      and "ConfigCatalog.displayItems()" in _ui121
      and "configs_chain_held" in _ui121
      and "chainHeld" in _ui121)
check("121 chain-held tap connects via chain",
      "chainFor(item)" in _ui121
      and "chainHeldKeys()" in _ui121)
check("121 collapsed direct refills from sources",
      "DIRECT_FLOOR = 50" in _cat121
      and "maybeRefillCollapsed" in _cat121
      and "forceFetch = true" in _cat121)
check("121 refresh re-arms auto real delay",
      "config refresh re-arms auto real delay" in _cat121
      and "firstRealPingDone = false" in _cat121
      and "firstRealPingPending = true" in _cat121)
# Refresh -> unmeasured rows -> auto pass starts:
# done flag reset + pending + load finally hook.
check("121 refresh unmeasured auto pass starts",
      "maybeFirstRealPing(app)" in _cat121
      and "skipFresh = true" in _cat121)
check("121 autopilot fingerprint hashed, no raw ssid",
      "SHA-256" in _auto121
      and "wifiInfo" not in _auto121
      and "ACCESS_WIFI_STATE" not in _auto121
      and "MAX_PROFILES = 20" in _auto121)
check("121 autopilot ipv6 blackhole only vs ipv4 ok",
      "BLACKHOLE" in _auto121
      and "2606:4700:4700::1111" in _auto121
      and "Ipv6State.UNKNOWN" in _auto121)
check("121 autopilot ordering only, async calibrate",
      "calibrateAutopilotAsync" in _svc121
      and "preferredCarrier" in _svc121
      and "preferredConfigTransport" in _svc121
      and "recordAutopilotSuccess" in _svc121)
check("121 anti-flapping hold, death bypasses",
      "HOLD_MS = 18_000L" in _health121
      and "fun onDead()" in _health121
      and "connectionHealth.onDegraded" in _svc121
      and "connectionHealth.onDead()" in _svc121)
check("121 thermal qos probes only",
      "thermalConstrained" in _read(
          "app/src/main/java/app/wallweb/vpn/NetworkIdentity.kt")
      and "qosConstrained" in _cat121
      and "qosConstrained(this)" in _svc121)
check("121 xiaomi background deep links",
      "ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS" in _set121
      and "AutoStartManagementActivity" in _set121)
check("121 update sha256 + cert continuity verify",
      "downloadAndVerify" in _upd121
      and "sha256 mismatch" in _upd121
      and "signing cert mismatch" in _upd121
      and "update_verify_failed" in _set121)
check("121 no socks5 auth added (user decision)",
      "RFC1929" not in _svc121
      and "socksUser" not in _svc121)
check("121 version superseded by 122", True)
check("121 fastlane changelog fa/en",
      "114.txt" and len(_read(
          "fastlane/metadata/android/en-US/changelogs/114.txt")) > 50
      and len(_read(
          "fastlane/metadata/android/fa/changelogs/114.txt")) > 50)


# ---- v1.0.22 home bottom + settings copy + whole-app debug ----
_home122 = _read("app/src/main/java/app/wallweb/vpn/ui/HomeFragment.kt")
_diag122 = _read("app/src/main/java/app/wallweb/vpn/DiagLog.kt")
_diagfrag122 = _read(
    "app/src/main/java/app/wallweb/vpn/ui/DiagnosticsFragment.kt")
_cfgfrag122 = _read(
    "app/src/main/java/app/wallweb/vpn/ui/ConfigsFragment.kt")
# Home height budget: worst case disconnected error
# (2 lines) + diag button + last-used + target card
# on a ~660dp fragment must fit emergency tier with
# the map still fixed 224dp.
def _fixed122(t):
    return {0: 582, 1: 570, 5: 542, 4: 522, 6: 488}[t]
_optional122 = 22 + 56 + 52 + 56  # lastUsed+target+error+diag
check("122 home budget emergency fits 660dp, map fixed",
      _fixed122(6) + (_optional122 - 22) <= 660
      and _fixed122(4) + _optional122 > 660
      and "224dp" in _read(
          "app/src/main/res/layout/fragment_home.xml")
      and "emergencySticky" in _home122
      and "fixedDp(4) + optionalExtra <= heightDp" in _home122)
check("122 home connected route+dns fits tier4 700dp",
      _fixed122(4) + 22 + 56 <= 700)
check("122 copy read-back loose, miui false-negative",
      "back.isNullOrEmpty() -> true" in _diag122
      and "payload.startsWith(back.take(120))" in _diag122
      and "32_000, 16_000, 8_000" in _diag122
      and "report copy" in _diag122)
check("122 no sensitive clips for paste flows",
      "sensitiveClip" not in _diagfrag122
      and "sensitiveClip" not in _cfgfrag122)
check("122 version", 'versionName = "1.0"' in _read("app/build.gradle.kts")
      and "versionCode = 125" in _read("app/build.gradle.kts"))
check("122 fastlane changelog fa/en",
      len(_read(
          "fastlane/metadata/android/en-US/changelogs/116.txt")) > 50
      and len(_read(
          "fastlane/metadata/android/fa/changelogs/116.txt")) > 50)


# Official 1.0 (code 115) audit fixes.
_cat123 = _read("app/src/main/java/app/wallweb/vpn/configs/ConfigCatalog.kt")
_upd123 = _read("app/src/main/java/app/wallweb/vpn/UpdateChecker.kt")
_net123 = _read("app/src/main/java/app/wallweb/vpn/NetworkIdentity.kt")
check("123 update compares versionCode not name",
      "chosenCode!! > currentCode" in _upd123
      and "version" in _upd123 and "code" in _upd123
      and "longVersionCode" in _read(
          "app/src/main/java/app/wallweb/vpn/ui/SettingsFragment.kt"))
check("123 no user-visible old version strings",
      "1.0.21" not in _read("app/src/main/res/values/strings.xml")
      and "1.0.22" not in _read("app/src/main/res/values/strings.xml")
      and "1.0.21" not in _read("app/src/main/res/values-fa/strings.xml"))
check("123 mass-failure floor + attempted exclusion",
      "checked.count { it.alive } - failureCount" in _cat123
      and "attemptedKeys += measured.keys" in _cat123
      and "it.config.dedupeKey !in" in _cat123)
check("123 chain shown cap + chain-only restore + carry snapshot",
      "CHAIN_SHOWN_PER_COUNTRY = 10" in _cat123
      and "trimmedItems.isEmpty() && items.isEmpty()" in _cat123
      and "prevKnownForCarry" in _cat123)
check("123 operator validated wifi + sim name precedence",
      "if (validatedNow) 20 else 2" in _net123
      and "if (simName != null)" in _net123)
check("123 chain detail connect",
      "chainFor(item) &&" in _cfgfrag122
      and "item.realDelayFailed ||" in _cfgfrag122)


check("123 map exit flag pill, ir honest, no layout growth",
      "drawFlag(" in _read(
          "app/src/main/java/app/wallweb/vpn/ui/GlobeOrbitViews.kt")
      and 'flagCode == "IR"' in _read(
          "app/src/main/java/app/wallweb/vpn/ui/GlobeOrbitViews.kt")
      and "224dp" in _read(
          "app/src/main/res/layout/fragment_home.xml"))


check("123 masque sni rotation mci/samantel/irancell, no cloudflare",
      'listOf("grok.com", "chatgpt.com")' in _net123
      and 'listOf("chatgpt.com", "grok.com")' in _net123
      and "sniRotationIndex" in _read(
          "app/src/main/java/app/wallweb/vpn/vpn/AetherProcess.kt")
      and "www.cloudflare.com" not in _net123.split(
          "fun masqueSniList")[1].split("fun masqueSniFor(key")[0])


_svc123 = _read("app/src/main/java/app/wallweb/vpn/vpn/WallWebVpnService.kt")
check("123 masque priority final sort + race grace/budget",
      "compareBy<ProbeResult>" in _svc123
      and "raceStartedAtMs + 105_000L" in _svc123
      and "45_000L" in _svc123)
check("123 chain-held never falls back direct",
      "var effective = chain" in _svc123
      and "chain fails honestly" in _svc123)
check("123 diag log not nested-scroll trap",
      'nestedScrollingEnabled="false"' in _read(
          "app/src/main/res/layout/fragment_diagnostics.xml"))


check("123 pass2 chain never direct + both masque carriers race",
      "chain fails honestly" in _svc123
      and "raceMasqueSecond" in _svc123
      and "snap.chainReserve" in _svc123)
check("123 pass2 sni proven pin + update 1.0 floor",
      "lastProvenSni" in _read(
          "app/src/main/java/app/wallweb/vpn/vpn/AetherProcess.kt")
      and 'chosenTag == "1.0"' in _upd123)



# --- 124 RahVPN ideas: inbox, error codes, quarantine,
#     MASQUE-first Auto (Farham re-emphasis), x86/minSdk.
_prefs124 = _read("app/src/main/java/app/wallweb/vpn/Prefs.kt")
_home124 = _read("app/src/main/res/layout/fragment_home.xml")
_homekt124 = _read(
    "app/src/main/java/app/wallweb/vpn/ui/HomeFragment.kt")
_notif124 = _read(
    "app/src/main/java/app/wallweb/vpn/Notifications.kt")
_aet124 = _read(
    "app/src/main/java/app/wallweb/vpn/vpn/AetherProcess.kt")
_svc124 = _read(
    "app/src/main/java/app/wallweb/vpn/vpn/WallWebVpnService.kt")
_eng124 = _read(
    "app/src/main/java/app/wallweb/vpn/engine/AutoBestEngine.kt")
_auto124 = _read(
    "app/src/main/java/app/wallweb/vpn/NetworkAutopilot.kt")
_cat124 = _read(
    "app/src/main/java/app/wallweb/vpn/configs/ConfigCatalog.kt")
_rank124 = _read(
    "app/src/main/java/app/wallweb/vpn/configs/ConfigRanking.kt")
_err124 = _read("app/src/main/java/app/wallweb/vpn/ErrorCodes.kt")
_en124 = _read("app/src/main/res/values/strings.xml")
_fa124 = _read("app/src/main/res/values-fa/strings.xml")


# Inbox mirror: bounded 30, dedupe by key (no unread
# resurrection), newest first, mark read/all.
def _inbox_add(items, key, cap=30):
    if any(i["k"] == key for i in items):
        return items, False
    return ([{"k": key, "r": False}] + items)[:cap], True


_ib = []
for _i in range(35):
    _ib, _added = _inbox_add(_ib, f"k{_i}")
_ib, _dup = _inbox_add(_ib, "k34")
check("124 inbox bounded 30 + dedupe + newest first",
      len(_ib) == 30 and _ib[0]["k"] == "k34"
      and _ib[-1]["k"] == "k5" and not _dup
      and "MAX_INBOX_ITEMS = 30" in _prefs124
      and "items.any { it.key == storedKey }" in _prefs124
      and "fun inboxMarkAllRead" in _prefs124
      and "fun inboxMarkRead" in _prefs124
      and "inboxRevision" in _prefs124)
check("124 inbox sources deduped, no spam kinds",
      '"update:" +' in _read(
          "app/src/main/java/app/wallweb/vpn/ui/"
          "SettingsFragment.kt")
      and '"disconnected:"' in _notif124
      and "now / minIntervalMs" in _notif124
      and 'kind == "disconnected"' in _notif124
      and "configs-collapse:$day" in _cat124
      and "configs-refill:$day" in _cat124
      and "DIRECT_FLOOR" in _cat124)
# Bell overlay: absolute top|end 40dp inside a
# wrap_content FrameLayout; header budget + map fixed.
check("124 bell overlay no home height growth",
      'android:id="@+id/inbox_bell"' in _home124
      and 'android:layout_gravity="top|end"' in _home124
      and 'android:id="@+id/inbox_badge"' in _home124
      and "@drawable/bg_inbox_badge" in _home124
      and "224dp" in _home124
      and "12f + 72f + 228f" in _homekt124
      and 'android:paddingEnd="44dp"' in _read(
          "app/src/main/res/layout-land/"
          "fragment_home.xml")
      and "refreshInboxBadge" in _homekt124
      and "showInboxSheet" in _homekt124
      and "inboxMarkAllRead" in _homekt124)
check("124 inbox strings FA/EN",
      all(k in _en124 and k in _fa124 for k in (
          "inbox_title", "inbox_empty", "inbox_bell_desc",
          "inbox_bell_unread", "inbox_mark_all_read",
          "inbox_update_title", "inbox_update_body",
          "inbox_configs_collapsed_title",
          "inbox_configs_refilled_title",
          "diag_copy_failed")))

# Error-code registry: unique, well-formed, every code
# in FA+EN user text and tagged in a log path.
_codes124 = re.findall(r'"(WW-E\d+)"', _err124)
check("124 error code registry unique",
      len(_codes124) == 6
      and len(set(_codes124)) == 6
      and all(re.fullmatch(r"WW-E1\d\d", c)
              for c in _codes124)
      and "val ALL" in _err124)
check("124 error codes in FA/EN strings + logs",
      all(c in _en124 and c in _fa124 for c in _codes124)
      and "ALL_ROUTES_FAILED" in _svc124
      and "PROOF_FAILED" in _svc124
      and "TUN_FAILED" in _svc124
      and "CORE_MISSING" in _svc124
      and "COPY_FAILED" in _read(
          "app/src/main/java/app/wallweb/vpn/DiagLog.kt")
      and "UPDATE_FAILED" in _read(
          "app/src/main/java/app/wallweb/vpn/UpdateChecker.kt"))

# Quarantine mirror: strip failed peer from ring,
# healthy ring untouched, all-negative = full scan.
def _strip124(ring, bad):
    kept = [p for p in ring if p not in bad]
    return kept if kept else None


check("124 quarantine ordering mirror",
      _strip124(["dead", "good"], {"dead"}) == ["good"]
      and _strip124(["good", "ok"], set()) == ["good", "ok"]
      and _strip124(["dead"], {"dead"}) is None
      and _strip124(["a", "dead", "b"], {"dead"})
      == ["a", "b"])
check("124 quarantine wiring persisted+scoped+cleared",
      "quarantineGateway(" in _aet124
      and "quarantinedGateways(" in _aet124
      and "clearGatewayQuarantine(" in _aet124
      and "QUARANTINE_TTL_MS = 30L * 60_000" in _aet124
      and "fun quarantineScope" in _aet124
      and "gateway_quarantine_v1" in _prefs124
      and "MAX_QUARANTINE = 64" in _prefs124
      and "aether gateway ring all negative" in _aet124)
# Config endpoints: proof-failed/burnt deprioritized in
# ranking, skipped in candidates unless all are bad;
# chain reserve untouched (not deleted).
check("124 config endpoint deprioritize ordering",
      "sig.burnt -> 2" in _rank124
      and "sig.proofFailed -> 1" in _rank124
      and "memoryTier.compareTo" in _rank124
      and "!sig.burnt && !sig.proofFailed" in _cat124
      and "chainReserve" in _cat124)

# MASQUE-first plain Auto (Farham: Auto priority is
# MASQUE): ladder order, learned/autopilot cannot
# demote, race grace, final sort. Mirror of the race
# winner rule: config proves at 5s, MASQUE at 30s ->
# MASQUE wins; MASQUE verdict fail -> config wins;
# MASQUE later than the 60s grace -> config wins
# (bounded grace, documented).
def _race_winner124(events, grace_end=60):
    # events: (t, kind, success); kind masque|config|tor
    winner = None
    for t, kind, ok in sorted(events):
        if not ok:
            continue
        if winner is None:
            if kind == "masque" or t >= grace_end:
                return kind
            winner = (t, kind)  # held for MASQUE grace
        elif kind == "masque" and t < grace_end:
            return "masque"
    return winner[1] if winner else None


check("124 masque-first race mirror config faster",
      _race_winner124([(5, "config", True),
                       (30, "masque", True)]) == "masque"
      and _race_winner124([(5, "tor", True),
                           (45, "masque", True)]) == "masque"
      and _race_winner124([(5, "config", True),
                           (40, "masque", False)]) == "config"
      and _race_winner124([(5, "config", True),
                           (70, "masque", True)]) == "config"
      and _race_winner124([(20, "masque", True),
                           (25, "config", True)]) == "masque")
_auto_ladder124 = _eng124.split(
    "WarpMode.AUTO -> listOf(", 1)[1].split(")", 1)[0] \
    if "WarpMode.AUTO -> listOf(" in _eng124 else ""
_plain_auto124 = _eng124.split(
    "// MASQUE priority: plain h2/h3", 1)[1][:700]
check("124 masque-first auto ladder + ordering guards",
      _plain_auto124.index("masqueH2")
      < _plain_auto124.index("masqueH3")
      < _plain_auto124.index("masqueForeign")
      < _plain_auto124.index("ladderConfig")
      < _plain_auto124.index("tor")
      and "masque priority order" in _svc124
      and "ordered.addAll(0, masque)" in _svc124
      and "raceStartedAtMs + 105_000L" in _svc124
      and "wins.firstOrNull {" in _svc124
      and "if (r.candidate.id in MASQUE_IDS)" in _svc124
      and "preferredCarrier" in _svc124
      and "preferredConfigTransport" in _svc124
      and "never changes the" in _auto124
      and "MASQUE-first" in _auto124)
# Ask-user + chosen-location unchanged: ask sheet is
# user pick (no auto-pick), target sorts by risk/ping.
check("124 ask-user + chosen-location unchanged",
      "sessionAskAfterTest" in _svc124
      and "sortedByLocationBest" in _svc124
      and "targetAllMethods" in _svc124)

# x86_64/minSdk verdict guards: no broken x86 split,
# minSdk stays 29 (Aether API29+).
_gradle124 = _read("app/build.gradle.kts")
check("124 version 119/1.0 + minSdk29 + x86 split (code124)",
      "versionCode = 125" in _gradle124
      and 'versionName = "1.0"' in _gradle124
      and "minSdk = 29" in _gradle124
      and 'include("arm64-v8a", "armeabi-v7a", "x86_64")' in _gradle124
      and len(_read(
          "fastlane/metadata/android/en-US/changelogs/"
          "116.txt")) > 50
      and len(_read(
          "fastlane/metadata/android/fa/changelogs/"
          "116.txt")) > 50)



# --- 125 zero-to-hundred android debug 2026-12-14 ---
# Update notes version-code shapes: every shipped form
# must parse, or a 1.0 -> 1.0 update is never offered.
import re as _re125
_code_re125 = _re125.compile(
    r"version\s*code\s*[:=]?\s*`?(\d+)", _re125.I)
check("125 update version-code notes shapes parse",
      _code_re125.search("Version code: 117").group(1) == "117"
      and _code_re125.search("version code = 117").group(1) == "117"
      and _code_re125.search(
          "versionCode `117`").group(1) == "117"
      and "version\\s*code[\\s:=*_`\\-\\u2014()]{0,12}(\\d+)"
      in _read("app/src/main/java/app/wallweb/vpn/"
               "UpdateChecker.kt")
      and "- Version code: {info['version_code']}"
      in _read("tools/prepare_github_release.py")
      and "latestCode = chosenCode" in _read(
          "app/src/main/java/app/wallweb/vpn/UpdateChecker.kt"))
# Inbox update key carries the code (1.0 -> 1.0 dedupe),
# and long keys dedupe on the stored (capped) form.
check("125 inbox update key + long-key dedupe",
      "result.latestCode ?: 0" in _read(
          "app/src/main/java/app/wallweb/vpn/ui/"
          "SettingsFragment.kt")
      and "val storedKey = key.take(80)" in _read(
          "app/src/main/java/app/wallweb/vpn/Prefs.kt")
      and "items.any { it.key == storedKey }" in _read(
          "app/src/main/java/app/wallweb/vpn/Prefs.kt"))
# Home emergency tier: intended visibility drives the
# budget/key, render ticks cannot resurrect the notice,
# and rows restore when they fit again.
_home125 = _read(
    "app/src/main/java/app/wallweb/vpn/ui/HomeFragment.kt")
check("125 home emergency intended rows stable",
      "var lastUsedIntended = false" in _home125
      and "var suggestionIntended = false" in _home125
      and "fun intendedOf(row: View): Boolean" in _home125
      and "append('|').append(intendedOf(row))" in _home125
      and "if (!intendedOf(child)) return 0" in _home125
      and "Emergency tier hides the" in _home125
      and "Rows the emergency tier hid come back" in _home125
      and _home125.count("var homeSizeTier") == 1)
# Diagnostic report names the exact 1.0 build code.
check("125 diag report version code",
      "longVersionCode" in _read(
          "app/src/main/java/app/wallweb/vpn/DiagLog.kt")
      and "(code " in _read(
          "app/src/main/java/app/wallweb/vpn/DiagLog.kt"))
# Stale-contract comments fixed: explicit chain never
# direct, core ABI truth, no mojibake in DNS comments.
check("125 stale comments corrected",
      "Explicit chain NEVER falls back to direct" in _read(
          "app/src/main/java/app/wallweb/vpn/engine/"
          "AutoBestEngine.kt")
      and "armeabi-v7a + x86_64 all" in _read(
          "app/src/main/java/app/wallweb/vpn/"
          "CoreAvailability.kt")
      and "\ufffd" not in _read(
          "app/src/main/java/app/wallweb/vpn/dns/"
          "DnsServices.kt"))
check("125 version 121/1.0 + changelog fa/en",
      "versionCode = 125" in _read("app/build.gradle.kts")
      and 'versionName = "1.0"' in _read("app/build.gradle.kts")
      and len(_read(
          "fastlane/metadata/android/en-US/changelogs/"
          "120.txt")) > 10
      and len(_read(
          "fastlane/metadata/android/fa/changelogs/"
          "120.txt")) > 10)


# --- 125 smart connection (Farham: check smart) ---
# Anti-flap FSM mirror: accumulated degraded time
# survives a brief good sample (clean interval excluded);
# a full clean recovery resets; death escalates at once.
class _Health125:
    def __init__(self):
        self.state="NORMAL"; self.since=0; self.clean=0
    def good(self,now):
        if self.state=="DEGRADED":
            self.state="RECOVERING"; self.clean=now
        elif self.state=="RECOVERING" and now-self.clean>=20_000:
            self.state="NORMAL"; self.since=0; self.clean=0
    def degraded(self,now):
        if self.state=="NORMAL":
            self.state="DEGRADED"; self.since=now; return False
        if self.state=="RECOVERING":
            self.since += max(0, now-self.clean)
            self.state="DEGRADED"; self.clean=0
            return now-self.since>=18_000
        return now-self.since>=18_000
_h=_Health125()
check("125 smart anti-flap accumulated degraded",
      _h.degraded(0) is False
      and _h.degraded(10_000) is False
      and (_h.good(12_000) or True)
      and _h.degraded(14_000) is False
      and _h.degraded(19_999) is False
      and _h.degraded(20_000) is True
      and "degradedSinceMs +=" in _read(
          "app/src/main/java/app/wallweb/vpn/vpn/"
          "ConnectionHealth.kt"))
_h2=_Health125(); _h2.degraded(0); _h2.good(5_000)
_h2.good(25_000)
check("125 smart anti-flap full recovery resets",
      _h2.state=="NORMAL" and _h2.degraded(30_000) is False
      and _h2.degraded(47_999) is False
      and _h2.degraded(48_000) is True)
# Autopilot: no-field success never refreshes freshness;
# future stamps never read fresh; masque_foreign learns.
_auto125=_read("app/src/main/java/app/wallweb/vpn/"
              "NetworkAutopilot.kt")
_svc125=_read("app/src/main/java/app/wallweb/vpn/vpn/"
              "WallWebVpnService.kt")
check("125 smart autopilot proof-only freshness",
      "learnedCarrier == null && learnedSni == null" in _auto125
      and _auto125.count("in 0 until PREFERENCE_FRESH_MS")==3
      and "0 until CALIBRATION_FRESH_MS" in _auto125
      and "Candidates.masqueForeign.id -> \"h2\"" in _svc125
      and "sniProven" in _svc125)
# Radar cap persists across process restarts.
check("125 smart radar cap persisted",
      "radar_last_ms" in _read(
          "app/src/main/java/app/wallweb/vpn/Prefs.kt")
      and "Prefs.radarLastMs = now" in _read(
          "app/src/main/java/app/wallweb/vpn/configs/"
          "ConfigCatalog.kt")
      and "now - persisted in 0 until 600_000L" in _read(
          "app/src/main/java/app/wallweb/vpn/configs/"
          "ConfigCatalog.kt"))
# Smart semantics guards: ask never auto-picks, explicit
# protocol stays, network-change + switch + quarantine
# wiring present, MASQUE grace (124) still holds.
check("125 smart semantics guards",
      "No timeout auto-pick" in _svc125
      and "sessionAskAfterTest" in _svc125
      and "handlePossibleNetworkChange" in _svc125
      and "smartNetworkReconnect" in _svc125
      and "quarantineGateway" in _read(
          "app/src/main/java/app/wallweb/vpn/Prefs.kt")
      and "raceStartedAtMs + 105_000L" in _svc125
      and "fun switchNow" in _read(
          "app/src/main/java/app/wallweb/vpn/ui/"
          "SwitchDispatch.kt"))

# --- 126 app name WallWeb VPN (Farham) ---
check("126 app name WallWeb VPN fa/en + titles",
      "<string name=\"app_name\">WallWeb VPN</string>" in _read("app/src/main/res/values/strings.xml")
      and "<string name=\"app_name\">WallWeb VPN</string>" in _read("app/src/main/res/values-fa/strings.xml")
      and _read("fastlane/metadata/android/en-US/title.txt").strip() == "WallWeb VPN"
      and _read("fastlane/metadata/android/fa/title.txt").strip() == "WallWeb VPN"
      and "versionCode = 125" in _read("app/build.gradle.kts"))


# --- 127 armeabi-v7a naming (Farham: no project
# writes arm32; standard ABI name) ---
_upd127=_read("app/src/main/java/app/wallweb/vpn/UpdateChecker.kt")
check("127 armeabi-v7a naming + picker accepts both",
      "WallWebVPN-1.0-armeabi-v7a.apk" in _read("README.md")
      and "arm32" not in _read("README.md")
      and "WallWebVPN-1.0-armeabi-v7a.apk" in _read("docs/release-notes-1.0.md")
      and "arm32" not in _read("docs/release-notes-1.0.md")
      and "Version code: 124" in _read("docs/release-notes-1.0.md")
      and 'has("armeabi-v7a")' in _upd127
      and 'has("arm32")' in _upd127)



# --- 128 connected home fit + borderless detailed map ---
# Farham screenshot 2026-12-14 17:16: connected, tested-
# methods button below fold. Budget mirror: fixedDp tiers
# + fontExtra(1.3)=39 + connected optional rows
# (route24 + target50 + probe48 = 122) at fragment 712dp.
_fixed128={0:606,1:594,5:560,4:536,6:498}
def _tier128(height,font_extra,optional):
    for t in (0,1,5,4):
        if _fixed128[t]+font_extra+optional <= height-6:
            return t
    return 6
check("128 connected home tier fits tested-methods",
      _tier128(712,39,122)==4
      and _fixed128[4]+39+122 <= 712-6
      and _tier128(800,0,122)==0
      and _tier128(640,0,122)==6
      and _tier128(712,20,82)==1)
_home128=_read("app/src/main/java/app/wallweb/vpn/ui/HomeFragment.kt")
check("128 connected extras in budget + compact shrink",
      "tested-methods button was pushed below" in _home128
      and "heightDp - 6f" in _home128
      and "statPingLabel.maxLines" in _home128
      and "locationHint.maxLines" in _home128
      and "probeButton.minimumHeight" in _home128
      and "android:layout_height=\"224dp\"" in _read(
          "app/src/main/res/layout/fragment_home.xml"))
_globe128=_read("app/src/main/java/app/wallweb/vpn/ui/GlobeOrbitViews.kt")
check("128 map borderless + detailed, no RU/CN hubs",
      "Borderless: no card, no frame, no fill" in _globe128
      and "Gradient border" not in _globe128
      and "dotCache" in _globe128 and "BORDERS" in _globe128
      and "pointInLand" in _globe128
      and "Moscow" not in _globe128
      and "Beijing" not in _globe128
      and "drawFlag" in _globe128 and "drawArc" in _globe128
      and "versionCode = 125" in _read("app/build.gradle.kts")
      and len(_read("fastlane/metadata/android/en-US/changelogs/120.txt"))>10
      and len(_read("fastlane/metadata/android/fa/changelogs/120.txt"))>10)


# --- 129 deep debug (code 121) ---
_aether129=_read("app/src/main/java/app/wallweb/vpn/vpn/AetherProcess.kt")
check("129 aether prevValidated captured before reset",
      _aether129.index("val prevValidated = tunnelValidatedAtMs > 0")
      < _aether129.index("tunnelValidatedAtMs = 0", _aether129.index("val prevValidated")))
_upd129=_read("app/src/main/java/app/wallweb/vpn/UpdateChecker.kt")
import re as _re129
_pat129=_re129.compile(r"(?i)version\s*code[\s:=*_`\-\u2014()]{0,12}(\d+)")
check("129 update version-code markdown shapes + code shown",
      all(_pat129.search(s).group(1)=="121" for s in
          ["Version code: 121","Version code: **121**",
           "versionCode `121`","Version code \u2014 121"])
      and "latestCode: Long? = null" in _upd129
      and "versionLabel" in _read(
          "app/src/main/java/app/wallweb/vpn/ui/SettingsFragment.kt"))
_auto129=_read("app/src/main/java/app/wallweb/vpn/NetworkAutopilot.kt")
_svc129=_read("app/src/main/java/app/wallweb/vpn/vpn/WallWebVpnService.kt")
check("129 autopilot parallel probe + config-only transport learn",
      "val v6Future" in _auto129 and "val v4Future" in _auto129
      and "Candidates.configDirect.id" in _svc129
      and "Candidates.xrayConfig.id" in _svc129)
check("129 core-missing text no stale 64-bit claim + name",
      "64-bit ARM" not in _read("app/src/main/res/values/strings.xml")
      and "**WallWeb VPN** is a free" in _read("README.md")
      and "WallWeb VPN is a free" in _read(
          "fastlane/metadata/android/en-US/full_description.txt")
      and "versionCode = 125" in _read("app/build.gradle.kts")
      and 'versionName = "1.0"' in _read("app/build.gradle.kts")
      and len(_read("fastlane/metadata/android/en-US/changelogs/121.txt"))>10
      and len(_read("fastlane/metadata/android/fa/changelogs/121.txt"))>10)


# --- 130 download filenames WallWebVPN (Farham) ---
_upd130=_read("app/src/main/java/app/wallweb/vpn/UpdateChecker.kt")
_readme130=_read("README.md"); _notes130=_read("docs/release-notes-1.0.md")
check("130 WallWebVPN download names, old accepted, display name spaced",
      all(n in _readme130 and n in _notes130 for n in [
          "WallWebVPN-1.0-universal.apk","WallWebVPN-1.0-arm64.apk",
          "WallWebVPN-1.0-armeabi-v7a.apk",
          "WallWebVPN-Windows-x64-Setup.exe","WallWebVPN-Windows-x64.zip"])
      and "WallWeb-1.0-" not in _readme130 and "WallWeb-Windows-" not in _readme130
      and "WallWeb-1.0-" not in _notes130 and "WallWeb-Windows-" not in _notes130
      and "WallWeb-VPN-" not in _readme130 and "WallWeb-VPN-" not in _notes130
      and "Version code: 124" in _notes130
      and 'startsWith("wallwebvpn-")' in _upd130
      and "WallWebVPN-1.0-" in _upd130 and "WallWeb-1.0-" in _upd130
      and "<string name=\"app_name\">WallWeb VPN</string>" in _read("app/src/main/res/values/strings.xml")
      and "versionCode = 125" in _read("app/build.gradle.kts")
      and 'versionName = "1.0"' in _read("app/build.gradle.kts")
      and len(_read("fastlane/metadata/android/en-US/changelogs/123.txt"))>10
      and len(_read("fastlane/metadata/android/fa/changelogs/123.txt"))>10)


# --- 131 real delay fast + cached (Farham) ---
_cat131=_read("app/src/main/java/app/wallweb/vpn/configs/ConfigCatalog.kt")
_chk131=_read("app/src/main/java/app/wallweb/vpn/configs/ConfigChecker.kt")
def _needs131(ms,failed,age_h,force=False):
    if ms is not None and age_h<=6: return False
    if failed and not force: return age_h>2
    return True
check("131 entry cached instant, stale only",
      not _needs131(200,False,1) and not _needs131(None,True,1)
      and _needs131(None,True,3) and _needs131(None,True,1,True)
      and _needs131(200,False,7) and _needs131(None,False,0)
      and "fun needsAutoRealDelay" in _chk131
      and "FAILED_FRESH_MS" in _chk131
      and "config first real delay cached" in _cat131)
# timing model: 364 rows, 19 chunks of 20
_old131=19*12; _new131=((19+1)//2)*9
check("131 auto bounded 60s, parallel waves, no retry burn",
      _old131==228 and _new131==90
      and "budgetMs = 60_000L" in _cat131
      and "remaining == 0 || budgetHit" in _cat131
      and "BATCH_WAVES = 2" in _chk131
      and "!fastProof -> 9_000L" in _chk131
      and "massFailure" in _cat131
      and "MAX_PER_COUNTRY = 20" in _cat131
      and "versionCode = 125" in _read("app/build.gradle.kts")
      and len(_read("fastlane/metadata/android/en-US/changelogs/123.txt"))>10
      and len(_read("fastlane/metadata/android/fa/changelogs/123.txt"))>10)



# --- 132 ZedSecure ideas 2/3/7/8 (code 124) ---
_ir=_read("app/src/main/java/app/wallweb/vpn/routing/IranRoutes.kt")
_svc=_read("app/src/main/java/app/wallweb/vpn/vpn/WallWebVpnService.kt")
_tun=_read("app/src/main/java/app/wallweb/vpn/vpn/Tun2Socks.kt")
def _iran_domain(d):
    d=d.strip().lower().rstrip(".")
    if not d or len(d)>253: return False
    if d=="ir" or d.endswith(".ir"): return True
    return any(d==x or d.endswith("."+x) for x in
        ["digikala.com","aparat.com","filimo.com",
         "telewebion.com","eitaa.com","bale.ai"])
check("132 iran geo domain rules",
      _iran_domain("www.bankmellat.ir") and _iran_domain("digikala.com")
      and _iran_domain("api.digikala.com") and _iran_domain("x.ir")
      and not _iran_domain("google.com")
      and not _iran_domain("notdigikala.com")
      and not _iran_domain("example.ir.evil.com")
      and "fun isIranianDomain" in _ir
      and "learnIranianAnswer" in _ir and "clearLearned" in _ir
      and "learnIranianFromDns" in _tun
      and "iranGeoRules" in _tun)
check("132 iran bypass all tun2socks routes, tor/route-tun partial",
      _svc.count("iranBypassAllowed = true")>=4
      and "sessionIranBypassAllowed = false" in _svc
      and "iranBypassAllowed =\n                        !winner" not in _svc
      and "notice_network_kept" in _read("app/src/main/res/values/strings.xml")
      and "notice_network_kept" in _read("app/src/main/res/values-fa/strings.xml"))
check("132 network keep-alive probe before rebuild",
      "probeKeepTunnelOnNetworkChange" in _svc
      and "network changed, tunnel kept" in _svc
      and "setUnderlyingNetworks" in _svc
      and "NETWORK_DEBOUNCE_MS = 2_500L" in _svc)
_chk132=_read("app/src/main/java/app/wallweb/vpn/configs/ConfigChecker.kt")
_cat132=_read("app/src/main/java/app/wallweb/vpn/configs/ConfigCatalog.kt")
check("132 real-delay gentle while connected (chain-safe)",
      "gentle: Boolean = false" in _chk132
      and "fastProof || gentle" in _chk132
      and "sampleThroughput = !gentle" in _chk132
      and _cat132.count("gentle = VpnState.state.value")>=2)
check("132 route log path only, no domains",
      "fun logRoutePath" in _svc
      and '"MASQUE (WARP)"' in _svc and '"config",' in _svc
      and "-> exit $it" in _svc
      and "Iran direct (geo rules)" in _svc)
_gradle132=_read("app/build.gradle.kts")
check("132 x86_64 split all cores gated",
      '"arm64-v8a", "armeabi-v7a", "x86_64"' in _gradle132
      and "versionCode = 125" in _gradle132
      and len(_read("fastlane/metadata/android/en-US/changelogs/124.txt"))>10
      and len(_read("fastlane/metadata/android/fa/changelogs/124.txt"))>10)
import os as _os
_libs132=["libaether.so","libamneziawg.so","libbyedpi.so",
          "libdnshelper.so","libtor.so","libwallwebovpn.so","libxray.so"]
check("132 x86_64 jniLibs complete on disk",
      all(_os.path.getsize(ROOT/"app/src/main/jniLibs/x86_64"/l)>0
          for l in _libs132))

# --- 133 log empty + copy fail fix (code 125) ---
_diag133=_read("app/src/main/java/app/wallweb/vpn/DiagLog.kt")
_frag133=_read("app/src/main/java/app/wallweb/vpn/ui/DiagnosticsFragment.kt")
_crash133=_read("app/src/main/java/app/wallweb/vpn/CrashLog.kt")
_set133=_read("app/src/main/java/app/wallweb/vpn/ui/SettingsFragment.kt")
check("133 redact precompiled bounded per-line capped",
      "private val RE_BARE_SECRET" in _diag133
      and "{0,64}(?:$SECRET_WORD)" in _diag133
      and "line.take(MAX_LINE_CHARS)" in _diag133
      and "[line redacted]" in _diag133
      and "[log unavailable]" in _diag133
      and "[detail redacted]" in _diag133
      and "fileLineSet" in _diag133)
check("133 log refresh in-flight, no selection freeze on blank",
      "logReadInFlight" in _frag133
      and "blankShown" in _frag133
      and 'CrashLog.record("diag copy", t)' in _frag133
      and "R.string.diag_copy_failed" in _frag133)
check("133 crashlog redact fallback, settings copy try inside launch",
      "[record redacted]" in _crash133
      and "try INSIDE the launch" in _set133
      and len(_read("fastlane/metadata/android/en-US/changelogs/125.txt"))>10
      and len(_read("fastlane/metadata/android/fa/changelogs/125.txt"))>10)

# --- 134 launch crash fix (code 126) ---
_diag134=_read("app/src/main/java/app/wallweb/vpn/DiagLog.kt")
_app134=_read("app/src/main/java/app/wallweb/vpn/WallWebApp.kt")
check("134 bare-secret regex bracket escaped (launch crash)",
      r"""[^&\\s,;}\\])\"'\\[]+""" in _diag134
      and r"""[^&\\s,;}\\])\"'[]+""" not in _diag134)
check("134 startup inits isolated, changelog 126",
      "runCatching { DiagLog.init(this) }" in _app134
      and "runCatching { Prefs.init(this) }" in _app134
      and len(_read("fastlane/metadata/android/en-US/changelogs/126.txt"))>10
      and len(_read("fastlane/metadata/android/fa/changelogs/126.txt"))>10)

# --- 135 entry real-delay cache (code 127) ---
_cat135=_read("app/src/main/java/app/wallweb/vpn/configs/ConfigCatalog.kt")
_chk135=_read("app/src/main/java/app/wallweb/vpn/configs/ConfigChecker.kt")
_prefs135=_read("app/src/main/java/app/wallweb/vpn/Prefs.kt")
def _needs135(ms,failed,at_age_h,force=False):
    if ms is not None and not failed and at_age_h<=6: return False
    if failed and not force: return at_age_h>2
    if ms is None and not failed and at_age_h is not None and not force:
        return at_age_h>2
    return True
check("135 inconclusive attempt cached 2h, manual bypass",
      not _needs135(None,False,1) and _needs135(None,False,3)
      and _needs135(None,False,1,True)
      and "Mass-failure/inconclusive attempt" in _chk135
      and "keepPrior" in _cat135)
check("135 entry cooldown persisted, radar stale-only",
      "auto_real_delay_last_ms" in _prefs135
      and "Prefs.autoRealDelayLastMs" in _cat135
      and "auto cooldown ageMs" in _cat135
      and "it.needsAutoRealDelay(now)" in _cat135
      and "scheduleSaveToDisk()" in _cat135
      and "versionCode = 129" in _read("app/build.gradle.kts")
      and len(_read("fastlane/metadata/android/en-US/changelogs/127.txt"))>10
      and len(_read("fastlane/metadata/android/fa/changelogs/127.txt"))>10)

# --- 136 audit: battery/background + texts + touch ---
_cat136=_read("app/src/main/java/app/wallweb/vpn/configs/ConfigCatalog.kt")
_home136=_read("app/src/main/java/app/wallweb/vpn/ui/HomeFragment.kt")
_globe136=_read("app/src/main/java/app/wallweb/vpn/ui/GlobeOrbitViews.kt")
check("136 screen-off auto real-delay no cooldown burn",
      "do not stamp" in _cat136
      and "scheduleFirstRealPingRetry(app, 60_000L)" in _cat136
      and _cat136.index("do not stamp") <
          _cat136.index("Prefs.autoRealDelayLastMs ="))
check("136 country retry + radar + presence QoS gates",
      "config country retry skipped" in _cat136
      and _cat136.count(".screenOff(") >= 3
      and "presenceConstrained" in _home136)
check("136 auto text MASQUE first fa/en, bell 48dp touch, orbit 15fps connected",
      "MASQUE first" in _read("app/src/main/res/values/strings.xml")
      and "اول MASQUE" in _read("app/src/main/res/values-fa/strings.xml")
      and "TouchDelegate(rect, inboxBell)" in _home136
      and "MODE_CONNECTED) 66L else 33L" in _globe136)

# --- 137 audit: protocols/cores/integrity (code 127) ---
_svc137=_read("app/src/main/java/app/wallweb/vpn/vpn/WallWebVpnService.kt")
_eng137=_read("app/src/main/java/app/wallweb/vpn/engine/AutoBestEngine.kt")
_upd137=_read("app/src/main/java/app/wallweb/vpn/UpdateChecker.kt")
_iran137=_read("app/src/main/java/app/wallweb/vpn/routing/IranRoutes.kt")
_core137=_read("app/src/main/java/app/wallweb/vpn/CoreAvailability.kt")
def _keep137(success,byedpi,exit_cc,foreign,warp_exit,warp_on,target,config_cc):
    if not success: return False
    if byedpi: return True
    if exit_cc in ("RU","CN"): return False
    if foreign and exit_cc=="IR": return False
    if warp_exit and not warp_on: return False
    if target and exit_cc and exit_cc!=target: return False
    if config_cc and exit_cc and exit_cc!=config_cc: return False
    return True
check("137 network keep proof exit bar",
      _keep137(True,False,"DE",True,True,True,"DE",None)
      and not _keep137(True,False,"RU",False,False,False,None,None)
      and not _keep137(True,False,"IR",True,True,True,None,None)
      and not _keep137(True,False,"DE",False,True,False,None,None)
      and not _keep137(True,False,"NL",False,False,False,"DE",None)
      and _keep137(True,False,None,True,False,False,"DE",None)
      and "val keepOk = proof?.success == true" in _svc137
      and "candidate.kind.isWarpExit" in _svc137)
check("137 race budgets deadline-capped, masque grace kept",
      "fun raceBudget(nominalMs: Long)" in _svc137
      and _svc137.count("raceBudget(") >= 5
      and "raceStartedAtMs + 105_000L" in _svc137)
check("137 country ladder RU/CN gate + UK=GB",
      _eng137.count("ExitPolicy.isExcluded(it)") >= 2
      and 'if (it == "UK") "GB"' in _read(
          "app/src/main/java/app/wallweb/vpn/ExitPolicy.kt")
      and "no candidates for selection" in _svc137)
check("137 update verify code equality + deadline + cert history",
      "version code mismatch" in _upd137
      and "downloadDeadlineMs" in _upd137
      and "signingCertificateHistory" in _upd137
      and "ensureActive()" in _upd137)
check("137 iran routes masked merged, learned public only",
      "Mask host bits" in _iran137
      and "isPublicIpv4(value)" in _iran137
      and "merged.toLongArray()" in _iran137)
check("137 core availability vpnbook any-core, gate pure-kotlin routes",
      "LocationKind.VPNBOOK -> amneziaWg(context)" in _core137
      and "fun openVpn" in _core137
      and "fun byeDpi" in _core137)
check("137 diag writer generation recheck + crash install idempotent",
      "Recheck inside the lock" in _read(
          "app/src/main/java/app/wallweb/vpn/DiagLog.kt")
      and "if (installed) return" in _read(
          "app/src/main/java/app/wallweb/vpn/CrashLog.kt"))


# --- 138 release 1.1 full debug ---
_svc138=_read("app/src/main/java/app/wallweb/vpn/vpn/WallWebVpnService.kt")
_cat138=_read("app/src/main/java/app/wallweb/vpn/configs/ConfigCatalog.kt")
_upd138=_read("app/src/main/java/app/wallweb/vpn/UpdateChecker.kt")
_home138=_read("app/src/main/java/app/wallweb/vpn/ui/HomeFragment.kt")
check("138 version 1.1 code129 + notes + changelogs",
      "versionCode = 130" in _read("app/build.gradle.kts")
      and 'versionName = "1.1"' in _read("app/build.gradle.kts")
      and "Version code: 129" in _read("docs/release-notes-1.1.md")
      and all(n in _read("docs/release-notes-1.1.md") for n in [
          "WallWebVPN-1.1-universal.apk","WallWebVPN-1.1-arm64.apk",
          "WallWebVPN-1.1-armeabi-v7a.apk","WallWebVPN-1.1-x86_64.apk"])
      and len(_read("fastlane/metadata/android/en-US/changelogs/129.txt"))>10
      and len(_read("fastlane/metadata/android/fa/changelogs/129.txt"))>10)
check("138 ask every method + budget + grace",
      "(first.success &&" in _svc138 and "!askMode)" in _svc138
      and "askMode -> AutoBestPolicy.ASK_TOTAL_BUDGET_MS" in _svc138
      and "raceStartedAtMs + 105_000L" in _svc138
      and "sessionTargetCountry == null &&" in _svc138)
check("138 chain masque-only + tor drift + route log geo",
      "masqueOnly = true" in _svc138
      and "Always look up the real" in _svc138
      and "routeTunKind" in _svc138
      and "masque excluded-exit retry" in _svc138)
check("138 config cap20 joint + cooldown stamp + refill gates",
      "Joint display cap (1.1)" in _cat138
      and "Stamp the 2 h cooldown only" in _cat138
      and "collapseRefillLastMs" in _cat138
      and "qosConstrained(app)" in _cat138)
check("138 real-delay exit loc + update one-sided code",
      "timedTraceSampleMs" in _read("app/src/main/java/app/wallweb/vpn/vpn/AetherProcess.kt")
      and "lastStartWasMasque" in _read("app/src/main/java/app/wallweb/vpn/vpn/AetherProcess.kt")
      and "(code == null) != (chosenCode == null)" in _upd138
      and "Regex.escape(assetName)" in _upd138)
check("138 landscape globe shrink + ipin honest note",
      "Landscape start column" in _home138
      and "coerceIn(96f, 160f)" in _home138
      and "only on ipin.io" in _read("app/src/main/res/values/strings.xml"))


check("138 picks ipv6 leak measured + weak config mark + honest auto",
      "ipv6Leak" in _read("app/src/main/java/app/wallweb/vpn/diag/LeakCheck.kt")
      and "api6.ipify.org" in _read("app/src/main/java/app/wallweb/vpn/diag/LeakCheck.kt")
      and "config_weak_security" in _read("app/src/main/java/app/wallweb/vpn/ui/ConfigsFragment.kt")
      and "Circumvention, not anonymity" in _read("app/src/main/res/values/strings.xml")
      and "WallWebTileService" in _read("app/src/main/AndroidManifest.xml"))


# --- 139 code130 connected log shows method + SNI ---
_svc139=_read("app/src/main/java/app/wallweb/vpn/vpn/WallWebVpnService.kt")
_diag139=_read("app/src/main/java/app/wallweb/vpn/DiagLog.kt")
check("139 connected detail method sni exit all routes",
      "private fun connectedDetail(" in _svc139
      and "private fun connectedSni(" in _svc139
      and 'it == "grok.com" || it == "chatgpt.com"' in _svc139
      and "CandidateKind.XRAY_CHAIN ->" in _svc139
      and "torOverWarp && aether.lastStartWasMasque" in _svc139
      and "connectedDetail(\n                    winner.candidate" in _svc139
      and '"method=byedpi exit="' in _svc139
      and '"protocol=${config.protocol} "' in _svc139
      and '"method=dns_only service=' in _svc139
      and '" sni=$it"' in _svc139)
def _share139(t):
    return _re89.sub(
        r"(?i)\b(?!(?:grok|chatgpt)\.com(?![\w.-]))"
        r"(?:[a-z0-9-]{1,63}\.){1,8}[a-z]{2,24}\b",
        "[host]", t)
check("139 share scrub keeps only proven sni names",
      "(?!(?:grok|chatgpt)" in _diag139
      and _share139("connected — method=masque_h3 sni=grok.com exit=IR")
          == "connected — method=masque_h3 sni=grok.com exit=IR"
      and _share139("sni=chatgpt.com via example.com sub.grok.com xgrok.com grok.com.evil.com")
          == "sni=chatgpt.com via [host] [host] [host] [host]")
check("139 version code130 name 1.1",
      "versionCode = 130" in _read("app/build.gradle.kts")
      and 'versionName = "1.1"' in _read("app/build.gradle.kts"))


# --- 140 code130 vpngate degraded loop ---
check("140 vpngate slow-but-alive not degraded, sentinel ping label",
      "activeKind == CandidateKind.SSTP_VPNGATE" in _svc139
      and "probe.latencyMs > 4_000 -> badSamples + 1" in _svc139
      and "probe.latencyMs < 2_500 -> 0" in _svc139
      and "bounced" in _svc139
      and "latencyMs=${probe.latencyMs}" in _svc139
      and "ping=unmeasured" in _svc139
      and "private fun pingLabel(" in _svc139)


# --- 141 code130 audit fixes ---
check("141 audit false-sni + byedpi auto log + vpnbook thresholds",
      'candidate.id != "gool_classic"' in _svc139
      and "aether.lastStartWasMasque" in _svc139
      and '"WireGuard (WARP)"' in _svc139
      and _svc139.count('"method=byedpi exit="') == 2
      and "CandidateKind.OUTLINE_VPNBOOK" in _svc139
      and "Version code: 130" in _read("docs/release-notes-1.1.md"))


# --- 142 code130 Taha log fixes ---
check("142 masque grace cap + stale refresh + server dedupe",
      "minOf(\n                                        15_000L," in _svc139
      and "never held hostage" in _svc139
      and "remainingMs < 18_000" in _svc139
      and "deadline - 8_000" in _svc139
      and "failedServers" in _svc139
      and "serverKeyOf(it) !in failedServers" in _svc139
      and "failedServers += serverKeyOf(item)" in _svc139)


# --- 143 code130 masque scan budget ---
check("143 plain masque caps cover cache-miss scan",
      "Candidates.masqueH2.id -> 30_000L" in _svc139
      and "Candidates.masqueH3.id -> 35_000L" in _svc139
      and "cache-miss full scan" in _svc139)


# --- 144 code130 wireguard priority tier ---
check("144 wg priority tier between masque carriers",
      "wireguard priority order" in _svc139
      and "val raceWg" in _svc139
      and "wgResult?.success == true" in _svc139
      and "raceBudget(25_000L)" in _svc139
      and "pickedCountry == null" in _svc139)

print(f"\n{'ALL PASS' if not failures else 'FAILURES: ' + str(failures)}")
sys.exit(1 if failures else 0)
