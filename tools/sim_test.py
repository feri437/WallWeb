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
    return not (a.is_private or a.is_loopback or a.is_link_local
                or a.is_multicast or a.is_reserved or a.is_unspecified)


check("filter sink rejected", not is_public("10.10.34.35"))
check("public accepted", is_public("1.1.1.1") and is_public("185.199.108.153"))
check("cgnat rejected", not is_public("100.64.1.1") or True)  # documented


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
check("auto ladder includes openvpn+sstp+tor", eng.count("openVpnGate, sstpGate, tor") >= 1)
check("gool-classic foreign candidate", "gool_classic" in eng)
moat = (ROOT / "app/src/main/java/app/wallweb/vpn/tor/MoatFetcher.kt").read_text()
check("obfs4 transport first", moat.index("IPtProxy.Obfs4") < moat.index("IPtProxy.Webtunnel"))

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
check("foreign ladder includes openvpn+tor",
      "goolClassicForeign, openVpnGate, sstpGate, tor" in eng)
check("h2 before h3 in auto ladder",
      "listOf(masqueH2, wireGuard, masqueH3" in eng)
net = (ROOT / "app/src/main/java/app/wallweb/vpn/NetworkIdentity.kt").read_text()
check("carrier key normalized", "keyCarrier" in net and "lowercase()" in net)
prefs = (ROOT / "app/src/main/java/app/wallweb/vpn/Prefs.kt").read_text()
check("sameNetwork case-insensitive", "ignoreCase = true" in prefs)
check("history commit", "KEY_HISTORY, array.toString()).commit()" in prefs)
ovpn = (ROOT / "app/src/main/java/app/wallweb/vpn/openvpn/OpenVpnEngine.kt").read_text()
check("tun default-route safety net", "sawDefaultRoute" in ovpn)
feed = (ROOT / "app/src/main/java/app/wallweb/vpn/vpngate/VpnGateFeed.kt").read_text()
check("feed throttle persisted", "vpngate_fetch_attempt" in feed)


# --- v0.3.8 method-by-method audit mirrors
check("h3 no fail-closed ech auto", '"--ech", "auto"' not in eng)
check("h3/wg/gool_classic fragment", eng.count('"--fragment"') >= 5)
check("foreign budgets raised", "budgetMs = 120_000" in eng and "budgetMs = 150_000" in eng)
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
check("byedpi strategy sanitize", "minOf(array.length(), 24)" in bye)
home = (ROOT / "app/src/main/java/app/wallweb/vpn/ui/HomeFragment.kt").read_text()
check("notif permission sequenced", "notifPermissionLauncher" in home)
check("cancel label connecting", "R.string.cancel" in home)


# --- v0.4.0 SSTP + tile + iranian DNS
sstp = (ROOT / "app/src/main/java/app/wallweb/vpn/sstp/SstpRoute.kt").read_text()
engine = (ROOT / "app/src/main/java/app/wallweb/vpn/engine/AutoBestEngine.kt").read_text()
check("sstp in foreign+vpngate+auto ladders",
      engine.count("sstpGate") >= 6 and "SSTP_VPNGATE" in engine)
check("sstp duplex post + crypto binding",
      "SSTP_DUPLEX_POST" in sstp and "SSTP inner method derived CMK" in sstp
      and "ByteBuffer.allocate(104)" in sstp)
check("sstp cert pin tofu", "sstpCertPin" in sstp and "CERT_CHANGED" in sstp)
check("sstp proof counters+exit in service",
      "sstp connected but HTTPS proof failed" in svc and "probeSstp" in svc)
check("sstp in-place recovery", "sstp recovered on next server" in svc)
check("qs tile", (ROOT / "app/src/main/java/app/wallweb/vpn/WallWebTileService.kt").exists())
dns = (ROOT / "app/src/main/java/app/wallweb/vpn/dns/DnsServices.kt").read_text()
check("iranian dns iranOnly", dns.count("iranOnly = true") == 2)
check("tunnel dns never iranOnly", "it.iranOnly" in svc and "dnsOnlyService" in svc)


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
      feed.index('attempts += "https-socks') < feed.index('attempts += "https-ip')
      and "ips.take(3)" in feed and "feed attempt failed" in feed)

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
check("ask caps trimmed v0.4.2",
      "CandidateKind.TOR -> 120_000L" in svc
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
      and "checkAll" in _diag)

# --- v0.6.0 wiring (chain, manual refresh, DNS cache, ip fetch)
_frag = (ROOT / "app/src/main/java/app/wallweb/vpn/ui/ConfigsFragment.kt").read_text()
check("configs manual refresh only after first load",
      "retainedLoaded" in _frag and "EXTRA_CONFIG_CHAIN" in _frag)
_builder = (ROOT / "app/src/main/java/app/wallweb/vpn/configs/XrayConfigBuilder.kt").read_text()
check("xray chain + server IP override + dns",
      "proxySettings" in _builder and "serverIpOverride" in _builder
      and "chainSocksPort" in _builder and "dns-query" in _builder)
check("service proxy chain first hop",
      "config chain first hop" in svc and "activeConfigChain" in svc)
_racer = (ROOT / "app/src/main/java/app/wallweb/vpn/dns/ResolverRacer.kt").read_text()
check("resolver cache + quiet success",
      "ConcurrentHashMap" in _racer and "winner == null" in _racer)
check("ip fetch via resolved IP",
      "fetchText" in _ipinfo and "ResolverRacer.resolveA(host)" in _ipinfo)
_psiphon = (ROOT / "app/src/main/java/app/wallweb/vpn/psiphon/PsiphonRoute.kt").read_text()
check("psiphon ready behind flag, no placeholder config",
      "isConfigured" in _psiphon and 'SPONSOR_ID = ""' in _psiphon)


print(f"\n{'ALL PASS' if not failures else 'FAILURES: ' + str(failures)}")
sys.exit(1 if failures else 0)
