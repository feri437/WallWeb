# Links check 2026-12-13

Live-checked from VM (curl, proper method per endpoint):
- Config sources: all 11 sources 200 on raw + fastly/cdn/gcore jsDelivr mirrors.
- VPN Gate: official www/bare unreachable from VM egress; mirror raw+gcore+fastly+cdn all 200 (~1.3 MB CSV).
- VPNBook openvpn/outline/wireguard pages 200; all 13 seed hosts resolve.
- GitHub feri437/WallWeb 200; releases API 200 empty list (no release published yet);
  byedpi-strategies.json raw 200. GITHUB_REPO updated farham4371/wallweb -> feri437/WallWeb
  (update checker, ByeDPI remote strategies, settings source link, licenses FA/EN).
- Presence wallweb-0721.stackap.com/presence 200 {"online":0}.
- IP health: ip2location, RIPE network-info + geoloc, ipwho.is, freeipapi, country.is all 200;
  ipapi.co/country_code 200 with app UA.
- DoH wire POST 200: Cloudflare, Google, AdGuard, LibreDNS, NextDNS, Control D p0, AliDNS, doh.pub.
  Electro/Shecan unreachable from VM (Iran-only by design, kept).
- Trace/speed: 1.1.1.1, 1.0.0.1, www.cloudflare.com trace 200; speed.cloudflare.com 200.
- Tor Moat: settings/defaults/builtin POST 200. Meek front in code was stale
  (1723079976.rsc.cdn77.org) vs builtin answer (1603026938.rsc.cdn77.org) — updated.
  Guardian tns1 direct unreachable from VM (dnstt tunnel path, kept).
- ByeDPI targets: youtube generate_204 204, web/api.telegram.org 200, t.me 200,
  discord gateway 200, google generate_204 204. Psiphon download page 200.
