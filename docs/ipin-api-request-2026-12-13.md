# ipin.io health/risk — status and API request draft (2026-12-13)

Farham order: IP health/risk must be checked on ipin.io (http://ipin.io).

Checked 2026-12-13:
- ipin.io shows fraud_score 0–100 (higher = riskier), is_proxy / is_vpn /
  is_tor / is_datacenter, usage type, native-IP evaluation.
- No documented public API / key signup was found on the site.
- Terms of Use (https://ipin.io/terms/terms_of_use): results may be used
  for internal/personal/business purposes, but providing access that
  competes with or substitutes for the service needs written permission;
  automated workloads must use reasonable rates and not bypass limits.
- Contact page (https://ipin.io/terms/contact): API cooperation /
  enterprise integration via business@ipin.io.

Therefore the app does NOT scrape the signed website endpoint and does
NOT show another site's number as ipin's. In-app: badge stays honest
"ipin.io risk: ?", detail button copies the IP and opens ipin.io.
Background risk fills that could never produce an ipin score were
stopped (data/battery), and first-load no longer waits 90 s for them.

## Draft email (needs Farham approval before sending)

To: business@ipin.io
Subject: API access request for IP risk score — WallWeb app

Hello,

I build the WallWeb VPN app (Android, free) and would like to show IP
health/risk (fraud_score, proxy/VPN/Tor/datacenter flags) inside the
app for server/exit IPs, with ipin.io named as the source.

Do you offer a public API, or permission/key for this use? If yes,
please share pricing, rate limits, and terms. Expected volume is
modest (per-user lookups, cached).

Thank you.
— Farham
