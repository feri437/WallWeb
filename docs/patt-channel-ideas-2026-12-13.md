# Patt channel ideas — research verdicts (2026-12-13)

Scope: Serverless-for-Iran + MITM-DomainFronting (patterniha), FreeSocks,
Firefox free VPN, usque-style WARP→Proton chain. Rule applied throughout:
a method ships only if genuinely free/permanent, and no permission-gated
code, configs, credentials, or service access is copied or embedded.
No version bump. One small guard check was implemented (see bottom);
everything else is a documented decision, not code.

## Verdict table

| Idea | Free/permanent? | License / permission | Implement in WallWeb? |
|---|---|---|---|
| Serverless-for-Iran | Yes — no server at all, runs on the phone | GPL-3.0 configs (copyleft) | Not now. Own-parameter light mode is possible later; do not copy their tuned config |
| MITM-DomainFronting | Yes — client-only | GPL-3.0 config; needs user-installed CA | No. Browser-only on Android, CA risk, short destination list |
| FreeSocks | Yes — free tier, nonprofit | Service keys are per-user; no embed permission | Nothing to remove (no references); do not embed key issuance |
| Firefox free VPN | Free 50 GB/mo, browser-only, Iran not supported | Mozilla called third-party use "unauthorized" abuse | No |
| usque WARP→Proton chain | Proton Free is permanent, 1 device, random country | usque code MIT, but Proton guest/account automation is ToS-gated | Chain already exists via Aether; only user-imported WireGuard config is allowed, as a future feature |

## 1. Serverless-for-Iran (patterniha)

- What it is: a published Xray subscription (fragA/fragB profiles) that
  connects **directly** to real destinations with TCP/TLS fragmentation
  (`finalmask`), FakeDNS and careful DNS rules — no proxy server, no
  account, nothing to pay for, nothing that can expire. Requires
  Xray-core ≥ 26.6.27; WallWeb bundles 26.11.9, so the core is new enough.
- Hard limits (author-stated): destinations whose IPs are blocked
  wholesale from Iran stay unreachable, and sanctioned services still see
  an Iranian IP, because the exit IP never changes. Client connection
  tests are not indicative for this config type.
- License: GitHub detects GPL-3.0 for
  https://github.com/patterniha/Serverless-for-Iran (one secondary summary
  says AGPL-3.0; either way it is copyleft). WallWeb itself is AGPL-3.0,
  so copyleft compatibility is not the blocker — the blocker is our own
  rule: the tuned fragment parameters **are** the product, and copying
  them (or fetching/redistributing their subscription as a built-in
  source) is copying a permission-gated config, which we do not do.
- What could be implemented cleanly later: an own-parameter
  "direct/light" Xray freedom outbound with fragmentation, tuned and
  phone-tested by us on Iranian carriers, labelled honestly
  (IP unchanged, not a foreign exit). Note overlap: the existing ByeDPI
  light mode already covers DPI-desync with the same honest label, and
  its notes record that ClientHello fragmentation is dropped in Iran —
  so a Serverless-style mode must prove on a real phone that it beats
  ByeDPI before it earns a method slot. Not a small change; not done here.
- Sources: https://github.com/patterniha ,
  https://deepwiki.com/patterniha/Serverless-for-Iran/1.1-getting-started-user-setup ,
  https://github.com/patterniha/Serverless-for-Iran/commit/4f45a7645fe9771bc550f93923262143da744706

## 2. MITM-DomainFronting (patterniha)

- What it is: generate a personal CA, install it as a trusted root, let
  Xray FakeDNS steer selected domains to a local TLS-MITM inbound that
  re-encrypts outbound to the CDN edge with a mismatched (fronted) SNI.
  Client-only, no server, GPL-3.0:
  https://github.com/patterniha/MITM-DomainFronting
- Why not in WallWeb:
  - Android apps targeting API 24+ do not trust user-installed CAs by
    default, and many pin certificates — the author and downstream docs
    agree it is effectively **browsers-only** on Android without root.
    WallWeb is a device-wide TUN app; a browser-only method that breaks
    inside Instagram/WhatsApp/etc. would read as "VPN broken".
  - It only reaches a short, rotting list of CDN-fronted destinations
    (Google/Fastly/Vercel/Netlify-class), not the open internet.
  - Security cost is real: a device-wide trusted CA whose private key
    lives on the phone. If that key ever leaks or is shared, anyone can
    MITM the user. Never ship a shared CA; per-user generation plus
    install UX plus warnings is a large, risky feature for a narrow gain.
- Sources: https://corpus.lantern.io/papers/2026-patterniha-mitm-domainfronting/ ,
  https://android-developers.googleblog.com/2016/07/changes-to-trusted-certificate.html ,
  https://github.com/duuuude/xray-mitm-openwrt/blob/HEAD/README.md

## 3. FreeSocks — not dead, and not referenced

- The "dead" premise does not hold as of this check: Unredacted resolved
  a FreeSocks outage on 2026-12-12, and FreeSocks v2 (Xray/Remnawave
  backend, anonymous number accounts via proof-of-work, free tier with a
  monthly traffic allowance, optional $5/mo membership) launched
  2026-07-20. It is a live, free, nonprofit service — but access keys are
  issued per user through their flow; embedding issuance or pooling keys
  in WallWeb would need their permission, which we do not have.
- App check: `grep -ri freesocks` over `app/src/main` (code, resources,
  manifest) finds **zero references** — there is nothing to remove.
  A guard check in `tools/sim_test.py` now fails if FreeSocks (or the
  other gated names below) ever creeps into app sources without this
  doc being revisited first.
- Sources: https://bsky.app/profile/unredacted.org/post/3n4j26zks3k2o ,
  https://www.techradar.com/vpn/vpn-privacy-security/its-time-to-punch-more-holes-in-the-closed-internet-this-free-vpn-now-promises-to-be-even-better-at-evading-censorship ,
  https://octant.build/impact/projects/freesocks-vpn

## 4. Firefox free built-in VPN

- Real and free (50 GB/month; unlimited only as a promo through
  2027-01-31), but it is a **browser-only proxy** (Fastly-operated)
  inside Firefox, needs a Mozilla account on desktop/Android, and
  Mozilla's supported-region list does not include Iran.
- Embedding it in a third-party app is not an offered integration:
  Mozilla support staff described third-party-app use of the free VPN as
  "potential abuse … by unauthorized third-party apps" and temporarily
  disrupted access over it. That is permission-gated service access —
  do not embed, do not replicate the token flow. Users who can use it
  should use Firefox itself.
- Sources: https://www.firefox.com/en-US/blog/built-in-vpn/ ,
  https://support.mozilla.org/en-US/kb/unable-find-built-vpn-firefox ,
  https://support.mozilla.org/en-US/user/kelimuttu/answers

## 5. usque Proton chain

- usque (Diniboy1123) and usque-app (GeorgeXie2333) are MIT-licensed
  unofficial WARP MASQUE clients; usque-app adds a chain exit through
  Proton VPN with native guest/account setup. The MIT code license does
  not grant any rights to Proton's service.
- Proton Free itself is genuinely free/permanent: no data cap, no card,
  1 device at a time, servers in 10 countries with random selection.
  But guest mode is a feature of Proton's **official** Android app.
  Proton's Terms prohibit bot/automated registration, multiple free
  accounts, credential sharing, and automated access that deviates from
  standard client behaviour. Replicating usque-app's guest registration
  or scraping account configs inside WallWeb would be exactly that —
  not allowed without Proton's permission (none obtained; Proton was
  not in the 2026-12-12 permission-email batch — a candidate if Farham
  wants to ask).
- What is already covered: WallWeb's chain method (Aether MASQUE first,
  then config through it, exit = config country) is the same topology
  as usque's WARP→chain-exit, without Proton.
- The one clearly allowed Proton path, as a future feature (not small,
  not done here): the user creates their **own** free Proton account,
  downloads a WireGuard `.conf` from Proton's own generator — Proton
  documents third-party WireGuard clients explicitly — and imports that
  file into WallWeb as a chain exit. Never bundle, pool, or share
  configs: they contain private keys and are bound to one account/device.
- Sources: https://github.com/GeorgeXie2333/usque-app ,
  https://proton.me/legal/terms , https://protonvpn.com/pricing ,
  https://protonvpn.com/support/wireguard-linux ,
  https://protonvpn.com/support/how-to-create-free-vpn-account

## Implemented in this pass (small, clearly allowed)

- This document.
- `tools/sim_test.py`: guard check asserting app sources contain no
  `freesocks`, `protonvpn`, `usque`, `patterniha`, or Firefox-VPN
  references — the removal/absence result above, locked in. If a future
  feature legitimately adds one (e.g. user-imported Proton WireGuard),
  update this doc and the guard together.
- No app code, no method, no version bump (stays 0.7.47 / code 76).
