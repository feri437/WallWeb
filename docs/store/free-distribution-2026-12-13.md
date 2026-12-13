# Free distribution / Play Protect — deep check (2026-12-13)

Goal: remove/reduce Play Protect "App scan recommended" for sideloaded
WallWeb, free, no Play Store, no card. Verdict first, then every route.

## Verdict
No free route guarantees removal for the general public. The prompt is
Google-side reputation for an exact unseen APK. What free routes do:
(1) get that exact build scanned/known, (2) accumulate installs/scans
on one stable package+key, (3) put the app in stores whose installs are
pre-scanned for their users, (4) register identity for the 2027
developer-verification rollout. Appeals do NOT remove the unknown-app
prompt; they are only for harmful/blocked classification (package +
VirusTotal APK SHA-256; decisions final, no reply).

## Prepared in this repo (done)
- Fastlane metadata `fastlane/metadata/android/{en-US,fa}/`:
  title, short/full description, changelog 92, icon.png 512,
  featureGraphic.png 1024x500. Missing: real phone screenshots
  (do not fake; add 2-4 from Farham's phone, status bar cropped).
- `tools/prepare_github_release.py`: verifies identity/permissions,
  emits `dist/release-<v>/WallWeb-<v>.apk + SHA256SUMS.txt +
  release-notes.md` (tested on 0.7.63, sha256sum -c OK).
  Publish (parent, needs GitHub auth): tag `v<version>`, attach all
  three files to feri437/WallWeb release. Stable asset name matters:
  Obtainium + IzzyOnDroid pull from tagged releases.
- README already carries package + certificate SHA-256 + Scan-app note.

## Route by route
1. **GitHub Releases + Obtainium** — free, ready now. Reputation:
   indirect (more installs/scans of one identity). Obtainium installs
   are still sideloads to Play Protect.
2. **Scan app per build** — free, only direct lever. Do it on a test
   phone for the exact public APK before announcing each version.
3. **IzzyOnDroid** — free, developer-signed APK from GitHub releases,
   Fastlane metadata (prepared). BLOCKERS today: (a) APK 42 MB >
   30 MB per-file limit (exceptions exist, rule-of-thumb; shrinking
   means dropping/splitting native cores — Xray 36 MB raw alone);
   (b) AI policy: apps fully/partly created by generative AI are
   "strongly opposed", vibe-coded rejected, lack of transparency =
   rejection. WallWeb code is largely AI-written; submitting without
   disclosing would violate their policy. Do NOT submit deceptively.
   Realistic only if Farham discloses and they accept, or code is
   rewritten/owned by humans. Screenshots also missing.
4. **F-Droid main** — free, builds from source, signs with F-Droid key
   unless reproducible build matches developer APK. Blockers: native
   cores must build from source in their infra (Go/Rust/C++ toolchains,
   pinned), 3-month public development or proven users, anti-features
   review (third-party volunteer/config servers, presence count),
   appId should stem from owned domain (app.wallweb.vpn — domain
   ownership unproven). Long project, not a quick warning fix; and
   F-Droid-signed builds are a different identity from GitHub builds.
   Own F-Droid binary repo is possible anytime (self-hosted index)
   but adds no Google reputation.
5. **Accrescent** — free, developer-signed, strict review, VPN-as-core
   allowed. Alpha, funding-short; new submissions unlikely accepted
   for now. Watch, don't count on it.
6. **Zapstore** — free, Nostr identity, developer-signed arm64 APK,
   claim links signing cert to pubkey (needs keystore access by
   Farham/parent). Small audience; installs still sideload-class.
7. **Aptoide Connect** — free submission, distributes to Aptoide +
   partners (Xiaomi, APKPure, OPPO...). Ownership proof required;
   warns package likely needs Google developer verification. Worth
   trying after GitHub release; account is Farham's to create.
8. **Uptodown / APKPure / APKMirror** — free publisher submission,
   VirusTotal/signature panels. Reputation indirect; mirror copies
   can go stale. Uptodown cleanest of the three.
9. **Huawei AppGallery** — free, individual ID + bank card check.
   Only Huawei users; identity step is Farham's.
10. **Xiaomi GetApps / OPPO / Vivo / Honor / Transsion** — free,
    identity checks, region-gated consoles. These are Google
    developer-verification participating stores for 2027; listing
    there helps their users, not general sideloads.
11. **Samsung Galaxy Store** — free but commercial seller status:
    corporate + D-U-N-S + bank/PayPal in practice. Not viable solo.
12. **Amazon Appstore** — free account, but Android-phone support
    ended Aug 2025; Fire devices only. Useless for WallWeb phones.
13. **Indus (India) / RuStore (Russia)** — free listing; wrong
    audience, RuStore exit-country policy conflicts (RU excluded).
14. **Cafe Bazaar / Myket (Iran)** — closest audience. Bazaar: annual
    subscription fee (~400k rial, sources vary) + national ID/phone
    verification; Myket: identity + phone verification. VPN category
    acceptance in Iranian stores is doubtful and listing a
    circumvention tool domestically has legal exposure for Farham.
    Not recommended without his explicit decision.
15. **Android Developer Console limited distribution** — free, no
    government ID, Google account + 2SV + payments profile, up to
    50 authorized devices via QR/link. Not public distribution;
    does not guarantee prompt removal. Useful for testers only.
16. **Full developer verification** — $25 + government ID, register
    package + cert SHA-256. The sanctioned public route for 2027;
    still no guaranteed prompt removal today. Farham-only step.
17. **VirusTotal** — free public second opinion; does not feed Play
    Protect. Upload only public release APKs.
18. **Reputation hygiene (already done)** — same package/key forever,
    lean permissions, targetSdk 35, non-debuggable, v3 signing,
    release verifier gate. Never: installer spoofing, verifier/Play
    Protect disabling, debug/shared keys, key/package churn.

## Recommended order
1. Publish GitHub release v0.7.63 with SHA256SUMS (prepared bundle).
2. Scan app once on Farham's phone for that exact APK; announce.
3. Add real screenshots to Fastlane; keep metadata current per release.
4. Try Aptoide Connect + Uptodown (Farham creates accounts).
5. Decide IzzyOnDroid only with honest AI disclosure + size plan;
   F-Droid only as a long-term source-build project.
6. Before 2027 rollout: limited (free, testers) or full ($25+ID)
   developer verification — Farham's identity decision.

Sources: developer.android.com developer-verification FAQ/blog
2026-11-19; izzyondroid.org AppInclusionPolicy/Fastlane (checked
2026-12-13, incl. AI policy + 30 MB); f-droid.org Inclusion_Policy;
accrescent.app requirements/future; zapstore.dev/help/publish;
docs.connect.aptoide.com submission; developer.amazon.com app
submission; Samsung/Huawei/Xiaomi store guides (Oct-Dec 2026).
