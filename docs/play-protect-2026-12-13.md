# Play Protect «App scan recommended» — honest verdict (2026-12-13)

Screenshot dialog: “Play Protect hasn't seen this app before… send this app to Google for a security scan” + “Install without scanning”. This is the **unknown/unseen-app reputation prompt**, not a malware detection and not a block.

## Can it be fully removed without Play Store / card?
No code change can guarantee removal. Google's own Play Protect help says an app from outside Play that has never been scanned may get a scan recommendation; scanning sends app details to Google for code-level evaluation. Reputation is Google-side (signing certificate + package + how widely seen/scanned), not an APK flag. Appeals do not remove the unseen-app message. Do NOT tell users to disable Play Protect.

## Already correct in WallWeb
- Private release key (not debug/public), v2+v3 signing, stable identity; minSdk 29 / targetSdk 35.
- Lean permissions: no SMS/accessibility/notification-listener/QUERY_ALL_PACKAGES/install-packages; cleartext off, backup off.
- R8 minify + shrink, arm64-only native libs.

## Applied v0.7.54 (safe, may help reputation over time)
- v4 signing enabled alongside v2/v3; release explicitly non-debuggable (app + JNI).
- Manifest metadata: appCategory, localized description, roundIcon.
- Keep signing every release with the SAME key and same package `app.wallweb.vpn`; publish from one stable source (GitHub feri437/WallWeb) with SHA-256 checksums so scans/installs accumulate on one identity.

## Real routes to reduce/remove
1. Let users tap **Scan app** once per new build (or enable “Improve harmful app detection”); after Google scans that exact APK, that build is known. Each new version is a new unseen APK, so the prompt can return.
2. Android Developer Console developer verification for outside-Play distribution (register package + SHA-256 signing fingerprint, prove key ownership). Official docs: student/hobbyist account type has fewer requirements and no fee; standard account needs legal identity/address verification. This is the sanctioned no-Play-Store route as verification rolls out (Sep 2026 first regions, global 2027). It requires Farham's own identity step — cannot be done in code.
3. Google Play distribution (needs Play Console account/card) — excluded by request.

Sources: support.google.com/googleplay/answer/2812853 ; developer.android.com/developer-verification/guides/android-developer-console
