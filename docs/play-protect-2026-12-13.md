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

## Why other sideloaded apps show no prompt (deep check, v0.7.56)

They are usually not using a secret APK flag. The common reasons are:
1. **Already known to Google**: the exact APK, package, or signing
   certificate has been scanned/seen widely (Play, another store Google
   crawls, many installs, or a previous "Scan app"). Reputation scales
   with distribution and certificate history, not app quality alone.
2. **Same identity for years**: stable package + same private release key.
   Changing key/package resets reputation and breaks updates. WallWeb's
   certificate is RSA-4096, DN `CN=WallWeb, O=WallWeb, C=IR`, SHA-256
   `c8240e906df61fc0ec91087f8b2841fa5c12f88d6948f44e447ce659446b5328`
   (verified on the v0.7.55 APK; v3 verifies, minSdk 29).
3. **Lower-risk surface**: no SMS/accessibility/notification-listener/
   install-packages permissions, current targetSdk, non-debuggable.
   WallWeb already meets this; its remaining risk signals are inherent:
   VpnService, foreground service, notifications, and large native cores
   (Xray/Tor/Aether/AmneziaWG/OpenVPN/ByeDPI) — removing them would remove
   the app. Native code itself is not a bypass lever.
4. **Installer source**: Play/store installs are pre-scanned; browser,
   messenger and file-manager installs are the classic sideload path and
   get the unknown-app screening. Spoofing installer source / disabling
   the verifier is a bypass — not legitimate, not implemented.
5. **VirusTotal**: a clean VirusTotal report is a useful public second
   opinion and hash reference, but it does not feed Play Protect
   reputation and does not remove the prompt. Upload only public release
   APKs (submissions are shared), never private builds.
6. **Developer verification (2026/27)**: enforcement began 2026-09-30 in
   Brazil/Indonesia/Singapore/Thailand for participating stores; global
   rollout begins Jan 2027 and expands to all sources over months.
   Full outside-Play registration: Android Developer Console, $25 +
   identity verification, register package + signing SHA-256.
   Limited distribution (student/hobbyist): free, no ID verification,
   up to 50 associated devices — not public distribution, and Farham is
   not a student, so do not claim student status. Registration is an
   identity step only Farham can do; it prevents future unregistered-app
   blocks, it is not a guaranteed Play Protect prompt removal today.

## Legitimate reputation plan (implemented/documented v0.7.56)
- Keep package + key forever; back up keystore securely (loss = new
  identity, no updates, reputation reset).
- Publish every release from the one GitHub repo with APK SHA-256 and
  the signing fingerprint above (README now carries it).
- For each public build, tap **Scan app** once on a test phone before
  announcing, so Google evaluates that exact APK early.
- Optional: upload the public release APK to VirusTotal and link the
  report; do not expect it to change Play Protect.
- Before the 2027 rollout reaches Iran/sideloads, register in Android
  Developer Console (full distribution) if Farham accepts $25 + ID.
- Never: installer spoofing, verifier disabling, telling users to turn
  off Play Protect, debug/public keys, or package/key churn.
