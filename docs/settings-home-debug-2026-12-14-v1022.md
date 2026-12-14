# WallWeb 1.0 — official first release debug (2026-12-14)

versionName **1.0**, versionCode **115** (installs over the 1.0.21
pre-release line; in-app version text reads 1.0 everywhere — the only
user-visible version source is the package versionName, verified no
1.0.21/1.0.22 strings in FA/EN resources). Update check now compares
**versionCode** parsed from release notes (`Version code: 115` — parent
must include that line in the GitHub release notes) instead of
versionName, so 1.0 is never ranked older than 1.0.21. Note: installs
still on the old build cannot see 1.0 in their in-app check (their
checker compares names); the channel post is their delivery path.
Previous GitHub releases are deleted by parent after 1.0 publishes.

## Phone bugs fixed (Farham screenshots 15:22–15:27 Tehran, SamanTel)

### 1. Home bottom clipped (disconnected error + diagnostics button)
Root cause: compaction tiers under-counted fixed rows. Disconnected
state (last-used + target card + 2-line red error + diagnostics button)
overflowed the fragment height; error line 2 and the button clipped
above the tab bar. Fix (`ui/HomeFragment.kt`): height-budget tier
selection — largest tier whose fixed rows at tier sizes (map stays
fixed 224dp, never shrunk) + measured optional rows + font-scale
growth fits the measured fragment height; new emergency tier 6
(frame 72/button 64, cards 44, title 18, error 13sp maxLines 2,
diagnostics minHeight 44, hides last-used/notice/suggestion);
`emergencySticky` while the error is visible prevents tier 6↔4
oscillation. Sim budget: tier4 fixed 494 + optional 186 = 680 > 660dp
fragment (clipped, as photographed); tier6 458 + 164 = 622 fits;
connected route+DNS tier4 fits 700dp.

### 2. Copy report «That did not work» (Settings + Diagnostics)
Root cause (`DiagLog.copyVerified`): success required clipboard
read-back with exact-length equality. Android 10+/MIUI restricts
clipboard reads (focused app / IME / MIUI clipboard permission), so
read-back returns null/empty/trimmed even though `setPrimaryClip`
landed — Farham pasted a log right after the failure toast. Fix:
success = `setPrimaryClip` did not throw AND (read-back unavailable
OR loose match: equal length, prefix/head match, ≥90% length); a
clearly-different short read-back still fails; fallback caps
32k→16k→8k newest tail; outcome logged
(`report copy chars/readBack/ok`) so the next log shows why. Plain
clip kept. Share report path unchanged and verified in code.

### 3. Settings audit
- Backup copy, ipin IP copy (Diagnostics) and config ipin IP copy
  (Configs) used `sensitiveClip`, which MIUI hides from keyboard
  history and broke paste into ipin/import. Now plain
  `ClipData.newPlainText`; no `sensitiveClip` uses remain in fragments.
- FA/EN strings parity 662/662; no unwired layout Buttons found.
- Speed test disabled with explanation when not connected; ipin
  button correctly disabled until exit IP is known (greyed in the
  screenshot is correct behaviour, not a dead button).
- Update check: versionCode comparison (above); when a release has
  no APK asset, Download now opens the release page instead of
  dead-ending in verify-failed.

## Whole-app audit fixes (zero-to-hundred, 3 adversarial passes)

Configs/catalog/operator/update:
- Mass-failure real-delay rows were re-probed in a loop up to 240 s
  (inconclusive rows look untested to the repeat filter). Attempted
  keys are now excluded per pass.
- Collapse guard gaps: small/partial chunks and sustained ~30%
  success exiled the catalog chunk by chunk. Floor rule added: never
  exile below DIRECT_FLOOR (50) direct alive.
- Chain-held display could render 20 direct + 40 chain = 60
  rows/country (the hang the cap fixed). Shown chain rows capped at
  best 10/country, still marked «زنجیره»; pool untouched.
- Chain-only disk catalog was lost on restart; now restored.
  Collapse refill also triggers without a chain reserve, and the
  hourly stamp is set only when the load actually starts.
- Refresh resurrected chain-kept configs as untested direct (reserves
  cleared before carryMeasured). Reserve snapshot now taken first.
- Operator: unvalidated modem Wi-Fi (+20) beat validated cellular —
  wrong operator/SNI. +20 only when validated, else +2. Host MCCMNC
  no longer overrides a known SIM carrier name (SamanTel MVNO).
- Chain-held detail dialog hid Connect although row-tap connects via
  chain; Connect now shows for usable chain rows, and
  `chainFor()` includes real-delay-failed rows.

Official-release polish:
- README status updated from stale v0.3.0 to 1.0; store text no
  longer claims IP-risk scores (dropped feature) or lowest-risk exit.
- Permissions lean: INTERNET, ACCESS_NETWORK_STATE,
  FOREGROUND_SERVICE(+SPECIAL_USE), POST_NOTIFICATIONS. Signing
  unchanged (Play Protect continuity). Credit @Mr_f_ho stays.
- No SOCKS5 changes anywhere (Farham rule).

## Map exit flag (Farham add)

Connected: exit country's flag pill drawn on the Home map above the
pin (clamped inside the card, readable both themes); Iran exit shows
the Iran flag above the home dot, honestly; disconnected: no flag.
Drawn inside the fixed 224dp map — no layout growth, Home bottom
budget unchanged.

## Narcic Getway 4.3.7 ideas (clean-room, no code copied)

1. Chain connections — already in WallWeb and stricter: Aether
   MASQUE first hop, config through it, exit = config country;
   explicit chain never converts to direct; chain-held configs are
   kept for the chain even without a direct ping. Verified in code
   this round (chainFor/detail Connect fixes above).
2. Aether carrier with Windscribe/Proton exits — NOT added.
   Proton permission was requested and not granted; Windscribe is
   account-based. Embedding either without permission is out,
   same line as Psiphon/Lantern. Documented, not in channel post.
3. Multiple MASQUE SNIs for MCI — added as rotation: MCI/SamanTel
   grok.com → chatgpt.com, Irancell/others chatgpt.com → grok.com.
   An unproven MASQUE start on the same network advances to the
   next name; a proven name stays and is learned per network by
   NetworkAutopilot. Only the two field-proven names;
   www.cloudflare.com is never auto-rotated (Patt rule kept).

## Multi-pass check (Farham: «چند بار چک بزن کل برنامه رو»)

- Pass 1 — defects: 3 adversarial read-only audits (cores/protocols,
  configs/catalog/operator/widget/update/backup, UI all sections)
  + own Settings/Home/copy root-cause work. Fixes above.
- Pass 2 — re-audit: fresh-eyes audit of fixed areas + all
  sections/cores/protocols. Blockers found and fixed: tab-picked
  explicit chain could still fall back direct (now never); plain
  Auto race could accept config/Tor before the second MASQUE
  carrier (h3) was tried (both carriers now race sequentially,
  grace 60 s, foreign MASQUE gets its 75 s budget); SNI rotation
  could rotate away from a proven name after tunnel-ended (proven
  SNI pinned); Home fixed-card budget undercount ~30 dp (slack
  added, emergency tier6 488+164=652 ≤ 660); update check hard
  floor for official 1.0 if notes omit the code line; chain-held
  row exit-country now enforced via reserve lookup; catalog floor
  no longer freezes culling on healthy batches; clipboard 90%
  read-back now needs a shared prefix. Pass-2 residuals: IR target
  + chain/config/VPNBook slow-fails instead of upfront message;
  flag pill UK→Ukraine if a source emits UK, no-centroid country
  gets no flag; prevKnownForCarry stale ping across one extra load.
- Pass 3 — final verification: sim ALL PASS, Kotlin compile,
  layout budgets, FA/EN parity 662/662, user-visible version v1.0
  only, permissions lean, no SOCKS5 diff.

## Per-core verdicts (pass 1 audit, fixes applied marked ✓)

| Core/path | Verdict |
|---|---|
| Aether MASQUE h2/h3 | Defects D1/D2/D6 — D1 race budget 30→45 s + grace 20→35 s ✓, D2 final sort MASQUE-first ✓, D6 plain validated-unread retry = residual |
| Aether WireGuard/mim/gool/gool-classic | OK proof-wise; ladder-tail budget truncation D3 residual |
| AmneziaWG/WARP scan/WARP-in-WARP | D4 target-country ignored in probe = residual (known) |
| Xray config direct | OK |
| Xray proxy chain | D8 chain-held tab config could fall back direct — fixed mustChain ✓; explicit methods-list chain never substitutes ✓ |
| OpenVPN (Gate+Book)/SSTP/SoftEther | OK strict proof |
| Tor / Tor-over-WARP | Mostly OK; D10 single-shot target exit residual; Tor-over-WARP explicit-only |
| ByeDPI | D5 pre-empts MASQUE when toggle on + partial win = CONNECTED without notice = residual, needs Farham confirm on toggle meaning |
| VPNBook WG/Outline/OpenVPN | OK explicit-only |
| VPN Gate | OK; explicit ladder budget-capped D3 residual |
| DNS modes | Minor D12 IPv6 dead in DNS-only residual |

## Per-protocol verdicts (Protocols list)

| Protocol/method | Connect/switch/location/ask/proof/failure |
|---|---|
| Auto (MASQUE priority) | ✓ ladder order + race + final sort MASQUE-first; ask never auto-picks |
| Aether MASQUE h3 / h2 | ✓ proof warp=on+exit; SNI rotation added; D6 residual |
| WireGuard (WARP) | ✓ proof; budget tail D3 |
| AmneziaWG | ✓ explicit; D4 target residual |
| WARP scan / nested (mim/gool) | ✓ explicit; D3/D4 residual |
| Config direct | ✓ real proof, RU/CN/IR guards |
| Proxy chain | ✓ MASQUE first, exit=config country, explicit stays chain, chain-held mustChain |
| VPN Gate OpenVPN/SSTP/SoftEther | ✓ pinned trace+TUN counters+exit; country section below fold UI residual |
| Tor | ✓ bridges Moat, exit proof; D10 residual |
| Tor-over-WARP | ✓ explicit only, hop dies with Tor |
| ByeDPI | D5 residual (above) |
| VPNBook | ✓ explicit only, password fetched live, operator warning |
| DNS anti-sanction | ✓ DNS-only honest; D12 residual |
| Chosen location | ✓ tests all methods, best proof; D3 caps can false-fail slow routes |
| Ask-user | ✓ sheet, no timeout auto-pick, re-ask after failed pick; D7 fallback row residual |

Selection semantics verified: MASQUE-first plain Auto, ask never
auto-picks, explicit protocol pinned, RU/CN excluded at
picker/prefs/feed/proof/monitor.

## Pass 1 UI findings not fixed (ranked residuals)

1. Home landscape overflow (start column error/diag, end column
   stats) — portrait is the phone path; landscape emergency tier
   exists but audit model says still short. Residual.
2. Protocols VPN Gate/Tor/VPNBook country section below fold, no
   scroll feedback. Residual.
3. Picker sheets nested scroll + keyboard covering sheet bottoms.
   Residual.
4. Configs sticky continent header tap-through/covers top row.
   Residual.
5. Configs landscape + expanded warning = list height ~0. Residual.
6. Toast queueing (no cancel/dedupe). Residual.
7. Rotation loses dialogs + Diagnostics scroll. Residual.
8. AMOLED only root/nav/Home, other sections dark. Residual.
Fixed from UI pass: Home portrait bottom, copy/sensitive clips,
Home hint misleading tap text, Diagnostics nested-scroll trap,
silent background-button failures now toast.

## Ranked residuals (honest)

1. Phone verdict still required: Home bottom in disconnected error
   state, Copy report toast + paste, config count, refresh
   auto real-delay, MASQUE priority, ask-user, chosen location,
   explicit chain, operator on SamanTel/Wi-Fi. Assistant checks do
   not substitute.
2. Update verify downloads the APK in-app, then the browser
   downloads again (2× data; verified bytes ≠ installed bytes).
   Keeping the verified file needs an install permission — not added
   for 1.0 (lean permissions). Release-page fallback added.
3. Old-build installs cannot see 1.0 via in-app update check
   (name comparison in their checker); channel delivery covers it.
4. Chain-held rows remain second-class in record paths
   (recordRealDelay/recordIpInfo mutate direct only; a detail-test
   success does not promote a chain row to direct).
5. Pinned real-delay-failed rows stay direct; tapping one now routes
   via chain (`chainFor` includes failed), but the row is not marked
   chain-held.
6. Shortcut confirm dialog is lost on rotation (action consumed;
   re-tap). Widget stale ping can linger until next state change.
7. Known long-standing residuals unchanged: Tor-over-WARP explicit
   Tor only; AmneziaWG/WARP-scan ignore chosen country; ask-mode
   test traffic via VPN Gate volunteers; silent UDP failure sticks;
   screen-off disconnect detection minutes in some paths; best-20
   by real ping inexact; leak/speed stale after session change;
   fixed map + huge font overflow; no JVM/CI tests.

## Channel post draft (Persian, for parent to deliver — not posted)

🌐 وال‌وب ۱٫۰ منتشر شد — اولین نسخه رسمی

وی‌پی‌ان رایگان و متن‌باز اندروید، فارسی و انگلیسی. یک دکمه بزن، وصل شو:
• اتر/WARP با اولویت ماسک در حالت خودکار
• کانفیگ‌های عمومی گروه‌بندی‌شده بر اساس کشور، با پینگ واقعی
• پروکسی چین: اول ماسک، بعد کانفیگ از داخلش
• سرورهای داوطلبانه VPN Gate، تور، ByeDPI و DNS تحریم‌شکن
• انتخاب کشور و روش دلخواه، یا حالت «از من بپرس»

نصب: فایل مناسب گوشی‌ات را بگیر — arm64 برای بیشتر گوشی‌های جدید،
arm32 برای گوشی‌های قدیمی‌تر، universal برای همه. اگر پلی‌پروتکت
هشدار اسکن داد، «Scan app» را بزن و بعد نصب کن.

@WallWeb
