# WallWeb design system — v0.7.19 (2026-12-12)

Farham: «کامل رو طراحی همه دکمه ها کار کن». Base v0.7.18 (`420072c`).
Scope of this workstream: `res/layout/*.xml`, `res/values*/` (colors /
themes / styles / dimens), `res/drawable/*.xml`, plus new state-selector
files in `res/color/` (see §7 note). No Kotlin, no strings content, no
version bump, no commit.

## 1. Screen / dialog inventory

| Surface | Source | Controls |
|---|---|---|
| Shell + bottom nav | `activity_main.xml`, `menu/bottom_nav.xml` | 4 nav items (home / locations / configs / settings) |
| Home | `fragment_home.xml` | status pill (display), suggestion chip-button, connect disc + ring + progress, location row, stats card, probe-results card (rows code-created), error text, troubleshooting button |
| Locations | `fragment_locations.xml` + `item_location.xml` + `item_location_header.xml` | method rows (RecyclerView), VPN Gate refresh button + country rows (code), Tor exit rows (code), VPNBook rows (code) |
| Configs | `fragment_configs.xml` + `item_config.xml` + `item_country_header.xml` | refresh button, chain checkbox, real-ping button, show-dead checkbox, country chips (code), config rows |
| Settings | `fragment_settings.xml` | 6 language/mode radios, 7 switches, DNS rows (code), 8 action buttons |
| Diagnostics | `fragment_diagnostics.xml` | back icon-button, run button, step cards (code), log card, copy / share / clear buttons |
| Config detail dialog | `ConfigsFragment.kt:680` AlertDialog | positive=connect, neutral=real delay, negative=cancel; body/note text (code) |
| Method-choice sheet | `HomeFragment.kt:240` BottomSheetDialog | title, desc, probe rows (clickable), cancel button (code) |
| Country-picker sheet | `LocationsFragment.kt:189` BottomSheetDialog | title, status, country rows (code), refresh button (code) |
| Info / update / Psiphon / licenses / error-log dialogs | `SettingsFragment.kt:127,193,457,472`, `LocationsFragment.kt:109,689` AlertDialog | OK / download+cancel / get-official+cancel / copy+share+clear |
| Toasts | all fragments | system toast, inherits app font/theme only |

## 2. Design tokens

### Sizes / radii (`values/dimens.xml`, new)
- Spacing scale 4/8/12/16/20/24dp; screen padding 16dp (bottom 32),
  card padding 16dp, card gap 12dp.
- Radius: button 16dp, card 20dp, hero 28dp, dialog/sheet 24dp, pill 999dp.
- Touch: **nothing interactive below 48dp** (`ww_touch_min`); buttons
  52dp min height, chips 48dp, list rows 56dp, large row 64dp, icon
  buttons 48dp with 24dp glyph, connect disc 148dp in 176dp ring.
- Stroke: hairline 1dp, selected/focus 2dp. Elevation: card 2dp, nav 8dp.

### Colors (`values/colors.xml` + `values-night/colors.xml`, 23 paired)
Existing palette kept (warm paper / near-black, orange identity).
Added pairs: `ww_primary_container_pressed`, `ww_disabled_container`,
`ww_on_disabled`, `ww_outline_strong`. Light/dark name parity verified
by script (§6). Orange is an accent: filled orange = the single primary
action per screen + connect disc + small indicators (checked compound
controls, switch track, nav icon/indicator, section headers, screen
titles). Everything else is tonal peach, outlined, or neutral surface —
no more default-Material giant orange blocks (previously: every settings
button, VPN Gate refresh, suggestion, troubleshooting, diag copy/share/
clear all rendered filled orange).

### Type (`TextAppearance.WallWeb.*`)
Display 30sp bold orange (app name only) · ScreenTitle 24sp bold orange
(all five screens, was 24/26/28/30 mixed) · Subtitle 17sp bold ·
SectionTitle 16sp bold · Header 15sp bold orange (country/location
group headers) · Body 14sp · BodyDim 13sp · Caption 12sp · NavLabel
12sp (active bold). Vazirmatn throughout via theme `fontFamily`;
`textStyle=bold` maps to the 700 weight, normal to 400 (500 available).

## 3. Shared styles (`values/styles.xml`, new — 34 styles)

| Style | Use | Key properties |
|---|---|---|
| `Widget.WallWeb.Button.Primary` | one main action/screen; **theme default** (`buttonStyle`+`materialButtonStyle`) so code-created `Button(ctx)` matches | filled orange, bold 15sp, 52dp, radius 16, pressed/focused darker, disabled muted (selectors in `res/color/btn_primary_*`) |
| `…Button.Secondary` | refresh, real-ping, check-update, copy/share, diagnostics entry, VPN Gate refresh, DNS ping | tonal peach container + dark-brown bold text, pressed/focused deeper peach, disabled muted |
| `…Button.Outlined` | clear memory/log, always-on, error log, licenses, troubleshooting | transparent, strong-outline stroke (orange on focus), soft fill while pressed |
| `…Button.Chip` / `.Chip.Selected` | country filter chips, home suggestion | pill, 48dp, surface-variant → primary-container + orange bold text + 2dp orange stroke when selected (selection ≠ color alone) |
| `…Button.Connect` | connect disc | state drawables swapped in code; autosize 13–22sp, maxLines 2, no state-list animator lift |
| `…Button.Dialog` / `.Dialog.Positive` | all AlertDialog buttons via theme `buttonBar*ButtonStyle` + dialog overlays | text buttons, 48dp, radius 12, positive = orange bold, negative/neutral = neutral text, disabled muted |
| `Widget.WallWeb.CheckBox` / `.RadioButton` / `.Switch` | configs toggles, language/mode radios, settings switches; also theme defaults | 48dp min height, 14–15sp, checked = orange, unchecked = strong outline, disabled muted; switch thumb/track/stroke selectors |
| `Widget.WallWeb.Card` / `.Card.Clickable` / `.Row` | settings cards, stats/probe/log cards, location row, config/location rows | surface + hairline stroke + radius 20 + 16dp padding; clickable adds ripple, orange focus ring, disabled fill, `clickable+focusable` |
| `Widget.WallWeb.IconButton` | diagnostics back | 48dp target, circular ripple/focus backdrop (`bg_icon_button`) |
| `Widget.WallWeb.BottomNav` | bottom navigation | surface, peach active indicator, orange checked icon, bold active label, 24dp icons, ripple |
| `ThemeOverlay.WallWeb.Dialog` / `.MaterialDialog` / `.BottomSheet` | AlertDialogs (AppCompat, what code builds), future Material dialogs, both bottom sheets | 24dp radius (`bg_dialog` / shape appearances), surface bg, dialog button styles; wired in both themes (`alertDialogTheme`, `materialAlertDialogTheme`, `bottomSheetDialogTheme`) |

All buttons: `textAllCaps=false`, `maxLines=2` + ellipsize-end (long FA
labels wrap instead of truncating), padding start/end 20dp (16 chip/
dialog), icon at text-start with 8dp gap (`iconGravity=textStart`,
RTL-safe), insets zeroed so the 52dp height is the visible height.

### Drawables
- `bg_card` tokenized radius; `bg_card_clickable` and
  `bg_card_selected` are now selectors: ripple + orange focus ring +
  disabled fill (selected rows previously lost ripple/focus entirely
  when code swapped the background).
- `bg_connect_button/_connecting/_connected`: added **disabled**
  (muted disc) and **focused** (thicker ring) states; pressed kept.
- New: `bg_dialog`, `bg_icon_button`, `bg_chip`, `bg_chip_selected`
  (for code-created chips).
- `bg_hero`/`bg_badge`/`bg_status_pill` radii tokenized;
  `ic_chevron` tint orange → text-dim (accent restraint; it is
  `autoMirrored`, as is `ic_back`).

## 4. Per-screen button audit (what was wrong → fix)

### Home
- Suggestion button: default filled orange, `wrap_content` — long FA
  sentence («سریع‌ترین روش قبلی…») could overflow/truncate → tonal
  **Chip**, full width, `maxLines=3`, wraps inside hero.
- Connect disc: no disabled/focused state; autosize attrs inline →
  `Button.Connect` style + selector states; maxLines 1→2.
- Location row: clickable look but not focusable, no focus ring →
  `Card.Clickable` (focusable, ripple, focus stroke), minHeight 68→64
  token, chevron neutral + start-margin.
- Troubleshooting button: filled orange wrap → **Outlined** full width.
- Hero padding 24/8/36 → 20/16/24 (less empty peach block); status
  pill minHeight 44 (display only, not a target); stats/probe cards →
  `Card` style; titles/text → text appearances.

### Locations
- VPN Gate refresh: filled orange wrap → **Secondary** full width.
- Section titles 18sp → Subtitle 17sp; screen title → ScreenTitle;
  descriptions → Caption/BodyDim; screen padding tokenized.
- Method rows (`item_location`): padding 10→12/10 via `Row` style,
  name/desc/status ellipsize caps added (name maxLines 2), check icon
  start-margin kept. Group header → Header style.

### Configs
- Refresh / real-ping: 44dp height (**below 48dp target**), ad-hoc
  `backgroundTint=surface_variant` + text color → **Secondary** 52dp.
- Chain / show-dead checkboxes: 44dp → **CheckBox** style 48dp,
  maxLines 2 for FA labels.
- Rows had no gap → 8dp between action rows; chip strip gets vertical
  padding + fading edge so 48dp chips are not clipped; list bottom
  padding; title/warning/status → text appearances.
- Config rows (`item_config`): `Row` style, flag fixed 36dp centered
  column (flags align), ping minWidth 52dp centered (values align),
  name/meta/risk single-line ellipsize kept.

### Settings
- All 8 buttons were default filled orange `wrap_content` → hierarchy:
  DNS-only = **Primary** (the mode-enabling action); DNS ping /
  check-update / diagnostics = **Secondary**; clear-memory / always-on /
  error-log / licenses = **Outlined**; all full width inside their card
  (thumb-reachable, no FA truncation).
- Language radios had **no minHeight** (~40dp) → RadioButton style 48dp,
  full-width rows; mode radios same style.
- 7 switches → Switch style (explicit thumb/track tints, 48dp, 15sp).
- Cards padding 18→16, gap 16→12, screen padding 20→16, title 28→24:
  one rhythm with every other screen. Section titles/descriptions →
  text appearances (54 style references in this file alone).

### Diagnostics
- Back: ImageView 48dp borderless ripple → IconButton style (circular
  ripple + focus ring, focusable). Title 26→24 ScreenTitle.
- Run: Primary full width (was default orange 52 — now deliberate, with
  muted disabled state while tests run; code toggles `isEnabled`).
- Copy/share: filled orange → Secondary pair; clear → Outlined full
  width (was wrap). Log card → Card style, selectable caption text.

### Shell / bottom nav
- Inline bg/elevation/tints → BottomNav style; added peach active
  indicator, bold active label, explicit 24dp icons + ripple. Labels
  always shown (FA/EN both fit 4 items).

### Dialogs & sheets (themed, no Kotlin change)
- All 7 AlertDialogs + 2 BottomSheetDialogs previously stock
  AppCompat/Material (square-ish corners, default button colors,
  all-caps risk) → 24dp radius, surface, text buttons with orange-bold
  positive / neutral negative+neutral, 48dp targets, sentence case.
  Three-button dialogs (config detail, error log) keep positive at the
  end side — Android mirrors button order in RTL automatically.

## 5. Complete checklist for the final zero-to-hundred audit

Legend: ✅ pass after this round · 🔧 fixed this round · ⚠️ needs
Kotlin/phone follow-up (outside this workstream's files).
Text checks = truncation / wrap in FA + EN, RTL mirroring (start/end).

### Home
- [x] 🔧 App name / tagline — Display/Body, centered, no truncation FA/EN
- [x] ✅ Status pill + dot — display only; text wraps, pill grows
- [x] ✅ Method/notice/quality/last-used lines — centered, minHeight 20, wrap
- [x] 🔧 Suggestion button — Chip, full width, maxLines 3, FA sentence wraps
- [x] 🔧 Connect disc — autosize 13–22sp, maxLines 2, pressed/focused/disabled; label set in code (connect/disconnect/connecting) — ⚠️ verify longest FA label on phone
- [x] ✅ Connect ring + progress — decorative, centered on disc
- [x] 🔧 Location row — focusable, ripple, focus ring, value maxLines 2 ellipsize, hint 1 line, chevron mirrors RTL
- [x] ✅ Stats card — 3 equal columns, caption labels, values bold
- [x] ✅ Session counter — centered wrap
- [x] ⚠️ Probe-results rows (code, `HomeFragment.kt:114`) — 52dp min, winner `bg_card_selected` now ripples; text 15/13sp — check FA method names wrap, ping column alignment
- [x] ✅ Error text — red, centered, wraps
- [x] 🔧 Troubleshooting button — Outlined full width
- [x] ✅ Phase note caption — centered wrap

### Locations
- [x] 🔧 Screen title / note — ScreenTitle / BodyDim wrap
- [x] 🔧 Method rows — Row style 56dp+, name 2-line ellipsize, desc/status 2-line, check at end, icon at start (RTL mirrors)
- [x] 🔧 Group headers — Header style, wrap
- [x] 🔧 VPN Gate title/subtitle/refresh/status/note — Subtitle/Caption/Secondary; status wraps
- [x] ⚠️ VPN Gate country rows (code, `:768`) — 48dp, 15sp, selected = ✓ + bold + orange; long country names: single TextView wraps — verify ping suffix not orphaned in FA
- [x] 🔧 Tor title/subtitle; ⚠️ Tor rows (code, `:583`) — 48dp, ✓+bold+orange selected
- [x] 🔧 VPNBook title/subtitle; ⚠️ VPNBook rows (code, `:805`) — same pattern
- [x] ⚠️ Country-picker sheet (code, `:189`) — now themed (24dp top radius, surface); rows 48dp 15sp (`:414`, selected orange bold); refresh button inherits Primary via theme — consider Secondary in Kotlin; sheet content padding 20dp in code vs 16dp token
- [x] ✅ Info dialog (`:109`) + Psiphon dialog (`:689`) — themed, positive orange bold, cancel neutral, FA text wraps

### Configs
- [x] 🔧 Title / warning / status / sources — text appearances, wrap
- [x] 🔧 Refresh + real-ping buttons — Secondary 52dp, weight-1 halves, maxLines 2 (FA «پینگ واقعی همه» fits one line; running label with counters wraps)
- [x] 🔧 Chain + show-dead checkboxes — 48dp, maxLines 2, box at start (RTL mirrors)
- [x] ⚠️ Country chips (code, `:515`) — **minHeight 40dp in code, below target**; adopt `Widget.WallWeb.Button.Chip`/`.Selected` or `bg_chip`/`bg_chip_selected` + 48dp in Kotlin; selected already bold + container (good, not color-only); chip strip now has padding/fading edge
- [x] 🔧 Config rows — Row 56dp+, flag column aligned, name/meta/risk 1-line ellipsize (by design, full text in detail dialog), ping column aligned; ⚠️ risk/ping badges (`bg_badge`, code `:1055`) — check badge padding with FA risk text
- [x] 🔧 Country headers — Header style
- [x] ✅ Config detail dialog (`:680`) — themed; connect positive orange bold, real-delay neutral, cancel neutral; body 14sp / note 11sp in code — ⚠️ note 11sp is small, consider 12sp Caption in Kotlin; long config names wrap in body

### Settings
- [x] 🔧 Screen title — ScreenTitle
- [x] 🔧 Language radios ×3 — 48dp full-width rows (was ~40dp), checked orange
- [x] 🔧 Mode radios ×3 + description — same; desc wraps
- [x] 🔧 Switches ×7 (ask-after-test, auto-switch, network, battery, smart-routing, kill-switch, ByeDPI) — 48dp, thumb at end (mirrors RTL), label maxLines 2, descriptions Caption wrap below
- [x] ✅ Memory list text — BodyDim wrap; 🔧 clear-memory Outlined full width
- [x] ⚠️ DNS rows (code, `:315`) — 48dp, ✓+bold+orange selected, ripple background, contentDescription set; long provider names wrap — verify
- [x] 🔧 DNS ping Secondary / DNS-only Primary — full width, FA labels fit
- [x] 🔧 Check-update Secondary + version/status text wrap
- [x] 🔧 Diagnostics Secondary; always-on title/desc/button Outlined; error-log Outlined; licenses Outlined — all full width
- [x] ✅ Dialogs: info (`:127`), update (`:193`, download positive / cancel negative), licenses (`:457`), error log (`:472`, copy positive / share neutral / clear negative; log text 12sp selectable in code) — all themed, button order mirrors RTL

### Diagnostics
- [x] 🔧 Back icon-button — 48dp, circular ripple/focus, `ic_back` auto-mirrored, contentDescription set
- [x] 🔧 Title/intro — ScreenTitle/BodyDim wrap
- [x] 🔧 Run button — Primary, disabled muted while running, label changes (run/again/running) all fit
- [x] ⚠️ Step cards (code, `:130`) — `bg_card` rows, title 15sp / detail 13sp / tech 12sp; check long FA detail wrap + icon alignment
- [x] 🔧 Log title/card/text — Subtitle/Card/Caption, selectable, wraps (long log lines: verify horizontal overflow on phone)
- [x] 🔧 Copy/share Secondary pair (equal halves, maxLines 2), clear Outlined full width

### Shell, dialogs, system
- [x] 🔧 Bottom nav ×4 — indicator, bold active label, 24dp icons, labels always visible FA/EN, order mirrors RTL
- [x] 🔧 All AlertDialog buttons — 48dp, sentence case, positive accent; ⚠️ three-button dialogs with long FA labels may stack vertically (Android handles; verify config-detail on phone)
- [x] 🔧 Bottom sheets — surface + 24dp top corners via theme; ⚠️ inner padding/buttons are code-set (see Locations/Home items)
- [x] ⚠️ Toasts — system style; long FA toasts wrap per platform; no action buttons
- [x] ✅ RTL: no `left/right` attrs in layouts/styles (script-checked); all margins/padding start/end; chevron/back auto-mirrored; switch/checkbox/radio/nav/dialog buttons mirror per platform
- [x] ✅ Dark/light: every color paired; selectors reference paired colors only
- [ ] ⚠️ Phone pass still required: connect-disc longest label, chip strip scroll, three-button dialog stacking, log-line overflow, switch label 2-line wrap, nav label fit at large font scale (1.3×)

## 6. Verification (script, this round)

- All 70 res XML files parse (Python ElementTree; expat also rejects
  duplicate attributes — the v0.7.17 bug class — none present).
  `xmllint` is not installed on this VM; Python parse is the check.
- Every layout's `@+id` set identical to HEAD (no id lost/added — Kotlin
  `findViewById` unaffected).
- Color parity: 23/23 light↔dark; theme items 36/36 paired.
- Every `@style/@drawable/@color/@dimen/@string/@font/@menu` reference
  in res resolves (34 styles, 33 drawables, 15 color selectors).
- No `left/right` layout attrs; no hardcoded hex outside
  colors/launcher; no interactive `minHeight` < 48dp in layouts
  (remaining <48 values are display text/pill/headers).
- No APK build (per scope) — style parents/attrs are Material 1.12 /
  AppCompat names; first build should confirm aapt linking, especially
  `trackDecorationTint`, `itemTextAppearanceActive/Inactive`,
  `shapeAppearanceOverlay`, `backgroundTint @null` in Connect style.

## 7. Notes / follow-ups for other workstreams

- `res/color/btn_*.xml`, `compound_tint.xml`, `switch_*.xml` (13 new
  selector files) sit outside the literal disjoint list but are required
  for MaterialButton/compound disabled+pressed states (ColorStateLists
  cannot live in `values/` or `drawable/`); no other agent owns
  `res/color`. Flagged here rather than silently widening scope.
- Kotlin follow-ups (⚠️ above): country chips 40→48dp + Chip style;
  country-picker refresh Primary→Secondary; config-dialog note 11→12sp;
  sheet content padding 20→16dp token.
- Duplicate-attribute bug class: none found in current res; the parse
  check above catches it — worth keeping in the final audit script.
