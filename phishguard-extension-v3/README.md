# PhishGuard — Chrome Extension v3.0

The user's new idea, built on v2.0 (which works — the user tested it).

## What is new in v3

### 1. Site + URL detection (not URL only any more)
- **URL score** — unchanged from v2: the backend ML model first
  (`POST http://127.0.0.1:8000/predict`), local rule-based heuristic
  when the backend is offline.
- **Site score** — NEW: `content.js` inspects the loaded page itself:
  password box, login form, a form that sends data to a *different*
  domain, the page claiming to be a brand (PayPal, Google…) while its
  real address is not that brand, hidden credential fields, most
  links/forms pointing elsewhere, favicon from another domain.
- The two scores are combined in `detector.js`
  (`combineUrlAndSite`). Content signals add points (see the table in
  COMPLETE_SETUP.md). Two strong signals together can flip a verdict:
  a Safe-looking URL with a password-stealing form is raised to at
  least 0.80 — **Phishing** — and never stays Safe. A login form on a
  trusted domain (google.com) is still Safe.
- **Privacy:** content checks run inside the browser only. No page
  HTML, form contents or passwords are ever sent to the backend —
  only the URL goes to `/predict`. The signals sent to the background
  worker are booleans, counts and brand names.

### 2. Small 3×3 inch alert popup — no more full-screen warning
- A centred **300 × 300 px** box (about 3 × 3 inch at 96 dpi) on a
  dimmed backdrop. The page behind it stays visible, and the box can
  be closed. `warning.html` is kept in the folder for backwards
  compat but is no longer used automatically.
- **Phishing — RED**, white text, "PHISHING SITE — DO NOT ENTER
  PASSWORD", probability %, top reasons, alarm sound (3 loud beeps
  via Web Audio, no audio file), buttons: Go back to safety /
  Proceed anyway / Stop Sound / Close.
- **Suspicious — YELLOW**, black text, "SUSPICIOUS — CHECK
  CAREFULLY", probability %, reasons, **one soft short beep only**,
  buttons: Go back / Close.
- **Safe — GREEN**, "SAFE", probability %, **no alarm, no sound**,
  auto-closes after about 4 seconds, never blocks the page.
- Shown once per URL per session for Phishing/Suspicious. Toolbar
  badge (green SAFE / yellow ! / red !) and the toolbar popup work
  as in v2.

### 3. Sound + popup settings (Options page)
- Alarm sound on/off (default ON), Safe popup on/off (default ON),
  Suspicious popup on/off (default ON). The red Phishing popup
  cannot be turned off. Stored in `chrome.storage`.

## What v2 already did (kept)
- Auto-scan on page load, 10-minute result cache, trusted-domain
  exact-match override, lookalike/typosquat check (Levenshtein 1–2),
  offline local-heuristic fallback, 3-tier verdict
  Safe < 0.35 / Suspicious 0.35–0.75 / Phishing ≥ 0.75.

## Files

| File | Role |
|---|---|
| `manifest.json` | MV3, v3.0.0. Permissions: activeTab, tabs, webNavigation, storage, scripting. Hosts: `http://127.0.0.1:8000/*`, `http://*/*`, `https://*/*`. |
| `detector.js` | Shared detection: backend, local heuristic, `scoreSiteSignals()` + `combineUrlAndSite()`, verdict mapping, trusted list, lookalike check, settings (incl. sound/popup toggles). |
| `content.js` | NEW v3: `collectSiteSignals()` (page-content checks) + `showAlert()` (300×300 px popup) + Web Audio alarm (`playAlarm`). Injected by the background worker on scannable pages; does nothing until asked. |
| `background.js` | Auto-scan, URL score → site signals (1.5 s timeout, URL-only if the page does not answer) → combined verdict → badge + alert popup. No more full-page redirect. |
| `popup.html` / `popup.js` / `popup.css` | Toolbar popup. Manual Scan now goes through the background worker so the site check runs too. |
| `warning.html` / `warning.js` | LEGACY full-page warning — kept, no longer used automatically. |
| `options.html` / `options.js` | API URL, auto-scan, thresholds, trusted list, + v3 sound/popup toggles, Test connection, Clear scan cache. |
| `README.md` | This file. |
| `COMPLETE_SETUP.md` | Full setup, how site detection scores, popup + sound behaviour, dataset and algorithm. |

## How to load it (unpacked)

1. Remove or turn off the v2 extension first (same name, or Chrome
   will show two PhishGuard icons) — `chrome://extensions` → Remove
   on the v2 card.
2. Open Chrome → `chrome://extensions` → Developer mode ON.
3. Click **Load unpacked** and select this `extension-v3/` folder
   (the folder containing `manifest.json`).
4. Pin PhishGuard in the toolbar.

No build step, no bundler, no `npm install` — plain HTML/CSS/JS.

## How to test

Start the backend first (or test offline — the local + site checks
still work). Then visit test pages and watch the popup:

| Test | Expected |
|---|---|
| `https://www.google.com/` | Green 300×300 popup, SAFE, ~0–2%, no sound, closes itself in ~4 s |
| `https://www.wikipedia.org/` | Green SAFE popup, no sound |
| `https://goog1e-login.com/` | Red or yellow popup (URL-only: Suspicious 68% offline; Phishing with backend or with a login form on the page) |
| `http://192.168.1.1/login` | Red Phishing popup + 3 loud beeps |
| `https://paypal-secure-verify.xyz/login` | Red Phishing popup + alarm |
| `https://bit.ly/3example` | Yellow Suspicious popup, 1 soft beep |
| `https://google.com.evil.com/login` | Yellow Suspicious popup |
| Fake login page test: any page with a password box that says "PayPal" in the title but is not paypal.com | Red Phishing popup — site check raises it even if the URL looked Safe |

Also test the toggles: Options → turn Alarm sound off → Phishing
popup shows with no sound; turn Safe popup off → Safe sites only
change the badge.

## Test results (Node, backend down — local heuristic)

URL-only, same 11 URLs as v2: **10 PASS, 1 CLOSE, 0 FAIL**.
The CLOSE is `goog1e-login.com` at Suspicious 0.68 (expected
Phishing) — flagged in the safe direction, same as v2 offline; with
the backend up it scored Phishing 1.00, and with a login form on the
page the site check raises it to Phishing.

Site-content cases (fake signal sets, as `collectSiteSignals()`
would return): **6 PASS, 0 FAIL** — safe page with no form stays
Safe (0.05); PayPal-claim login page → Phishing 0.98; cross-domain
form action → Phishing 0.98; **Safe URL + password-stealing form →
Phishing 0.80** (the key rule); trusted google.com login stays Safe;
a single weak signal (favicon only, +0.05) does not flip a verdict.

## API contract (unchanged from v2)

```
POST {apiUrl}   default: http://127.0.0.1:8000/predict
{"url": "https://example.com/login"}
→ { verdict, probability / phishing_probability, indicators,
    decision_source, model_version }
```
Safe < 0.35 / Suspicious 0.35–0.75 / Phishing ≥ 0.75, 3 s timeout,
local fallback when offline. The backend is unchanged in v3.

## Known limits (honest, not hidden)
- Site checks are **heuristics, not a full ML page classifier** —
  they look for password forms, brand words and cross-domain form
  actions. A phishing page with no form and no brand words will not
  be caught by the site layer (the URL layer still applies).
- **Sound may be blocked by Chrome** until the user has clicked or
  typed on the page once (autoplay policy). The popup still shows;
  the Stop Sound button and the Options toggle always work.
- **3×3 inch is approximate**: 300 px at 96 dpi is 3.125 inch; on
  high-DPI screens the physical size varies, the pixel size is fixed.
- Auto-scan runs on `onCompleted` (after the page loads) — a very
  fast page can render briefly before the popup. The popup still
  stops you before you type anything.
- The badge is per-tab, the cache lasts 10 minutes per URL, and the
  alert shows once per URL per session for Phishing/Suspicious.
