# PhishGuard v3 — Complete Setup Guide
## Chrome Extension (folder version)

This is PhishGuard Extension **v3.0.0** — the user's new idea, built
on v2.0 (which the user tested and confirmed working).

**The idea, in the user's words:** the detector should detect BOTH
the complete site AND the URL, not the URL only. And instead of a
full-screen warning page, it should show a small 3×3 inch popup:
RED + alarm sound if it is a phishing site, YELLOW if it is
suspicious, GREEN with NO alarm if it is safe. The screen is NOT
full screen.

**Folder you have now:** `phishguard-extension-v3/` — 14 files
(13 extension files + this setup guide). Load this folder directly
in Chrome. Remove or turn off v2 first so you do not have two
PhishGuard icons.

---

## 1. What is inside the folder

| File | What it does |
|---|---|
| `manifest.json` | Chrome Manifest V3, version 3.0.0. Permissions: activeTab, tabs, webNavigation, storage, scripting. Hosts: `http://127.0.0.1:8000/*`, `http://*/*`, `https://*/*` (http added in v3 so http test pages can be scanned). |
| `detector.js` | The shared brain. Backend try + local heuristic (v2, unchanged) + NEW `scoreSiteSignals()` and `combineUrlAndSite()`, verdict mapping, trusted list, lookalike check, settings (now incl. sound/popup toggles). |
| `content.js` | NEW in v3. Two jobs: (1) `collectSiteSignals()` — inspects the loaded page; (2) `showAlert()` — the 300×300 px popup + `playAlarm()` (Web Audio beeps, no audio file). Injected by the background worker on scannable pages; does nothing until asked. |
| `background.js` | Service worker. Auto-scans on page load, gets the URL score, asks content.js for site signals (1.5 s timeout), combines them, sets the badge, shows the alert popup. No full-page redirect any more. |
| `popup.html` / `popup.js` / `popup.css` | Toolbar popup. Manual Scan now goes through the background worker so the site check runs too (v2 called the URL check directly). |
| `warning.html` / `warning.js` | LEGACY full-page red warning from v2 — kept in the folder, no longer used automatically. |
| `options.html` / `options.js` | Settings: API URL, auto-scan, thresholds, trusted domains, Test connection, Clear scan cache + NEW v3 sound/popup toggles. |
| `README.md` | Short version of this guide. |
| `COMPLETE_SETUP.md` | This file. |

No build step. No `npm install`. No bundler. Plain HTML / CSS / JavaScript.

---

## 2. How to install it in Chrome (Load Unpacked)

1. Download / open the `phishguard-extension-v3` folder on your computer.
2. **Remove v2 first** (same extension name): `chrome://extensions` → Remove on the old PhishGuard card. Or turn v2 off and keep it as a backup.
3. Open Chrome and go to `chrome://extensions`
4. Turn **Developer mode** ON (top-right corner).
5. Click **Load unpacked**.
6. Select the `phishguard-extension-v3` folder itself (the folder that contains `manifest.json` — do NOT select a file inside it).
7. PhishGuard should appear in your toolbar. If you don't see it, click the puzzle-piece icon and pin PhishGuard.
8. Click the PhishGuard icon to open the popup, or right-click it → **Options** for Settings.

To update it later: change the files in that folder, then go to `chrome://extensions` and click the refresh icon on the PhishGuard card.

---

## 3. How it works — step by step

### The flow (v3)

```
You visit a website
        |
        v
background.js hears webNavigation.onCompleted (page finished loading)
        |
        v
detector.js -> analyzeUrl(url)   [URL score — same as v2]
        |
        +--> 1. Trusted domain (exact match) -> Safe, stop here.
        +--> 2. Try backend first: POST http://127.0.0.1:8000/predict
        |    Timeout = 3 seconds. If it answers, use the ML result.
        +--> 3. If backend is down / slow: local heuristic (URL rules).
        |
        v
background.js injects content.js and asks for SITE signals
        (1.5 second timeout — if the page does not answer, the
        URL-only verdict stands, nothing breaks)
        |
        v
detector.js -> combineUrlAndSite(urlResult, siteSignals)
        URL probability + site points -> combined probability
        -> new verdict (Safe / Suspicious / Phishing)
        |
        v
Badge + small 300x300 px alert popup (see section 4)
Result is cached for 10 minutes per URL in chrome.storage.local
```

### What the SITE check looks at

`content.js` → `collectSiteSignals()` reads the loaded page's DOM
and returns only a small signals object — booleans, counts and brand
names. **It never sends page HTML, form contents, or any password
anywhere.** Nothing about the page leaves the browser except the
URL, which already went to `/predict`.

| Signal | What it means |
|---|---|
| `hasPasswordInput` | Page has an `<input type="password">` |
| `hasLoginForm` | Page has a login form (password box, or username + submit) |
| `formActionMismatch` | A form's `action` sends data to a different registrable domain than the page |
| `brandMismatch` | Page title / text / logo alt says a brand (google, paypal, microsoft, apple, …) but the page's real domain is not that brand's domain |
| `hiddenCredentialInputs` | Hidden password / login fields on the page |
| `manyExternalLinks` | Most links/forms on the page point to other websites |
| `faviconMismatch` | The page icon (favicon) comes from a different website |
| `formCount`, `externalLinkCount` | Counts, for the record |

### How the site score is added (exact rules and weights)

`detector.js` → `scoreSiteSignals()` — documented here and in code
comments:

| Signal | Points added |
|---|---|
| Password input present | +0.18 |
| Login form present | +0.10 |
| Form sends data to another domain | +0.25 |
| Page claims a brand it is not | +0.30 |
| Hidden credential inputs | +0.12 |
| Many external links/forms | +0.08 |
| Favicon from another domain | +0.05 |
| No form / no signals | +0.00 |

Combined probability = URL probability + site points, capped at 0.98.
Then the same verdict mapping: Safe < 0.35, Suspicious 0.35–0.75,
Phishing ≥ 0.75. The new `decision_source` becomes
`backend_model+site_check` or `local_heuristic+site_check`, and the
indicators gain `[Site] …` lines, so you can see in the popup exactly
what the site check added.

**Strong-phishing rule (the most important v3 rule):**
a password form **PLUS** either a brand mismatch **OR** a
cross-domain form action raises the combined score to **at least
0.80 (Phishing)**, even if the URL alone looked Safe. A Safe-looking
URL with a password-stealing form must NOT stay Safe.

**One weak signal alone cannot flip a verdict** — e.g. only a
foreign favicon (+0.05) leaves a Safe page Safe. Two strong signals
together can.

**Trusted domains are exempt from the site check** — a login form
on google.com is legitimate, so trusted results are returned
unchanged.

---

## 4. The small alert popup — 3×3 inch, not full screen

`content.js` → `showAlert()` draws a centred box on a dimmed
backdrop. Size: **300 × 300 px**. At 96 dpi, 3 inch = 288 px, so
300 px is used (3.125 inch) so the text stays readable. The pixel
size is fixed; the physical size varies a little with screen DPI.
The page behind the box is dimmed but still visible, and the box
can be closed — it never takes over the whole screen.

| Verdict | Colour | Sound | Behaviour |
|---|---|---|---|
| **Phishing** | RED background, white text | **Alarm: 3 loud beeps** (880 Hz square wave, Web Audio API — no audio file needed) | "PHISHING SITE — DO NOT ENTER PASSWORD", probability %, top 2–3 reasons. Buttons: Go back to safety / Proceed anyway — I understand the risk / Stop Sound / Close ✕. Clicking the dimmed area also closes it. |
| **Suspicious** | YELLOW background, black text | **One soft short beep only** (660 Hz, quiet) | "SUSPICIOUS — CHECK CAREFULLY", probability %, reasons. Buttons: Go back to safety / Close ✕. |
| **Safe** | GREEN background, white text | **No alarm, no sound** | "SAFE SITE", probability %. **Auto-closes after about 4 seconds** and never blocks the page. Close ✕ available. |

Shown **once per URL per session** for Phishing/Suspicious (and
once per cached scan for Safe). The toolbar badge still works as
in v2: green SAFE / yellow ! / red ! / grey ?.

### Sound — how it works, and the Chrome limit

- Sound is made with the Web Audio API (oscillator beeps). There
  is no `.mp3` / `.wav` file in the folder.
- **Chrome may block sound until you have clicked or typed on the
  page once** (autoplay policy). This is a Chrome rule, not a bug.
  If sound is blocked, the popup still shows, and a note says
  "Sound was blocked by Chrome until you click on the page."
- **Stop Sound** always works — it stops the beeps immediately.
- Turn sound off completely in Options → Alarm sound (off = no
  sound at all, popup still shows).

### Settings (Options page — new in v3)

Right-click the icon → Options, or popup → Settings.

- **Alarm sound** — on/off. Default ON. Phishing = 3 loud beeps,
  Suspicious = 1 soft beep, Safe = silent.
- **Show green Safe popup** — on/off. Default ON (brief, ~4 s).
  Off = Safe sites only change the badge.
- **Show yellow Suspicious popup** — on/off. Default ON. Off = only
  the yellow badge. The red Phishing popup cannot be turned off.
- Plus the v2 settings: API URL, auto-scan, thresholds
  (Safe 0.35 / Phishing 0.75), trusted-domain list, Test
  connection, Clear scan cache.

---

## 5. Which dataset / algorithm is used?

**Unchanged from v2 — the backend is not changed in v3.**

### ML model (backend) — dataset = PhiUSIIL Phishing URL Dataset
- **Name:** PhiUSIIL Phishing URL Dataset
- **Source:** UCI Machine Learning Repository, **ID 967**
- **Rows (backend v2, measured):** 235,370 after dedup —
  100,520 phishing / 134,850 legitimate
- **Labels:** 0 = phishing, 1 = legitimate
- **What is used:** URL-only features. Page-content columns are
  not used by the model.

### ML model (backend) — algorithm
- **Candidates compared:** Random Forest, Extra Trees, Logistic
  Regression (300 trees each for the forests, balanced class
  weight, domain-grouped train 64% / validation 16% / test 20%)
- **Winner:** **ExtraTrees**, 300 trees — reserved test accuracy
  **82.18%**, phishing precision **88.08%**, recall **66.89%**,
  F1 **76.04%**, ROC-AUC **84.95%** (HTTPS-only F1 84.05%)
- **HTTPS fix:** the model is trained on 10 features — the 11 v2
  features **minus IsHTTPS**, so HTTPS alone never counts as safe.
- **Backend v2 folder:** `phishguard-backend-v2/` — unchanged.

### Extension local fallback — NO dataset, NO ML
The extension's `localHeuristic()` in `detector.js` is rule-based
(URL text only): IP address, punycode, shorteners, lookalike /
typosquat (Levenshtein 1–2), suspicious TLDs/extensions, etc.
It works offline. The backend ML result is always tried first.

### Site check (v3) — also NO dataset, NO ML
`collectSiteSignals()` + `scoreSiteSignals()` is a **weighted
heuristic** (the table in section 3), not a trained page
classifier. It is deliberately simple and explainable so every
`[Site]` reason in the popup maps to one visible thing on the
page. A full ML page-content classifier is future work.

For your report, write it like this:
> "PhishGuard v3 detects both the URL and the complete site. The
> URL is scored by an ExtraTrees model trained on the PhiUSIIL
> dataset (UCI 967). The loaded page is also checked in the browser
> for password forms, brand impersonation and cross-domain form
> actions, and those signals are added to the URL score. The
> result is shown in a small 300×300 px popup: red with an alarm
> for Phishing, yellow for Suspicious, green with no alarm for
> Safe."

---

## 6. API contract (unchanged from v2)

```
POST {apiUrl}     default: http://127.0.0.1:8000/predict
Content-Type: application/json
{"url": "https://example.com/login"}
```

Response (v2 shape):
```json
{
  "verdict": "Phishing",
  "probability": 0.87,
  "indicators": ["..."],
  "decision_source": "backend_model",
  "model_version": "phishguard-backend-v2"
}
```
The extension normalises both v1 and v2 shapes, maps the
probability to Safe / Suspicious / Phishing, and uses a 3-second
timeout — slower than that counts as offline and the local check
is used. **Only the URL is sent to the backend — never page HTML.**

---

## 7. How to test it

Use obviously fake test URLs — **never visit a real phishing site
on purpose.** Start the backend first for the full ML verdict, or
test offline to check the local + site path.

### URL tests (same 11 as v2, backend down — local heuristic)

| Test URL | Expected (offline) | Why |
|---|---|---|
| `https://www.google.com/` | Safe, green popup, no sound | Trusted domain |
| `https://www.wikipedia.org/` | Safe, green popup | Trusted domain |
| `https://www.microsoft.com/` | Safe, green popup | Trusted domain |
| `https://www.example.com/` | Safe, green popup | Plain, short, HTTPS |
| `https://goog1e-login.com/` | Suspicious 68% (yellow) | Typosquat of google + "login" — CLOSE, flagged in the safe direction offline; Phishing with the backend (1.00) or with a login form on the page |
| `http://192.168.1.1/login` | Phishing 75%, red popup + alarm | IP address + login |
| `https://paypal-secure-verify.xyz/login` | Phishing 90%, red popup + alarm | Brand + extra words, suspicious TLD |
| `https://bit.ly/3example` | Suspicious 40%, yellow popup | Shortener hides destination |
| `https://xn--pypal-4ve.com/login` | Phishing 98%, red popup + alarm | Punycode lookalike of paypal |
| `https://google.com.evil.com/login` | Suspicious 60%, yellow popup | Brand as subdomain of evil.com — NOT trusted |
| `https://secure-apple-support.com/verify` | Phishing 78%, red popup + alarm | Brand + support / verify words |

Measured in Node with the backend down: **10 PASS, 1 CLOSE,
0 FAIL** (the CLOSE is goog1e-login.com above).

### Site tests (fake page-content cases)

These were tested with the exact signal objects
`collectSiteSignals()` returns for each page shape:

| Case | URL score | Site signals | Combined | Expected |
|---|---|---|---|---|
| Safe page, no form at all | Safe 0.05 | none (+0.00) | Safe 0.05 | Safe, green popup |
| Login page claiming PayPal on a lookalike domain | Phishing 0.90 | password + login + brand mismatch (+0.58) | Phishing 0.98 | Red popup + alarm |
| Login form sending data to a different domain | Phishing 0.78 | password + login + cross-domain action (+0.53) | Phishing 0.98 | Red popup + alarm |
| **Safe-looking URL + password-stealing form** | Safe 0.05 | password + login + brand mismatch (+0.58, strong rule) | **Phishing 0.80** | Red popup + alarm — the key v3 rule |
| Trusted google.com login form | Safe 0.02 | (ignored — trusted) | Safe 0.02 | Green popup, no sound |
| Plain page, only a foreign favicon | Safe 0.05 | favicon only (+0.05) | Safe 0.10 | Green popup — one weak signal does not flip a verdict |

Site cases measured: **6 PASS, 0 FAIL.**

### How to test each way
- **Auto-scan + popup:** just visit the URL — the small popup
  should appear without opening the toolbar popup. Phishing =
  red + 3 beeps; Suspicious = yellow + 1 soft beep; Safe =
  green, silent, closes itself in ~4 s.
- **Popup (manual):** open the URL, click the PhishGuard icon,
  click **Scan Website** — the full scan (URL + site) runs again
  and the popup shows the combined verdict.
- **Offline:** stop the backend and scan again — the popup should
  say `local_heuristic+site_check` and still give a verdict.
- **Sound off:** Options → Alarm sound off → Phishing popup
  shows with no sound. **Safe popup off:** Safe sites only
  change the badge.
- **Proceed anyway:** on a red popup, click it — the exact URL
  is allow-listed, the popup closes, and you are not warned
  about that URL again in this session.

---

## 8. Troubleshooting

| Problem | What to do |
|---|---|
| Two PhishGuard icons | v2 is still installed. Remove or turn off v2 in `chrome://extensions` and keep only v3. |
| No popup appears at all | Check the badge first — if the badge changed, the scan ran. Then check Options: Safe/Suspicious popups may be off, and Phishing popups show once per URL per session (use Scan Again in the toolbar popup to re-test, or Clear scan cache in Options). |
| Popup shows but no sound | Chrome blocks audio until you click/type on the page once. Click anywhere on the page, then scan again. Or check Options → Alarm sound is ON. |
| Extension still says "local check" | The backend is not running. Start it (`uvicorn app:app --host 127.0.0.1 --port 8000` in the backend folder) and click Test connection in Options. |
| Page is scanned but site signals add nothing | The page may have no forms/brands to check (a plain article page). That is correct — the site layer only adds points when it finds something. |
| Badge stays `?` grey | Page is not http/https (e.g. `chrome://`), or the scan has not run yet. Reload the page. |
| Warning page still appears | You opened `warning.html` directly, or an old v2 install is still active. v3 never redirects to it. Remove v2. |

---

## 9. Known limits (stated honestly)

- **Site checks are heuristics, not a full ML page classifier.**
  They catch password forms, brand words and cross-domain form
  actions. A phishing page with no form and no brand words is not
  caught by the site layer — the URL layer still applies.
- **Sound may be blocked by Chrome** until the user interacts
  with the page once (autoplay policy). The popup always shows.
- **3×3 inch is approximate:** 300 px at 96 dpi is 3.125 inch;
  physical size varies with screen DPI, pixel size is fixed.
- **Auto-scan runs on `onCompleted`** (after the page loads) — a
  very fast page can render briefly before the popup. The popup
  still stops you before you type anything.
- **Badge is per-tab, cache is 10 minutes per URL**, and the
  alert shows once per URL per session for Phishing/Suspicious.
- **Trusted list covers well-known sites only.** Everything else
  goes through the model + site checks.
- **Localhost demo:** the API runs on `127.0.0.1:8000`. Hosting
  it publicly needs a server, restricted CORS and rate limiting.

---

## 10. What changed vs v2 (for your report)

| | v2 | v3 |
|---|---|---|
| Detection | URL only | URL **+ complete site** (forms, brand words, form actions, favicon) |
| Warning | Full-screen `warning.html` redirect | **Small 300×300 px popup**, page dimmed behind it, closable |
| Phishing alert | Red full page, no sound | **Red popup + 3 loud alarm beeps** |
| Suspicious alert | Yellow top banner | **Yellow popup + 1 soft beep** |
| Safe alert | Green badge only | **Green popup, no alarm, auto-closes in ~4 s** |
| Sound settings | None | Alarm on/off, Safe popup on/off, Suspicious popup on/off |
| Backend | FastAPI `/predict`, ExtraTrees | **Unchanged — no backend change needed** |

**One-line summary for a report:**
> PhishGuard v3 detects both the URL and the complete site: the
> URL is scored by an ExtraTrees model trained on the PhiUSIIL
> dataset (UCI 967), and the loaded page is checked in the browser
> for password forms, brand impersonation and cross-domain form
> actions, which are added to the URL score — a Safe-looking URL
> with a password-stealing form is raised to Phishing. The result
> is shown in a small 300×300 px popup: red with a 3-beep alarm
> for Phishing, yellow with one soft beep for Suspicious, and
> green with no alarm for Safe.
