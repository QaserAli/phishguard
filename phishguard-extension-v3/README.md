# PhishGuard — Chrome Extension v3.1

Phishing protection in the browser: **ML backend check when logged
in**, **offline heuristic + page-content check** when logged out (or
when the backend is unreachable). Design 2 colours — navy `#0b2a5b`,
amber `#f59e0b`, white — with semantic verdict colours: Safe green,
Suspicious amber, Phishing red.

## Log in for the ML check (new in v3.1)

The backend `POST /predict` now requires your PhishGuard account.

1. Click the PhishGuard toolbar icon. If you are logged out, the
   popup shows **"Log in for the ML check"** — click **Log in**
   (or right-click the icon → Options).
2. On the options page, enter the email + password of your
   PhishGuard account. No account yet?
   [Sign up free](https://phishguard-protect.netlify.app/signup).
3. Tick **"I'm not a robot"** — one click, no typing or puzzles.
   The extension fetches a captcha challenge and solves a small
   proof-of-work in your browser (spinner, then a green tick;
   about a second).
4. Click **Log in**. The options page then shows your email, plan
   and token balance, and scans use the ML backend.
5. **Log out** (options page) revokes the token on the server and
   clears it from the browser; PhishGuard returns to the offline
   check.

Details:

- The login token + email are stored in `chrome.storage.local`
  (this browser only, never synced). Your password is never stored.
- Scans send `Authorization: Bearer <token>` and
  `{"url": ..., "use_token": false}` to `/predict` — extension scans
  do not spend account tokens.
- If the server answers **401** (token revoked/expired), the
  extension deletes the stored token, falls back to the offline
  heuristic, and the popup asks you to log in again.
- Logged out, no URL is sent to the backend at all: the verdict is
  the built-in local heuristic combined with the page-content check.
- Logging in or out clears cached scan verdicts (not your login),
  so old offline/ML results are never served under the wrong state.

## How detection works

- **URL score** — ML backend when logged in
  (`POST https://phishguard-production-59e06653.up.railway.app/predict`),
  local rule-based heuristic when logged out/offline.
- **Site score** — `content.js` inspects the loaded page itself:
  password box, login form, a form that sends data to a *different*
  domain, the page claiming to be a brand (PayPal, Google…) while its
  real address is not that brand, hidden credential fields, most
  links/forms pointing elsewhere, favicon from another domain.
- The two scores are combined in `detector.js`
  (`combineUrlAndSite`). A Safe-looking URL with a password-stealing
  form is raised to at least 0.80 — **Phishing** — and never stays
  Safe. A login form on a trusted domain (google.com) is still Safe.
- **Privacy:** content checks run inside the browser only. No page
  HTML, form contents or passwords are ever sent to the backend —
  only the URL goes to `/predict`, and only when logged in.
- Verdicts: Safe < 0.35 · Suspicious 0.35–0.75 · Phishing ≥ 0.75.
  Trusted-domain exact-match override, lookalike/typosquat check,
  auto-scan on page load, 10-minute result cache.

## Alert popup + sound

A centred **300 × 300 px** box (about 3 × 3 inch at 96 dpi) on a
dimmed backdrop; the page behind it stays visible and the box can be
closed. `warning.html` is kept for backwards compat but is not used
automatically.

- **Phishing — RED**, white text, alarm sound (3 loud beeps via Web
  Audio, no audio file), Go back / Proceed anyway / Stop Sound.
- **Suspicious — AMBER**, black text, one soft short beep only.
- **Safe — GREEN**, **no alarm, no sound**, auto-closes in ~4 s.
- Shown once per URL per session for Phishing/Suspicious. Toolbar
  badge (green SAFE / amber ! / red !) and popup work as before.
- Options toggles: alarm sound, Safe popup, Suspicious popup
  (defaults ON; the red Phishing popup cannot be turned off).

## Permissions — and why each one is needed

Final list (v3.1). The old `http://127.0.0.1:8000/*` host permission
and the `tabs` permission were **removed**: the backend is hosted,
and nothing in the code needs `tabs` (`chrome.tabs.query` for the
active tab's URL is covered by `activeTab` + the host permissions,
and `chrome.tabs.sendMessage` needs no permission).

| Permission | Why |
|---|---|
| `activeTab` | Lets the toolbar popup read the current tab's URL when you click the PhishGuard icon, so it can show/scan the site you are on. No install warning. |
| `webNavigation` | Detects when a page finishes loading (`onCompleted`) so auto-scan can check it before you type anything. |
| `scripting` | Injects `content.js` into the page to run the page-content check and show the 300×300 alert popup + alarm. |
| `storage` | Saves settings, the login token/email, the 10-minute scan cache and your allow-list, locally in Chrome. |
| Host: `http://*/*`, `https://*/*` | Phishing sites can be on any domain, so auto-scan, content injection and the alert must work on every http/https page. Also covers calls to the hosted backend API. No page content is sent anywhere; only the URL goes to `/predict`, only when logged in. |

## Files

| File | Role |
|---|---|
| `manifest.json` | MV3, v3.1.0, icons + `action.default_icon`, permissions above. |
| `icon16/32/48/128.png` | PG logo icons (white background) generated from the website `logo.png`. |
| `detector.js` | Shared detection + auth: backend `/predict` with Bearer token, offline heuristic, site-signal scoring/combining, captcha proof-of-work, login/logout, settings. |
| `content.js` | Page-content signals (`collectSiteSignals`), 300×300 alert (`showAlert`), Web Audio alarm. Injected on scannable pages; does nothing until asked. |
| `background.js` | Auto-scan, URL score → site signals → combined verdict → badge + alert. Cache clearing preserves the login token. |
| `popup.html` / `popup.js` / `popup.css` | Toolbar popup: login prompt when logged out, account line when logged in, manual scan via the background worker. |
| `options.html` / `options.js` | Account login (one-click robot check) / logout, API URL, toggles, thresholds, trusted list, Test connection, Clear scan cache. |
| `warning.html` / `warning.js` | Legacy full-page warning — kept, not used automatically. |
| `README.md` | This file. |
| `COMPLETE_SETUP.md` | Older v3 setup/scoring notes (pre-login; this README wins where they differ). |

## Install manually (unpacked)

1. Remove or turn off any older PhishGuard extension first
   (`chrome://extensions` → Remove), or Chrome will show two icons.
2. Open Chrome → `chrome://extensions` → **Developer mode** ON.
3. Click **Load unpacked** and select this folder (the one
   containing `manifest.json`).
4. Pin PhishGuard in the toolbar, then log in from the popup /
   options page for the ML check.

No build step, no bundler, no `npm install` — plain HTML/CSS/JS.

## Chrome Web Store note

This build is ready to zip for the Web Store (icons, minimal
permissions, accurate description), but publishing needs a Chrome
Web Store developer account (one-time US$5 registration fee) and a
privacy-policy URL, plus store listing assets (screenshots, promo
images) and the single-purpose / permission justifications above.
Until then, install unpacked as described. Note the broad host
permissions (`http://*/*`, `https://*/*`) will draw reviewer
scrutiny — the justification is in the table above: phishing pages
can live on any domain, and only the URL is ever sent, only when
logged in.

## API contract

```
GET  {base}/captcha
→ { captcha_id, challenge, difficulty, expires_in }
   Solve: prefix = hex SHA-256(challenge); find nonce so
   SHA-256(prefix + ":" + nonce) has `difficulty` leading zero bits.
   Challenge must be ≥ 0.8 s old when submitted (UI waits ~900 ms).

POST {base}/auth/login   { email, password, captcha_id, captcha_answer }
→ { token, user }        (user may include email, plan, token_balance)

POST {base}/auth/logout  Authorization: Bearer <token>   (revokes token)

POST {base}/predict      Authorization: Bearer <token>
{ "url": "https://example.com/login", "use_token": false }
→ { verdict, probability / phishing_probability, indicators,
    decision_source, model_version }     401 when logged out/revoked
```
`{base}` is the API URL setting minus the trailing `/predict`;
default `https://phishguard-production-59e06653.up.railway.app`.
Safe < 0.35 / Suspicious 0.35–0.75 / Phishing ≥ 0.75, 3 s timeout,
offline local fallback when logged out, on 401, or unreachable.

## Known limits (honest, not hidden)

- Site checks are **heuristics, not a full ML page classifier** —
  a phishing page with no form and no brand words will not be caught
  by the site layer (the URL layer still applies).
- Logged out, verdicts are heuristic-only and weaker than the ML
  model — log in for the full check.
- **Sound may be blocked by Chrome** until you have clicked or typed
  on the page once (autoplay policy). The popup still shows.
- **3×3 inch is approximate**: 300 px at 96 dpi is 3.125 inch.
- Auto-scan runs after the page loads — a very fast page can render
  briefly before the popup, which still stops you before you type.
- The badge is per-tab, the cache lasts 10 minutes per URL, and the
  alert shows once per URL per session for Phishing/Suspicious.
