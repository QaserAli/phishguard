# PhishGuard Website v5 — Complete Setup Guide (Safe & Smooth)

## Say this in your presentation

> PhishGuard is a phishing URL detector that gives a clear, explainable
> answer for any website: Safe, Suspicious, or Phishing, with a
> probability score and the reasons behind it. It is trained on the
> PhiUSIIL phishing URL dataset, compares Random Forest, Extra Trees
> and Logistic Regression, and keeps the best model by phishing
> F1-score. It is also a real product: users sign up for a plan
> — Free 5 checks a month, Pro 100, Premium 1,000 — and the first
> 100 users get double their limit. Tokens give you extra scans
> beyond your monthly limit, one token for one scan — and in v4.1
> with Backend v3.1 they really do: a token check skips the
> monthly limit and is not counted. One FastAPI
> backend serves the Chrome extension, this website, and later the
> mobile app, all on the same `/predict` endpoint.

---

## 1. What changed in v5 — and why

On 2026-12-07 cursed showed the project to his teacher. The teacher said the website looked like a **hacking website, not a defending / safe website** — and cursed agreed. The dark hacker / defender look (near-black background, neon green `#00ff88`, terminal text, glowing shield, scan animation) made a safety product look like a hacking tool.

So v5 changes the **look only** — the teacher was right, and the fix is a redesign, not a new feature:

| | v4.1 | v5 (this folder) |
|---|---|---|
| Theme | Dark hacker / defender, near-black `#070b09`, neon green | **Light and professional: white / light blue-grey `#f8fafc`, trustworthy blue `#2563eb`** |
| Header | `PHISHGUARD // Defender`, glowing green shield, terminal tagline | **Friendly blue shield, plain "PhishGuard", "Check links before you click."** |
| Hero | Terminal scan box + floating shield | **The real checker front and centre, plus a sample Safe result card and a trust strip (235,370 URLs trained · ExtraTrees · Accuracy 0.82 · No passwords stored)** |
| Verdicts | Glowing badges, scan-line sweep animation | **Soft green / amber / red cards, calm, no flashing or pulsing** |
| Plans | Dark cards, neon "MOST POPULAR" | **Shopping-style product cards, blue "Most Popular" on Pro, subtle hover lift** |
| Nav | Same 6 pages + login/signup | **Same pages, plus a Tokens balance chip in the header (like a shopping cart)** |
| How it works | 4 steps | **3 simple steps** |
| Motion | Shield float, scan sweep, blinking cursor | **Only a gentle 0.2s hover lift and the loading spinner** |
| Function | Login, `/predict` with `use_token`, plans, tokens | **Unchanged — `app.js` is byte-identical to v4.1** |

Design research behind the change (2026 SaaS / ecommerce trends): 94% of first impressions are tied to design; 88% of online consumers will not return after a bad experience; winning sites use clean whitespace-rich layouts, a value proposition in 8–12 words ("Know before you click."), trust signals near the point of use (real measured numbers, transparent pricing), the real product first instead of abstract art, and clear navigation. That is what v5 does.

## 2. What changed from Website v3

| | v3 | v5 (this folder) |
|---|---|---|
| Layout | One long single page, everything stacked | **Multi-page: 9 separate pages, same top nav on every page** |
| Look | Dark hacker / defender "4D", heavy glow and tilt | **Safe & Smooth: light, professional, shopping-style** — white / light blue-grey, trustworthy blue, soft rounded cards, no neon, no terminal |
| Dashboard | Account card buried in the page | **Account page = your account dashboard**: stat cards, usage bar, plan, tokens, scan-history table |
| Hacker style | Full-page terminal / glow | **None**: no terminal, no glowing shield, no scan animation — a sample Safe result card on Home instead |
| Tokens | None | **NEW Tokens page**: 1 token = 1 extra scan, 5-token welcome bonus, packs 10 / 50 / 100 (demo, no payment), token history |
| Scan history | Current session only, max 5 | **Persistent**: saved in localStorage, newest first, max 20, shown on Scan and Account |
| Auth | Login/signup tabs on the same page | **Separate pages**: `login.html` and `signup.html`, plus Login / Signup / Account in the nav |
| Pages | 1 (`index.html`) | **9 pages** (see §3) |
| `app.js` logic | Signup/login, `/predict`, usage, plan change | **Same contract, reused** — plus token balance/history and persistent scan history (see §6) |
| Backend | Backend v3 | **Backend v3.1 — `use_token` support (see §5)** |

---

## 3. What is inside this folder

| File | Role |
|---|---|
| `index.html` | Home: hero, shield, live scan box (goes to Scan), stats, how it works, trust points, pricing preview, footer |
| `scan.html` | Dedicated Scan page: URL checker, result card, 11 demo URL buttons, recent checks |
| `pricing.html` | Subscriptions: Free / Pro / Premium cards, Early Bird double badge, upgrade/downgrade buttons (`POST /auth/plan`, demo) |
| `tokens.html` | Tokens: balance, packs 10 / 50 / 100 (demo, no payment), how tokens work, token history |
| `account.html` | Account / Dashboard (Command Center): profile, plan, usage bar, tokens left, scan-history table, settings, logout |
| `about.html` | About: mission, who it is for, what it is / is not, how the project is built |
| `details.html` | Details / How It Works: 11 features table, dataset, algorithm, measured results, honest limits |
| `login.html` | Log in page (email + password) |
| `signup.html` | Sign up page (email + password, plan choice) |
| `styles.css` | Clean professional dark hacker styles — plain CSS, no framework, no CDN |
| `app.js` | Shared auth, token in localStorage, `POST /predict`, `/auth/me`, usage, plan change, demo URLs, scan history, token balance |
| `nav.js` | Small helper: highlights the current page in the top nav |
| `README.md` | Short version of this guide |
| `COMPLETE_SETUP.md` | This file |

No build step. No `npm install`. Plain HTML / CSS / JavaScript. No external images, fonts or CDN — shield is a small blue inline SVG, so the site works offline.

---

## 4. How to run it

### Step 1 — Start Backend v3.1 first

Backend v3.1 is in `phishguard-backend-v3.1` — **not Backend v3**. v5 needs v3.1 for token bypass; against v3 a token check still counts and still gets 429 at the limit. **Do not run v3 and v3.1 at the same time — both use port 8000.** Easiest: double-click `start-backend-v3.1.bat` inside the backend folder and leave its window open. **Watch out for the nested-folder trap** the user hit on 2026-12-06: the downloaded folder can contain another folder with the same name, and `app.py` and `requirements.txt` are in the *inner* folder, not the outer one. If `pip install -r requirements.txt` says "No such file" or uvicorn says "Could not import module app", run `dir` — if you do not see `app.py`, go one folder deeper:

```powershell
cd "C:\Users\wasif faraz\OneDrive\Desktop\phishing_url_detector\phishguard-backend-v3.1\phishguard-backend-v3.1"
dir
```

Then, from that inner folder (your `.venv` is in the outer folder, so use `..\`):

```powershell
..\.venv\Scripts\python.exe -m pip install -r requirements.txt
..\.venv\Scripts\python.exe -m uvicorn app:app --host 127.0.0.1 --port 8000
```

Leave that terminal running. Check `http://127.0.0.1:8000/health` says `healthy` and `model_loaded: true`, and `/` says version `3.1.0`. Backend v3 and v3.1 cannot run at the same time — both use port 8000. This website needs **Backend v3.1** (v2 has no accounts, so signup would fail; v3 has no token bypass).

### Step 2 — Open the website

- **Double-click `start-website-v5.bat`** in this folder — it serves port **8002** and opens `http://127.0.0.1:8002/` in Chrome, or
- In this folder, run `python -m http.server 8002` and open `http://127.0.0.1:8002/`
- **Do NOT use port 8001** — the old Website v3 server may still be running there, and opening 8001 shows the old single-page v3, not v5.

The API address is at the top of `app.js` (`API_BASE_URL = 'http://127.0.0.1:8000'`). Change it there if the backend runs on another host or port.

### Step 3 — Sign up and check a URL

1. Click **Sign up**, enter an email and a password (at least 6 characters), pick a plan (Free is the default), and submit. The **first account you create is the Early Bird** — Free limit 10 instead of 5. You also get a 5-token welcome bonus.
2. You are taken to your **Account** dashboard, which shows your email, plan, and usage.
3. Go to **Scan**, paste a URL and click **Check** — or click a demo button. The result card shows the verdict, % score, reasons, and your usage after that check.

---

## 5. Plans and tokens — how they work

### Plans (counted by the backend, per calendar month)

| Plan | Monthly limit | Early Bird (first 100 users) |
|---|---|---|
| Free | 5 checks | **10** |
| Pro | 100 checks | **200** |
| Premium | 1,000 checks | **2,000** |

- Usage is counted by the **backend**, per user per calendar month (UTC). It resets on the 1st of every month.
- Only successful checks are counted. A blocked check (over the limit) does not run the model and is not counted.
- Your token is stored in the browser's **localStorage** and expires after **7 days** — then log in again. Logging out clears it.
- **No real payment.** The "Choose Pro / Premium" buttons call `POST /auth/plan` on Backend v3.1 — a demo switch. Real payment (Stripe etc.) is future work.

### Tokens (they work, with Backend v3.1)

- **1 token = 1 extra scan — and it really bypasses the limit now.** On the Scan page, tick "Pay with 1 token instead of a monthly check". The website sends `{url, use_token: true}`; Backend v3.1 skips the 429 limit gate, runs the model, and does **not** count the check toward your monthly limit. The token is spent only *after* a successful check, and the result line says "Paid with 1 token." A token check below the limit also does not count — so it never double-charges you.
- **At the limit, Check stays enabled** when the token checkbox is ticked and your balance is ≥ 1. Untick it (or run out of tokens) and Check is disabled again at the limit.
- **Welcome bonus:** every new visitor gets **5 tokens**, saved in this browser (localStorage key `phishguard_tokens`).
- **Packs:** 10 / 50 / 100 tokens on the Tokens page — demo only, no payment is taken. Clicking a pack adds the tokens straight away and logs it in Token history.
- **Balance** is shown on the Tokens page and in your Account dashboard. **Token history** is shown on the Tokens page (localStorage, max 50 entries).
- **Honest limit — read this before a demo:** token balance is still stored in **this browser only** (localStorage, key `phishguard_tokens`), not on the server. Backend v3.1 trusts the website to spend 1 Token per token check and does not check your balance server-side. Packs are still demo-only, no payment is taken. And token bypass needs **Backend v3.1** — against the older Backend v3 a token check still counts and still gets 429 at the limit.

### What happens when the limit is reached

The page shows **"Monthly limit reached — upgrade to continue"**. If you have tokens, tick **"Pay with 1 token"** and Check stays enabled — the check runs and is not counted. Without a token, upgrade your plan on the Pricing page, or wait for the 1st of next month. Demo buttons also use 1 check each (or 1 token if the box is ticked), so use them sparingly on a Free account.

---

## 6. How it works — the full flow

```
You sign up / log in (login.html / signup.html)
        |
        |  token saved in localStorage (7 days)
        v
You paste a URL and click Check (scan.html, or Home -> Scan)
        |
        |  POST /predict {"url": "..."} + Authorization: Bearer <token>
        v
Backend v3.1: 1. token valid?  No  -> 401 (log in again)
             2. use_token? Yes -> skip the limit gate, run the model,
                do NOT count, return paid_with_token: true
             2. used < limit? No  -> 429 (limit reached, model NOT run)
             3. run the model -> verdict + usage {used, limit, remaining}
        |
        v
Website shows: verdict badge, %, reasons, decision_source,
model_version, and your usage after this check. The check is
also saved to your persistent scan history (localStorage).
```

The same `/predict` endpoint powers the Chrome extension and, later, the mobile app. The detector is built once and reused everywhere — the website adds no new detection code of its own.

---

## 7. Test it

### Test URLs — paste these into the checker, do NOT visit them

From `phishguard-test-lab/test_urls.csv` (14 URLs) and the v3 demo set (11 URLs). The fake phishing domains do **not** exist as real websites — the detector scores the URL text itself, so paste them, do not open them in a tab (you will only get "site can't be reached").

Phishing — expect red:
```
https://goog1e-login.com
https://paypal-secure-verify.xyz/login
http://185.220.101.45/secure/login?user=test
https://login-secure-verify-account-update-12345678901234567890.com/login
https://secure.login.verify.account.demo-bank-support.example.com/login
https://www.demo-bank.technology/login
```

Suspicious — expect yellow:
```
http://www.demo-bank.com/login
https://bit.ly/3example
https://google.com.evil.com/login
```

Safe — expect green:
```
https://www.google.com
https://www.wikipedia.org
https://www.microsoft.com
https://www.example.com
```

### 2-minute demo

1. Start Backend v3.1, open the website on port 8002, sign up as `free@test.com` / `Test1234` (first account = Early Bird).
2. On the Scan page, click `www.google.com` (Safe, green) and `goog1e-login.com` (Phishing, red) — watch the usage go 1/10, then 2/10, and both checks appear in Recent checks and in Account > Scan history.
3. On the Tokens page, click "Get 10 tokens" — balance goes 5 → 15. On Scan, tick "Pay with 1 token", check a URL, and watch the balance drop by 1 **and** the monthly usage stay the same (it used to go up by 1 too — that was the double-charge bug, now fixed).
4. **Token-at-the-limit test:** use up the Free limit (10 checks for the Early Bird account), then tick "Pay with 1 token" and check another URL — it should succeed, say "Paid with 1 token", and usage should stay 10/10. Untick the box and the same check should give 429.
4. On the Pricing page, click **Choose Pro** — the badge and limit change to Pro 200 (Early Bird double).
5. Log out, sign up as a second user, and compare — no Early Bird badge, Free limit 5.

### What was tested for v5 (stubbed API, Node — logic is v4.1's, re-tested after the redesign)

Logic tests with a fake `fetch` (no live backend): URL normalisation, verdict tiers and boundaries (0.35 / 0.75), monthly limits for all 3 plans with and without Early Bird (5/10, 100/200, 1000/2000), token balance (welcome 5, pack +10 / +50 / +100, spend 1, spend with 0 tokens fails, balance never goes below 0), scan-history persistence (newest first, max 20), signup success (Early Bird, limit 10), wrong-password login → 401, predict with token → Safe + usage, predict with no token → no-token (no request sent), predict over the limit → 429, plan change Pro Early Bird → limit 200, backend down → offline. Plus a page/link check: all 9 pages exist, every page links to every other page in its nav and footer, all IDs `app.js` needs are present on the pages that use them, and `node --check` passes for `app.js` and `nav.js`.

### Live end-to-end — v5 tests run 2026-12-07 (Backend v3.1 NOT running)

**Logic tests, stubbed fetch + Node (`/tmp/test-v5.js`): 32 PASS, 0 FAIL** — URL normalisation, verdict tiers and boundaries (0.34 Safe / 0.35 Suspicious / 0.74 Suspicious / 0.75 Phishing), `verdictInfo` incl. `paidWithToken`, monthly limits for all 3 plans with and without Early Bird (5/10, 100/200, 1000/2000), token balance (welcome 5, pack +10, spend 1, spend with 0 fails), scan-history persistence, `predictUrl` sends `use_token: false` normally and `use_token: true` for a token check (response `paid_with_token: true`, usage unchanged 10/10), bad token → 401, no token → no-token with no request sent, signup Early Bird limit 10, wrong-password login → 401, plan change Pro Early Bird → limit 200.

**Served live on port 8002: all 12 files returned 200** (all 9 pages, `app.js`, `styles.css`, `nav.js`); Home shows "Know before you click." and the Tokens chip in the header; Scan has the `use-token` checkbox.

**`app.js` and `nav.js` are byte-identical to v4.1** (verified with `diff`); `node --check` passes for both; HTML parses with no errors on all 9 pages; every page links to all 9 pages; no v4.1 ID is missing from any page (the only new ID is `token-balance-nav`, the header Tokens chip, which `app.js` already looked for); no external script / font / image loads — only demo URL text and the local backend address.

**No live Backend v3.1 test was run for v5** — Backend v3.1 was not running at build time (`curl http://127.0.0.1:8000/health` failed). The v4.1 live test against Backend v3.1 (7/7, token-at-limit, usage unchanged) still stands for the identical `app.js`; run the 2-minute demo in §7 once Backend v3.1 is up to confirm end-to-end in Chrome. The Check-button enable/disable logic at the limit was verified by reading the code only, not by clicking in Chrome.


---

## 8. Dataset and algorithm (unchanged from v1–v3)

| | |
|---|---|
| **Dataset** | PhiUSIIL Phishing URL Dataset, UCI ID 967 — 235,370 rows after dedup: 100,520 phishing / 134,850 legitimate |
| **Algorithm** | ExtraTrees, 300 trees, `class_weight="balanced"` — beat Random Forest and Logistic Regression on validation phishing F1 |
| **Test results** | Reserved test set (46,632 URLs, unseen domains): accuracy 0.8218, phishing precision 0.8808, recall 0.6689, F1 0.7604, ROC-AUC 0.8495; HTTPS-only F1 0.8405 |
| **Features** | 10 URL features — IsHTTPS extracted but **excluded**, so HTTPS alone never counts as safe |
| **Verdict tiers** | Safe < 0.35 · Suspicious 0.35–0.75 · Phishing ≥ 0.75 |

## 9. Troubleshooting

| Problem | What to do |
|---|---|
| "Log in first" / 401 on every check | Your token expired (7 days) or the backend was reset (`reset_users.py` deletes all users). Log in again — or sign up again if the database was reset. |
| "Monthly limit reached" | You used up this month's checks. Tick "Pay with 1 token" (needs Backend v3.1) to keep checking, upgrade on the Pricing page, or wait for the 1st. |
| "Backend offline" | Backend v3.1 is not running. Start it (step 4, step 1) and check `/health`. |
| Wrong backend? | Website v5 needs **Backend v3.1**. Backend v2 has no `/auth/*` endpoints — signup will fail. Backend v3 has no token bypass — token checks still count there. |
| Token balance is 0 / missing | Tokens live in this browser's localStorage. A different browser, private window, or cleared site data starts again at the 5-token welcome bonus. |
| I changed the backend port | Change `API_BASE_URL` at the top of `app.js` to match. |
| Page looks plain / no styling | Open the site through `http.server` (step 4, step 2) or double-click `index.html` from the *same* folder as `styles.css` — if `styles.css` is in a different folder, the page has no styling. |

## 10. Known limits (stated honestly)

- **No real payment.** Anyone with a valid token can switch to Premium for free, and anyone can click a token pack for free. Do not charge real money.
- **Tokens are a website-side demo balance.** They are stored in localStorage, not on the backend — the backend trusts the website to spend them. With Backend v3.1 they do bypass the monthly limit (see §5); with Backend v3 they do not.
- **Local demo:** the API runs on `127.0.0.1:8000`, users live in a local SQLite file, tokens in localStorage. Hosting publicly needs a server, restricted CORS, HTTPS, a real payment system, and a proper session store.
- **URL-only:** the model never fetches the page. The extension v3's page-content checks are not in this website.
- **Demo URLs:** the fake phishing domains mostly do not resolve as real websites — test them with the demo buttons (URL text to `/predict`), not by opening them in a tab.

## 11. What is next

- **Mobile app:** same checker + login, same endpoints. (Backend token support is done in v3.1.)
- **Server-side token ledger:** store token balances on the backend so tokens cannot be invented in the browser.
- **Real payment:** Stripe (or similar) for Pro / Premium and for token packs.
- **Password reset / email verification:** not in v4 — a user who forgets their password cannot recover the account yet (reset the database with `reset_users.py --yes` in a demo).

**One-line summary for a report:**
> PhishGuard Website v5 is the Safe & Smooth rebuild of the v3 accounts website — a clean, professional multi-page site for international users (Home, Scan, Pricing, Tokens, Account, About, Details, Login, Signup) with an account dashboard and a clean, friendly look, the same signup, login and monthly limits (Free 5, Pro 100, Premium 1,000, doubled for the first 100 users) plus a token system that now works (1 token = 1 extra scan past the monthly limit, with Backend v3.1), on the same ExtraTrees model trained on the PhiUSIIL dataset (UCI 967), with the same Safe / Suspicious / Phishing verdicts and the same `/predict` endpoint as the Chrome extension.
