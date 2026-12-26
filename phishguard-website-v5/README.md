# PhishGuard Website v5 — Safe & Smooth

A light, professional, shopping-style website for PhishGuard, on **Backend v3.1**.

**Why v5 looks different:** the teacher who reviewed the project said the dark hacker / defender look made the site look like a *hacking* website, not a *defending / safe* website — and cursed agreed. So v5 drops the near-black background, neon green, terminal text and glowing shield, and uses a clean light theme instead: white / light blue-grey, trustworthy blue, soft rounded cards, generous whitespace, and the real URL checker front and centre on the Home page. It should look like a safe product you would trust — and buy from — not a hacking tool.

**Pages:** Home (`index.html`), Scan (`scan.html`), Pricing (`pricing.html`), Tokens (`tokens.html`), Account (`account.html`), About (`about.html`), Details (`details.html`), Log in (`login.html`), Sign up (`signup.html`).

**What stayed the same:** all v4.1 function. Same 9 pages, same top menu, same `app.js` (byte-identical to v4.1 — login/signup, token in localStorage, `POST /predict` with `{url, use_token}`, usage, Early Bird, plans, tokens). Tokens still work: 1 token = 1 extra scan past the monthly limit, with Backend v3.1.

**Plans:** Free 5/month, Pro 100/month, Premium 1,000/month. First 100 users (Early Bird) get double: 10 / 200 / 2,000.

**Model:** ExtraTrees (300 trees) trained on PhiUSIIL, UCI 967 — 235,370 rows. Reserved test accuracy 0.8218, phishing F1 0.7604. Safe &lt; 0.35, Suspicious 0.35–0.75, Phishing ≥ 0.75.

## Run it

1. Start **Backend v3.1** first (see COMPLETE_SETUP.md — watch out for the nested-folder trap: `app.py` may be in `phishguard-backend-v3.1\phishguard-backend-v3.1\`). Do not run Backend v3 and v3.1 together — both use port 8000.
2. Double-click `start-website-v5.bat` in this folder (serves port **8002** — not 8001, where the old v3 server may still run), or run `python -m http.server 8002` and open `http://127.0.0.1:8002/`.
3. Sign up, then paste a URL on the Scan page — or try one from the Home page.

No build step, no npm, no CDN. Plain HTML / CSS / JavaScript.

See COMPLETE_SETUP.md for the full guide, test URLs, and honest limits.
