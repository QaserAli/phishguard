# PhishGuard deployment notes (honest limits)

Live: website https://phishguard-protect.netlify.app (Netlify, manual zip
deploy — GitHub pushes do NOT update the site; redeploy the zip),
backend on Railway (project daring-peace, service phishguard, deploys
from GitHub main), DB on Railway volume at /data/users.db
(USERS_DB_PATH), extension manual Load-unpacked (Chrome Web Store
needs $5 developer fee).

## Known risks that code cannot fix
- **Railway free/trial credits**: when they run out the backend stops
  (site loads, scans fail). Watch usage; upgrading needs a card.
- **Manual Netlify deploy**: website changes need a zip redeploy.
- **In-memory CAPTCHA + rate limits**: single backend instance only;
  restart/redeploy invalidates in-flight captchas (user re-ticks) and
  resets rate-limit counters. Scaling to multiple instances would
  need shared storage (e.g. Redis).
- **DB backup**: no automatic backup. Run `python backup_db.py`
  (see script) periodically and keep a copy off Railway. The volume
  survives redeploys but not volume deletion/account loss.
- **No email service**: password reset uses the recovery code issued
  at signup (regenerable on the account page), not email links.
- **No real payment**: tokens are complimentary (5 welcome + 10/week
  claim) and plan upgrades spend tokens. Real billing is future work.
- **Model recall ~67%**: about 1 in 3 phishing URLs is missed by the
  model alone; lookalike/trusted/reserved rules sit on top. Accuracy
  claims on the site match the training report (82.18%).

## Deploy order (important)
Backend, website and extension must go live together: the website
expects server token balances/recovery codes, the extension logs in
with CAPTCHA, and CORS no longer allows arbitrary origins.
1. Push backend to GitHub main -> Railway redeploys (DB migration is
   automatic and backward-compatible: new columns with defaults,
   existing plans/tokens/sessions preserved).
2. Redeploy website zip on Netlify.
3. Redistribute extension zip; users reload it and log in once.
Existing login sessions stay valid until expiry or logout.

## Env vars
- `USERS_DB_PATH` — DB location (Railway: /data/users.db).
- `PHISHGUARD_ENABLE_DOCS=1` — re-enable /docs (off by default).
- `ADMIN_EMAILS` — **required for the admin dashboard**: comma-separated
  email(s) allowed to open `GET /admin/overview` (the website Admin page),
  e.g. `ADMIN_EMAILS=you@example.com`. Set it on the Railway service
  (Variables) to the email you signed up with on PhishGuard. If it is
  unset/empty, nobody can access the admin overview (403 for everyone) —
  there is no hardcoded admin. The admin page shows users, last login,
  scan counts and recent activity (checked domain, verdict, score,
  source, time; full URL path/query is never stored in the scan log).
