"""PhishGuard backend — FastAPI app with accounts, tokens, recovery.

Plans Free 5 / Pro 100 / Premium 1000 checks/month (first 100 users
double). Signup always starts Free with 5 welcome tokens. Upgrades
cost tokens server-side (Pro 20, Premium 50, Pro->Premium 30);
1 token = 1 extra scan via use_token (deducted server-side only on
success). Complimentary claim: 10 tokens once per 7 days/account.
No real payment yet. Recovery code issued at signup (hashed at
rest) resets password without email. Logout revokes the session.
Rate limits are in-memory per IP/account (single instance).
Admin overview (GET /admin/overview) requires a Bearer login whose
email is listed in the ADMIN_EMAILS env var (comma-separated); if the
var is unset/empty nobody is admin. Successful scans log only the
registrable domain, verdict, score, source and time (never full URL).
Run: uvicorn app:app --host 0.0.0.0 --port $PORT
"""

import os
import re
import time as _time
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urlparse

from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, HttpUrl

from detector import PhishGuardDetector, SAFE_THRESHOLD, PHISHING_THRESHOLD
from domain_info import get_domain_info, registrable_domain
from captcha import create_captcha, verify_captcha
from db import count_users, get_connection, init_db
from auth import (
    PLAN_RANK,
    PLAN_TOKEN_COSTS,
    PLANS,
    TOKEN_CLAIM_AMOUNT,
    TOKEN_CLAIM_COOLDOWN_DAYS,
    WELCOME_TOKENS,
    hash_recovery_code,
    new_recovery_code,
    verify_recovery_code,
    TOKEN_TTL_DAYS,
    current_month,
    hash_password,
    monthly_limit,
    new_token,
    next_reset_date,
    token_expiry,
    verify_password,
)

BASE_DIR = Path(__file__).resolve().parent
MODEL_FILE = BASE_DIR / "models" / "phishing_model.joblib"

app = FastAPI(
    title="PhishGuard API",
    description="Phishing URL detection with accounts — Safe / Suspicious / Phishing",
    version="3.2.0",
    docs_url="/docs" if os.environ.get("PHISHGUARD_ENABLE_DOCS") == "1" else None,
    redoc_url="/redoc" if os.environ.get("PHISHGUARD_ENABLE_DOCS") == "1" else None,
    openapi_url="/openapi.json" if os.environ.get("PHISHGUARD_ENABLE_DOCS") == "1" else None,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["https://phishguard-protect.netlify.app"],
    allow_origin_regex=r"^(chrome-extension://[a-z]{32}|http://(localhost|127\.0\.0\.1)(:\d+)?)$",
    allow_credentials=False,
    allow_methods=["GET", "POST"],
    allow_headers=["Authorization", "Content-Type"],
)

detector: PhishGuardDetector | None = None
load_error: str | None = None
try:
    detector = PhishGuardDetector(MODEL_FILE)
except Exception as exc:  # model not trained yet — /health reports it
    load_error = str(exc)

init_db()

# In-memory rate limits: {key: deque[timestamps]}. Single-instance only.
RATE_LIMITS = {  # name: (max, window_seconds) per IP unless noted
    "captcha": (30, 60), "login": (10, 300), "signup": (5, 3600),
    "predict": (60, 60), "domain_info": (30, 60),
    "token_claim": (5, 3600), "reset": (5, 3600), "recovery_code": (5, 3600),
    "admin": (60, 60),
}
_rate_hits: dict[str, deque] = defaultdict(deque)

def _rate_limit(request: Request, name: str, extra: str = "") -> None:
    limit, window = RATE_LIMITS[name]
    ip = request.client.host if request.client else "unknown"
    key = f"{name}:{ip}:{extra}"
    now = _time.time()
    hits = _rate_hits[key]
    while hits and now - hits[0] >= window:
        hits.popleft()
    if len(hits) >= limit:
        raise HTTPException(status_code=429, detail="Too many requests — please wait and try again.")
    hits.append(now)


# ---------- request bodies ----------

class URLRequest(BaseModel):
    url: HttpUrl
    # True = pay with 1 website Token instead of a monthly check:
    # skip the 429 limit gate and do NOT increment monthly usage.
    # A login (Bearer) token is still required. Default False = v3 behaviour.
    use_token: bool = False
    # Where the scan came from, for the admin activity log.
    # Sanitized server-side to "website" or "extension".
    source: str = "website"


class SignupRequest(BaseModel):
    email: str
    password: str
    plan: str = "free"
    captcha_id: str = ""
    captcha_answer: str = ""


class LoginRequest(BaseModel):
    email: str
    password: str
    captcha_id: str = ""
    captcha_answer: str = ""


class PlanRequest(BaseModel):
    plan: str


class DomainInfoRequest(BaseModel):
    url: str


class ResetPasswordRequest(BaseModel):
    email: str
    recovery_code: str
    new_password: str
    captcha_id: str = ""
    captcha_answer: str = ""


# ---------- helpers ----------

EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def _usage_count(user_id: int) -> int:
    conn = get_connection()
    try:
        row = conn.execute(
            "SELECT count FROM usage WHERE user_id = ? AND month = ?",
            (user_id, current_month()),
        ).fetchone()
        return int(row["count"]) if row else 0
    finally:
        conn.close()


def _user_public(row) -> dict:
    is_early = bool(row["is_early_bird"])
    limit = monthly_limit(row["plan"], is_early)
    used = _usage_count(row["id"])
    return {
        "id": row["id"],
        "email": row["email"],
        "plan": row["plan"],
        "signup_order": row["signup_order"],
        "is_early_bird": is_early,
        "monthly_limit": limit,
        "used_this_month": used,
        "remaining_this_month": max(0, limit - used),
        "month": current_month(),
        "resets_on": next_reset_date(),
        "token_balance": int(row["token_balance"]) if "token_balance" in row.keys() and row["token_balance"] is not None else WELCOME_TOKENS,
    }


def _create_session(user_id: int) -> str:
    token = new_token()
    conn = get_connection()
    try:
        conn.execute(
            "INSERT INTO sessions (token, user_id, expires_at) VALUES (?, ?, ?)",
            (token, user_id, token_expiry().isoformat()),
        )
        conn.commit()
    finally:
        conn.close()
    return token


def _get_user_from_token(request: Request) -> dict:
    """Return the user row for a valid Bearer token, else raise 401."""
    auth = request.headers.get("Authorization", "")
    if not auth.startswith("Bearer "):
        raise HTTPException(
            status_code=401,
            detail="Login required — send your token as 'Authorization: Bearer <token>'.",
        )
    token = auth[len("Bearer "):].strip()
    if not token:
        raise HTTPException(status_code=401, detail="Login required — empty token.")
    conn = get_connection()
    try:
        row = conn.execute(
            "SELECT user_id, expires_at FROM sessions WHERE token = ?", (token,)
        ).fetchone()
        if row is None:
            raise HTTPException(status_code=401, detail="Login required — invalid token. Please log in again.")
        expires = datetime.fromisoformat(row["expires_at"])
        if expires.tzinfo is None:
            expires = expires.replace(tzinfo=timezone.utc)
        if expires < datetime.now(timezone.utc):
            conn.execute("DELETE FROM sessions WHERE token = ?", (token,))
            conn.commit()
            raise HTTPException(status_code=401, detail="Your session has expired — please log in again.")
        user = conn.execute("SELECT * FROM users WHERE id = ?", (row["user_id"],)).fetchone()
        if user is None:
            raise HTTPException(status_code=401, detail="Login required — user not found.")
        return dict(user)
    finally:
        conn.close()



SCAN_SOURCES = {"website", "extension"}


def _admin_emails() -> set:
    raw = os.environ.get("ADMIN_EMAILS", "")
    return {e.strip().lower() for e in raw.split(",") if e.strip()}


def _require_admin(request: Request) -> dict:
    """Bearer login + email in ADMIN_EMAILS, else 401/403.

    Secure default: if ADMIN_EMAILS is unset/empty, everyone gets 403.
    No admin email is ever hardcoded.
    """
    user = _get_user_from_token(request)
    admins = _admin_emails()
    if not admins or str(user.get("email", "")).strip().lower() not in admins:
        raise HTTPException(status_code=403, detail="Admin access required.")
    return user


def _scan_domain(url: str) -> str:
    """Registrable domain only — never path/query/userinfo/port."""
    host = (urlparse(url).hostname or "").strip().lower().rstrip(".")
    return registrable_domain(host) if host else ""


def _log_scan(user_id: int, url: str, result: dict, source: str) -> None:
    domain = _scan_domain(url)
    if not domain:
        return
    score = result.get("phishing_probability", result.get("probability", 0))
    try:
        score = float(score)
    except (TypeError, ValueError):
        score = 0.0
    conn = get_connection()
    try:
        conn.execute(
            "INSERT INTO scan_logs (user_id, domain, verdict, score, source, created_at)"
            " VALUES (?, ?, ?, ?, ?, ?)",
            (user_id, domain, str(result.get("verdict", "Unknown")), score,
             source if source in SCAN_SOURCES else "website",
             datetime.now(timezone.utc).isoformat()),
        )
        conn.commit()
    finally:
        conn.close()


# ---------- public endpoints ----------

@app.get("/")
def home():
    return {
        "message": "PhishGuard API is running",
        "status": "active",
        "version": "3.2.0",
        "verdict_tiers": {
            "safe_below": SAFE_THRESHOLD,
            "phishing_at_or_above": PHISHING_THRESHOLD,
        },
        "plans": {
            name: {
                "monthly_limit": limit,
                "early_bird_monthly_limit": limit * 2,
            }
            for name, limit in PLANS.items()
        },
        "early_bird": "First 100 registered users get double their monthly limit.",
        "endpoints": [
            "GET /health",
            "GET /captcha",
            "POST /auth/signup",
            "POST /auth/login",
            "GET /auth/me",
            "POST /auth/plan (upgrade costs tokens)",
            "POST /auth/logout", "POST /auth/recovery-code",
            "POST /auth/reset-password", "POST /tokens/claim",
            "POST /predict (Bearer required; use_token deducts 1 token)",
            "POST /domain-info (Bearer required)",
            "GET /admin/overview (Bearer + ADMIN_EMAILS required)",
        ],
    }


@app.get("/health")
def health():
    return {
        "status": "healthy" if detector is not None else "model_not_loaded",
        "model_loaded": detector is not None,
        "model_version": detector.model_version if detector else None,
        "model_name": detector.model_name if detector else None,
    }


# ---------- human verification (CAPTCHA) ----------

@app.get("/captcha")
def get_captcha(request: Request):
    _rate_limit(request, "captcha")
    return create_captcha()


def _require_captcha(captcha_id: str, captcha_answer: str) -> None:
    if not verify_captcha(captcha_id or "", captcha_answer or ""):
        raise HTTPException(
            status_code=400,
            detail="Please complete the human verification correctly.",
        )


# ---------- auth endpoints ----------

@app.post("/auth/signup")
def signup(http_request: Request, request: SignupRequest):
    _rate_limit(http_request, "signup", request.email.strip().lower())
    _require_captcha(request.captcha_id, request.captcha_answer)
    email = request.email.strip().lower()
    plan = "free"  # everyone starts Free; upgrade with tokens
    if len(request.password) < 8:
        raise HTTPException(status_code=422, detail="Password must be at least 8 characters.")
    if not EMAIL_RE.match(email):
        raise HTTPException(status_code=422, detail="Please enter a valid email address.")
    order = count_users() + 1
    is_early = 1 if order <= 100 else 0
    conn = get_connection()
    try:
        try:
            cur = conn.execute(
                "INSERT INTO users (email, password_hash, plan, created_at, signup_order, is_early_bird, token_balance)"
                " VALUES (?, ?, ?, ?, ?, ?, ?)",
                (email, hash_password(request.password), plan,
                 datetime.now(timezone.utc).isoformat(), order, is_early, WELCOME_TOKENS),
            )
            recovery_code = new_recovery_code()
            conn.execute("UPDATE users SET recovery_code_hash = ? WHERE id = ?",
                         (hash_recovery_code(recovery_code, cur.lastrowid), cur.lastrowid))
            conn.commit()
        except Exception:
            raise HTTPException(status_code=409, detail="That email is already registered. Log in instead.")
        user_id = cur.lastrowid
        user = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    finally:
        conn.close()
    token = _create_session(user_id)
    return {
        "status": "ok", "token": token,
        "token_expires_in_days": TOKEN_TTL_DAYS,
        "user": _user_public(user), "recovery_code": recovery_code,
    }


@app.post("/auth/login")
def login(http_request: Request, request: LoginRequest):
    _rate_limit(http_request, "login", request.email.strip().lower())
    _require_captcha(request.captcha_id, request.captcha_answer)
    email = request.email.strip().lower()
    conn = get_connection()
    try:
        user = conn.execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()
    finally:
        conn.close()
    if user is None or not verify_password(request.password, user["password_hash"]):
        raise HTTPException(status_code=401, detail="Wrong email or password.")
    conn = get_connection()
    try:
        conn.execute("UPDATE users SET last_login_at = ? WHERE id = ?",
                     (datetime.now(timezone.utc).isoformat(), int(user["id"])))
        conn.commit()
    finally:
        conn.close()
    token = _create_session(int(user["id"]))
    return {
        "status": "ok",
        "token": token,
        "token_expires_in_days": TOKEN_TTL_DAYS,
        "user": _user_public(user),
    }


@app.get("/auth/me")
def me(request: Request):
    user = _get_user_from_token(request)
    return {"status": "ok", "user": _user_public(user)}


@app.post("/auth/plan")
def change_plan(request: Request, body: PlanRequest):
    user = _get_user_from_token(request)
    plan = body.plan.strip().lower()
    if plan not in PLANS:
        raise HTTPException(status_code=422, detail=f"Unknown plan '{plan}'. Choose free, pro or premium.")
    cost = max(0, PLAN_TOKEN_COSTS[plan] - PLAN_TOKEN_COSTS.get(user["plan"], 0)) if PLAN_RANK[plan] > PLAN_RANK.get(user["plan"], 0) else 0
    conn = get_connection()
    try:
        cur = conn.execute(
            "UPDATE users SET plan = ?, token_balance = token_balance - ? WHERE id = ? AND token_balance >= ?",
            (plan, cost, user["id"], cost))
        if cur.rowcount == 0:
            conn.rollback()
            raise HTTPException(status_code=400, detail=f"Not enough tokens: upgrading to {plan} costs {cost} tokens. Claim complimentary tokens or use token scans instead.")
        conn.commit()
        updated = conn.execute("SELECT * FROM users WHERE id = ?", (user["id"],)).fetchone()
    finally:
        conn.close()
    return {"status": "ok",
            "message": f"Plan changed to {plan}" + (f" ({cost} tokens deducted)." if cost else "."),
            "tokens_spent": cost, "user": _user_public(updated)}


@app.post("/auth/logout")
def logout(request: Request):
    user = _get_user_from_token(request)
    token = request.headers.get("Authorization", "")[len("Bearer "):].strip()
    conn = get_connection()
    try:
        conn.execute("DELETE FROM sessions WHERE token = ?", (token,))
        conn.commit()
    finally:
        conn.close()
    return {"status": "ok", "message": "Logged out."}


@app.post("/auth/recovery-code")
def recovery_code(request: Request):
    _rate_limit(request, "recovery_code")
    user = _get_user_from_token(request)
    code = new_recovery_code()
    conn = get_connection()
    try:
        conn.execute("UPDATE users SET recovery_code_hash = ? WHERE id = ?",
                     (hash_recovery_code(code, int(user["id"])), user["id"]))
        conn.commit()
    finally:
        conn.close()
    return {"status": "ok", "recovery_code": code}


@app.post("/auth/reset-password")
def reset_password(http_request: Request, body: ResetPasswordRequest):
    _rate_limit(http_request, "reset", body.email.strip().lower())
    _require_captcha(body.captcha_id, body.captcha_answer)
    if len(body.new_password) < 8:
        raise HTTPException(status_code=422, detail="Password must be at least 8 characters.")
    email = body.email.strip().lower()
    conn = get_connection()
    try:
        user = conn.execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()
        if user is None or not verify_recovery_code(body.recovery_code, int(user["id"]), user["recovery_code_hash"]):
            raise HTTPException(status_code=400, detail="Email or recovery code is incorrect.")
        code = new_recovery_code()
        conn.execute("UPDATE users SET password_hash = ?, recovery_code_hash = ? WHERE id = ?",
                     (hash_password(body.new_password), hash_recovery_code(code, int(user["id"])), user["id"]))
        conn.execute("DELETE FROM sessions WHERE user_id = ?", (user["id"],))
        conn.commit()
    finally:
        conn.close()
    return {"status": "ok", "message": "Password reset. Log in with your new password.",
            "recovery_code": code}


@app.post("/tokens/claim")
def claim_tokens(request: Request):
    _rate_limit(request, "token_claim")
    user = _get_user_from_token(request)
    now = datetime.now(timezone.utc)
    last = user.get("last_token_claim_at")
    if last:
        last_dt = datetime.fromisoformat(last)
        if last_dt.tzinfo is None:
            last_dt = last_dt.replace(tzinfo=timezone.utc)
        nxt = last_dt + timedelta(days=TOKEN_CLAIM_COOLDOWN_DAYS)
        if now < nxt:
            raise HTTPException(status_code=429, detail=f"Complimentary tokens already claimed. Next claim available {nxt.date().isoformat()}.")
    conn = get_connection()
    try:
        conn.execute("UPDATE users SET token_balance = token_balance + ?, last_token_claim_at = ? WHERE id = ?",
                     (TOKEN_CLAIM_AMOUNT, now.isoformat(), user["id"]))
        conn.commit()
        updated = conn.execute("SELECT * FROM users WHERE id = ?", (user["id"],)).fetchone()
    finally:
        conn.close()
    return {"status": "ok", "claimed": TOKEN_CLAIM_AMOUNT,
            "token_balance": int(updated["token_balance"]),
            "next_claim_at": (now + timedelta(days=TOKEN_CLAIM_COOLDOWN_DAYS)).isoformat()}


# ---------- prediction (token required, usage counted unless use_token) ----------

@app.post("/predict")
def predict_url(request: Request, body: URLRequest):
    _rate_limit(request, "predict")
    user = _get_user_from_token(request)
    if body.use_token and int(user.get("token_balance") or 0) < 1:
        raise HTTPException(status_code=400, detail="No tokens left. Claim complimentary tokens on the Tokens page.")
    is_early = bool(user["is_early_bird"])
    limit = monthly_limit(user["plan"], is_early)
    used = _usage_count(int(user["id"]))
    # Token check: skip the monthly-limit gate entirely. A login
    # token is still required (checked above); only the *monthly*
    # limit is bypassed, and the check is not counted below.
    if not body.use_token and used >= limit:
        raise HTTPException(
            status_code=429,
            detail=(
                f"Monthly limit reached for your plan — upgrade to continue. "
                f"You have used {used}/{limit} checks this month "
                f"(plan: {user['plan']}{' — Early Bird double limit' if is_early else ''}). "
                f"Usage resets on {next_reset_date()}. "
                f"Tick 'Pay with 1 token' on the Scan page to use a Token instead."
            ),
        )
    if detector is None:
        raise HTTPException(
            status_code=503,
            detail=(
                "Model not loaded. Run `python train_model.py` first "
                f"to create {MODEL_FILE}."
                + (f" Load error: {load_error}" if load_error else "")
            ),
        )
    url = str(body.url)
    source = body.source if body.source in SCAN_SOURCES else "website"
    try:
        result = detector.predict(url)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    # Count the check only after a successful prediction — and
    # NOT at all for a token check (paid with a Token instead).
    token_balance = int(user.get("token_balance") or 0)
    if body.use_token:
        used_after = used
        conn = get_connection()
        try:
            cur = conn.execute("UPDATE users SET token_balance = token_balance - 1 WHERE id = ? AND token_balance >= 1", (int(user["id"]),))
            if cur.rowcount == 0:
                conn.rollback()
                raise HTTPException(status_code=400, detail="No tokens left. Claim complimentary tokens on the Tokens page.")
            conn.commit()
            token_balance -= 1
        finally:
            conn.close()
    else:
        conn = get_connection()
        try:
            conn.execute(
                "INSERT INTO usage (user_id, month, count) VALUES (?, ?, 1)"
                " ON CONFLICT(user_id, month) DO UPDATE SET count = count + 1",
                (int(user["id"]), current_month()),
            )
            conn.commit()
            used_after = used + 1
        finally:
            conn.close()
    _log_scan(int(user["id"]), url, result, source)
    result["paid_with_token"] = bool(body.use_token)
    result["token_balance"] = token_balance
    result["usage"] = {
        "plan": user["plan"],
        "is_early_bird": is_early,
        "used": used_after,
        "limit": limit,
        "remaining": max(0, limit - used_after),
        "month": current_month(),
        "resets_on": next_reset_date(),
        "token_balance": token_balance,
    }
    return result


# ---------- domain information (token required, NOT counted) ----------

@app.post("/domain-info")
def domain_info(request: Request, body: DomainInfoRequest):
    """Public facts about the URL's domain (age, registrar, IP, SSL).

    Same Bearer auth as /predict, but this lookup does NOT count
    toward monthly usage and does not spend tokens. Lookup failures
    return partial data with nulls, never a 500.
    """
    _rate_limit(request, "domain_info")
    _get_user_from_token(request)
    try:
        return get_domain_info(body.url)
    except Exception:
        return {
            "domain": None, "hostname": None, "is_ip_address": False,
            "registered_at": None, "domain_age_days": None,
            "domain_age_years": None, "domain_expires_at": None,
            "registrar": None, "country": None, "nameservers": [],
            "ip_addresses": [], "has_public_ip": False,
            "ssl": {"has_ssl": None, "valid": None, "issuer": None,
                    "expires_at": None, "days_left": None},
            "signals": [], "note": "Domain information unavailable.",
        }


# ---------- admin overview (Bearer + ADMIN_EMAILS) ----------

@app.get("/admin/overview")
def admin_overview(request: Request):
    """Who signed up, who logged in, who scanned what (domain only).

    Admin-only: Bearer login whose email is in ADMIN_EMAILS.
    Returns no password hashes, recovery hashes or session tokens.
    """
    _rate_limit(request, "admin")
    _require_admin(request)
    month = current_month()
    conn = get_connection()
    try:
        totals = {
            "users": int(conn.execute("SELECT COUNT(*) AS n FROM users").fetchone()["n"]),
            "scans_this_month": int(conn.execute(
                "SELECT COUNT(*) AS n FROM scan_logs WHERE substr(created_at, 1, 7) = ?",
                (month,)).fetchone()["n"]),
            "scans_total": int(conn.execute(
                "SELECT COUNT(*) AS n FROM scan_logs").fetchone()["n"]),
        }
        user_rows = conn.execute(
            """
            SELECT u.id, u.email, u.plan, u.token_balance, u.is_early_bird,
                   u.created_at, u.last_login_at,
                   (SELECT COUNT(*) FROM scan_logs slm
                     WHERE slm.user_id = u.id
                       AND substr(slm.created_at, 1, 7) = ?)
                       AS scans_this_month,
                   (SELECT COUNT(*) FROM scan_logs sl WHERE sl.user_id = u.id)
                       AS scans_total
            FROM users u
            ORDER BY u.id ASC
            """, (month,)).fetchall()
        activity_rows = conn.execute(
            """
            SELECT u.email, sl.domain, sl.verdict, sl.score, sl.source,
                   sl.created_at
            FROM scan_logs sl JOIN users u ON u.id = sl.user_id
            ORDER BY sl.id DESC LIMIT 100
            """).fetchall()
    finally:
        conn.close()
    return {
        "status": "ok",
        "month": month,
        "totals": totals,
        "users": [
            {
                "id": r["id"], "email": r["email"], "plan": r["plan"],
                "token_balance": int(r["token_balance"] or 0),
                "is_early_bird": bool(r["is_early_bird"]),
                "created_at": r["created_at"],
                "last_login_at": r["last_login_at"],
                "scans_this_month": int(r["scans_this_month"] or 0),
                "scans_total": int(r["scans_total"] or 0),
            } for r in user_rows
        ],
        "recent_activity": [
            {
                "email": r["email"], "domain": r["domain"],
                "verdict": r["verdict"], "score": float(r["score"]),
                "source": r["source"], "created_at": r["created_at"],
            } for r in activity_rows
        ],
    }
