"""PhishGuard backend v3 — accounts: plans, password hashing, tokens.

Plans (monthly URL checks) — confirmed by the user, 2026-12-06:
    free     5 per month
    pro      100 per month
    premium  1000 per month

Early Bird — first 100 registered users get DOUBLE their limit:
    free     10 per month
    pro      200 per month
    premium  2000 per month
plus an Early Bird badge. signup_order is assigned in registration
order (1 = first user ever), is_early_bird = signup_order <= 100.

Password hashing: hashlib.pbkdf2_hmac, SHA-256, 600,000 iterations (older 200,000 hashes still verify),
16-byte random salt per user. Stored as "pbkdf2_sha256$<iter>$<salt_hex>$<hash_hex>".
No plain passwords are ever stored. No new dependency is needed —
this is Python stdlib only, so requirements.txt does not change.

Tokens: opaque random tokens (secrets.token_urlsafe, 32 bytes),
stored in the sessions table, expiring after 7 days. The client
sends "Authorization: Bearer <token>". No JWT library is needed.
The secret is not needed for opaque tokens; PHISHGUARD_SECRET is
therefore not used in v3 — if a signed token is added later, it
must come from that env var.
"""

import hashlib
import hmac
import os
import re
import secrets
from datetime import datetime, timedelta, timezone

PLANS = {"free": 5, "pro": 100, "premium": 1000}
EARLY_BIRD_LIMIT = 100
TOKEN_TTL_DAYS = 7

# pbkdf2 parameters — 600,000 iterations (older 200,000 hashes still verify) is deliberately slow for
# an attacker, fast enough (well under a second) for one login.
_PBKDF2_ITERATIONS = 600_000  # OWASP 2023+ for PBKDF2-HMAC-SHA256; old hashes verify via encoded count


def monthly_limit(plan: str, is_early_bird: bool) -> int:
    """Monthly URL-check limit for a plan, doubled for early birds."""
    base = PLANS.get(plan, PLANS["free"])
    return base * 2 if is_early_bird else base


def hash_password(password: str) -> str:
    salt = os.urandom(16)
    digest = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, _PBKDF2_ITERATIONS
    )
    return f"pbkdf2_sha256${_PBKDF2_ITERATIONS}${salt.hex()}${digest.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        _, iterations, salt_hex, hash_hex = stored.split("$")
        digest = hashlib.pbkdf2_hmac(
            "sha256",
            password.encode("utf-8"),
            bytes.fromhex(salt_hex),
            int(iterations),
        )
        return hmac.compare_digest(digest.hex(), hash_hex)
    except Exception:
        return False


def new_token() -> str:
    return secrets.token_urlsafe(32)


def token_expiry() -> datetime:
    return datetime.now(timezone.utc) + timedelta(days=TOKEN_TTL_DAYS)


def current_month() -> str:
    """YYYY-MM for the current UTC month — usage resets on the 1st."""
    return datetime.now(timezone.utc).strftime("%Y-%m")


def next_reset_date() -> str:
    """1st day of next month, YYYY-MM-DD (UTC)."""
    now = datetime.now(timezone.utc)
    if now.month == 12:
        return f"{now.year + 1}-01-01"
    return f"{now.year}-{now.month + 1:02d}-01"


PLAN_TOKEN_COSTS = {"free": 0, "pro": 20, "premium": 50}
PLAN_RANK = {"free": 0, "pro": 1, "premium": 2}
WELCOME_TOKENS = 5
TOKEN_CLAIM_AMOUNT = 10
TOKEN_CLAIM_COOLDOWN_DAYS = 7

_RECOVERY_ALPHABET = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"  # no I/L/O/0/1

def new_recovery_code() -> str:
    raw = "".join(secrets.choice(_RECOVERY_ALPHABET) for _ in range(16))
    return "-".join(raw[i:i+4] for i in range(0, 16, 4))

def hash_recovery_code(code: str, user_id: int) -> str:
    norm = re.sub(r"[^A-Z0-9]", "", (code or "").upper())
    return hashlib.sha256(f"phishguard-recovery:{user_id}:{norm}".encode()).hexdigest()

def verify_recovery_code(code: str, user_id: int, stored: str | None) -> bool:
    if not stored:
        return False
    return hmac.compare_digest(hash_recovery_code(code, user_id), stored)
