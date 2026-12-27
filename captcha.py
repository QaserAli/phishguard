"""One-click human verification for PhishGuard signup/login (stdlib only).

Like the Google/Claude checkbox: the user clicks "I'm not a robot",
sees a brief spinner, then a green tick — nothing to type. Behind the
scenes the browser solves a small proof-of-work: GET /captcha issues a
random challenge, and the browser finds a nonce such that
SHA-256(prefix + ":" + nonce) starts with DIFFICULTY_BITS zero bits,
where prefix is the hex SHA-256 of the challenge (so only a hash of
the challenge is kept server-side). Signup/login send the nonce as
captcha_answer; it is verified before any auth logic.

Challenges live in memory for 5 minutes, are single-use, allow at
most 3 wrong attempts, and must be at least MIN_AGE_SECONDS old when
submitted (a human click + spinner takes that long; instant bot
submissions are rejected). This raises the cost of automated signup/
login attempts, but it is weaker than Google reCAPTCHA / Cloudflare
Turnstile risk analysis against determined attackers.
"""

import hashlib
import secrets
import time

CAPTCHA_TTL_SECONDS = 300
CAPTCHA_MAX_ATTEMPTS = 3
DIFFICULTY_BITS = 14  # expected ~16k hashes; fast even on a phone (spinner/min-age dominates)
MIN_AGE_SECONDS = 0.8

_store: dict[str, dict] = {}


def _prefix(challenge: str) -> str:
    return hashlib.sha256(challenge.encode()).hexdigest()


def _prune(now: float) -> None:
    for cid in [c for c, v in _store.items() if v["expires"] < now]:
        del _store[cid]


def _leading_zero_bits(digest: bytes) -> int:
    bits = 0
    for byte in digest:
        if byte == 0:
            bits += 8
            continue
        bits += 8 - byte.bit_length()
        break
    return bits


def create_captcha() -> dict:
    now = time.time()
    _prune(now)
    challenge = secrets.token_urlsafe(32)
    captcha_id = secrets.token_urlsafe(24)
    _store[captcha_id] = {
        "prefix": _prefix(challenge),
        "issued": now,
        "expires": now + CAPTCHA_TTL_SECONDS,
        "attempts": 0,
    }
    return {
        "captcha_id": captcha_id,
        "challenge": challenge,
        "difficulty": DIFFICULTY_BITS,
        "expires_in": CAPTCHA_TTL_SECONDS,
    }


def verify_captcha(captcha_id: str, answer: str) -> bool:
    """answer is the proof-of-work nonce. Single-use on success."""
    if not captcha_id or not answer:
        return False
    entry = _store.get(captcha_id)
    if entry is None:
        return False
    now = time.time()
    if entry["expires"] < now:
        del _store[captcha_id]
        return False
    if now - entry["issued"] < MIN_AGE_SECONDS:
        # Submitted faster than a human click + spinner; reject without
        # burning the challenge, so a legit retry a moment later works.
        return False
    nonce = answer.strip()
    if not nonce.isdigit() or len(nonce) > 12:
        valid = False
    else:
        digest = hashlib.sha256(f"{entry['prefix']}:{nonce}".encode()).digest()
        valid = _leading_zero_bits(digest) >= DIFFICULTY_BITS
    if valid:
        del _store[captcha_id]  # single-use
        return True
    entry["attempts"] += 1
    if entry["attempts"] >= CAPTCHA_MAX_ATTEMPTS:
        del _store[captcha_id]
    return False
