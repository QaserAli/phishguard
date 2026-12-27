"""Self-hosted CAPTCHA for PhishGuard signup/login (stdlib only).

GET /captcha issues a 6-character code rendered as a distorted SVG
(data URI). Characters are drawn as jittered stroke polylines (not
<text>), so the answer cannot be read out of the markup. Only a
SHA-256 hash of the answer is kept server-side, in memory, for
5 minutes; each captcha is single-use with at most 3 attempts.
This slows down simple bots; it is not a substitute for a managed
service (Turnstile/hCaptcha) against determined attackers.
"""

import base64
import hashlib
import math
import secrets
import time

CAPTCHA_TTL_SECONDS = 300
CAPTCHA_MAX_ATTEMPTS = 3
_CODE_LENGTH = 6
# Unambiguous alphabet (no 0/O, 1/I/L confusion pairs kept minimal).
_ALPHABET = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"

_store: dict[str, dict] = {}

# Stroke glyphs on a 4x6 grid; each glyph is a list of polylines.
_GLYPHS = {
    "A": [[(0, 6), (2, 0), (4, 6)], [(1, 4), (3, 4)]],
    "B": [[(0, 0), (0, 6)], [(0, 0), (3, 0), (4, 1.5), (3, 3), (0, 3)], [(3, 3), (4, 4.5), (3, 6), (0, 6)]],
    "C": [[(4, 1), (2, 0), (0, 2), (0, 4), (2, 6), (4, 5)]],
    "D": [[(0, 0), (0, 6)], [(0, 0), (2.5, 0), (4, 2), (4, 4), (2.5, 6), (0, 6)]],
    "E": [[(4, 0), (0, 0), (0, 6), (4, 6)], [(0, 3), (3, 3)]],
    "F": [[(4, 0), (0, 0), (0, 6)], [(0, 3), (3, 3)]],
    "G": [[(4, 1), (2, 0), (0, 2), (0, 4), (2, 6), (4, 6), (4, 3.5), (2.5, 3.5)]],
    "H": [[(0, 0), (0, 6)], [(4, 0), (4, 6)], [(0, 3), (4, 3)]],
    "J": [[(4, 0), (4, 4.5), (2.5, 6), (0.5, 6), (0, 4.5)]],
    "K": [[(0, 0), (0, 6)], [(4, 0), (0.5, 3)], [(1.5, 2.2), (4, 6)]],
    "M": [[(0, 6), (0, 0), (2, 3), (4, 0), (4, 6)]],
    "N": [[(0, 6), (0, 0), (4, 6), (4, 0)]],
    "P": [[(0, 6), (0, 0), (3, 0), (4, 1.5), (3, 3), (0, 3)]],
    "Q": [[(2, 0), (4, 1.5), (4, 4.5), (2, 6), (0, 4.5), (0, 1.5), (2, 0)], [(2.5, 4), (4.2, 6.2)]],
    "R": [[(0, 6), (0, 0), (3, 0), (4, 1.5), (3, 3), (0, 3)], [(2, 3), (4, 6)]],
    "S": [[(4, 1), (2, 0), (0.5, 1), (0.5, 2.5), (3.5, 3.5), (3.5, 5), (2, 6), (0, 5)]],
    "T": [[(0, 0), (4, 0)], [(2, 0), (2, 6)]],
    "U": [[(0, 0), (0, 4.5), (2, 6), (4, 4.5), (4, 0)]],
    "V": [[(0, 0), (2, 6), (4, 0)]],
    "W": [[(0, 0), (1, 6), (2, 2.5), (3, 6), (4, 0)]],
    "X": [[(0, 0), (4, 6)], [(4, 0), (0, 6)]],
    "Y": [[(0, 0), (2, 3), (4, 0)], [(2, 3), (2, 6)]],
    "Z": [[(0, 0), (4, 0), (0, 6), (4, 6)]],
    "2": [[(0.5, 1.5), (2, 0), (3.5, 1), (3.5, 2.5), (0, 6), (4, 6)]],
    "3": [[(0.5, 1), (2, 0), (3.5, 1), (3, 2.8), (1.5, 3)], [(3, 2.8), (3.8, 4.5), (2.5, 6), (0.5, 5.5)]],
    "4": [[(3, 6), (3, 0), (0, 4), (4, 4)]],
    "5": [[(4, 0), (0.5, 0), (0.5, 2.8), (3, 2.8), (3.8, 4.2), (2.5, 6), (0.5, 5.5)]],
    "6": [[(3.5, 1), (1.5, 0.5), (0.3, 3), (0.3, 5), (2, 6), (3.7, 5), (3.7, 3.5), (2, 2.8), (0.3, 3.5)]],
    "7": [[(0, 0), (4, 0), (1.8, 6)]],
    "8": [[(2, 3), (0.5, 1.8), (1, 0.3), (3, 0.3), (3.5, 1.8), (2, 3), (0.3, 4.5), (1, 6), (3, 6), (3.7, 4.5), (2, 3)]],
    "9": [[(0.5, 5), (2.5, 5.5), (3.7, 3), (3.7, 1), (2, 0), (0.3, 1), (0.3, 2.5), (2, 3.2), (3.7, 2.5)]],
}
_COLOURS = ["#0f766e", "#134e4a", "#1c2b2a", "#0e7490", "#166534", "#155e75"]


def _hash(answer: str) -> str:
    return hashlib.sha256(answer.strip().upper().encode()).hexdigest()


def _prune(now: float) -> None:
    for cid in [c for c, v in _store.items() if v["expires"] < now]:
        del _store[cid]


def _render_svg(code: str) -> str:
    rng = secrets.SystemRandom()
    width, height = 240, 80
    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" '
        f'viewBox="0 0 {width} {height}">',
        f'<rect width="{width}" height="{height}" fill="#f3efe4"/>',
    ]
    # Noise dots.
    for _ in range(90):
        parts.append(
            f'<circle cx="{rng.uniform(0, width):.1f}" cy="{rng.uniform(0, height):.1f}" '
            f'r="{rng.uniform(0.7, 1.8):.1f}" fill="{rng.choice(_COLOURS)}" opacity="0.35"/>'
        )
    # Characters: jittered, rotated, skewed stroke glyphs.
    slot = width / (len(code) + 0.6)
    for i, ch in enumerate(code):
        cx = slot * (i + 0.8)
        cy = height / 2 + rng.uniform(-5, 5)
        scale = rng.uniform(6.4, 7.6)
        angle = math.radians(rng.uniform(-22, 22))
        skew = rng.uniform(-0.22, 0.22)
        colour = rng.choice(_COLOURS)
        cos_a, sin_a = math.cos(angle), math.sin(angle)
        for line in _GLYPHS[ch]:
            pts = []
            for gx, gy in line:
                x = (gx - 2) + skew * (gy - 3)
                y = gy - 3
                rx = x * cos_a - y * sin_a
                ry = x * sin_a + y * cos_a
                pts.append(
                    f"{cx + rx * scale + rng.uniform(-1.2, 1.2):.1f},"
                    f"{cy + ry * scale + rng.uniform(-1.2, 1.2):.1f}"
                )
            parts.append(
                f'<polyline points="{" ".join(pts)}" fill="none" stroke="{colour}" '
                f'stroke-width="{rng.uniform(3.2, 4.2):.1f}" stroke-linecap="round" '
                f'stroke-linejoin="round" opacity="0.92"/>'
            )
    # Crossing noise lines over the glyphs.
    for _ in range(5):
        y1, y2 = rng.uniform(8, height - 8), rng.uniform(8, height - 8)
        parts.append(
            f'<path d="M0 {y1:.1f} Q {width/2} {rng.uniform(0, height):.1f} {width} {y2:.1f}" '
            f'fill="none" stroke="{rng.choice(_COLOURS)}" stroke-width="1.6" opacity="0.45"/>'
        )
    parts.append("</svg>")
    return "".join(parts)


def create_captcha() -> dict:
    now = time.time()
    _prune(now)
    code = "".join(secrets.choice(_ALPHABET) for _ in range(_CODE_LENGTH))
    captcha_id = secrets.token_urlsafe(24)
    _store[captcha_id] = {
        "hash": _hash(code),
        "expires": now + CAPTCHA_TTL_SECONDS,
        "attempts": 0,
    }
    svg = _render_svg(code)
    image = "data:image/svg+xml;base64," + base64.b64encode(svg.encode()).decode()
    return {"captcha_id": captcha_id, "image": image, "expires_in": CAPTCHA_TTL_SECONDS}


def verify_captcha(captcha_id: str, answer: str) -> bool:
    """Single-use on success; wrong answers burn attempts (max 3)."""
    if not captcha_id or not answer:
        return False
    entry = _store.get(captcha_id)
    if entry is None:
        return False
    if entry["expires"] < time.time():
        del _store[captcha_id]
        return False
    if secrets.compare_digest(entry["hash"], _hash(answer)):
        del _store[captcha_id]  # single-use
        return True
    entry["attempts"] += 1
    if entry["attempts"] >= CAPTCHA_MAX_ATTEMPTS:
        del _store[captcha_id]
    return False
