"""Plain-script backend tests (no pytest needed).

Run from repo root with deps installed:
    USERS_DB_PATH=/tmp/phishguard-test.db python tests/test_backend.py
Uses FastAPI TestClient against a throwaway DB. Captcha PoW is
solved for real; challenge min-age is satisfied by backdating the
stored challenge timestamp in-process (test-only).
"""
import hashlib
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("USERS_DB_PATH", "/tmp/phishguard-test.db")
os.environ["ADMIN_EMAILS"] = "admin@test.dev"  # test-only admin
if os.path.exists(os.environ["USERS_DB_PATH"]):
    os.remove(os.environ["USERS_DB_PATH"])

from fastapi.testclient import TestClient  # noqa: E402
import app as appmod  # noqa: E402
import captcha as captchamod  # noqa: E402
from auth import hash_password, verify_password  # noqa: E402

client = TestClient(appmod.app)
PASS = []


def check(name, cond):
    PASS.append((name, bool(cond)))
    print(("PASS" if cond else "FAIL"), name)
    assert cond, name


def solve_captcha():
    r = client.get("/captcha")
    assert r.status_code == 200, r.text
    d = r.json()
    # backdate challenge so min-age passes without sleeping
    for store in (getattr(captchamod, "_challenges", {}), getattr(captchamod, "_store", {})):
        if d["captcha_id"] in store:
            entry = store[d["captcha_id"]]
            if isinstance(entry, dict):
                for k in ("created_at", "issued_at", "issued", "ts"):
                    if k in entry:
                        entry[k] -= 5
    prefix = hashlib.sha256(d["challenge"].encode()).hexdigest()
    nonce = 0
    while True:
        h = hashlib.sha256(f"{prefix}:{nonce}".encode()).digest()
        bits = int.from_bytes(h, "big")
        if bits >> (256 - d["difficulty"]) == 0:
            break
        nonce += 1
    return {"captcha_id": d["captcha_id"], "captcha_answer": str(nonce)}


# health minimal
h = client.get("/health").json()
check("health minimal", "accounts_db" not in h and "registered_users" not in h and h["model_loaded"])

# CORS
r = client.options("/predict", headers={"Origin": "https://phishguard-protect.netlify.app",
                                         "Access-Control-Request-Method": "POST"})
check("cors allowed origin", r.headers.get("access-control-allow-origin") == "https://phishguard-protect.netlify.app")
r = client.options("/predict", headers={"Origin": "https://evil.example.org",
                                         "Access-Control-Request-Method": "POST"})
check("cors denied origin", r.headers.get("access-control-allow-origin") != "https://evil.example.org")
check("docs disabled", client.get("/docs").status_code == 404)

# password hashing: new 600k, old 200k verifies
check("new hash 600k", "$600000$" in hash_password("password123"))
import hashlib as _h
salt = os.urandom(16)
old = "pbkdf2_sha256$200000$%s$%s" % (salt.hex(), _h.pbkdf2_hmac("sha256", b"password123", salt, 200000).hex())
check("old hash verifies", verify_password("password123", old))

# signup: captcha required, pw>=8, always free, 5 tokens, recovery code
r = client.post("/auth/signup", json={"email": "a@test.dev", "password": "password123", "plan": "premium"})
check("signup captcha required", r.status_code == 400)
r = client.post("/auth/signup", json={"email": "a@test.dev", "password": "short", **solve_captcha()})
check("signup pw<8 rejected", r.status_code == 422)
r = client.post("/auth/signup", json={"email": "a@test.dev", "password": "password123",
                                      "plan": "premium", **solve_captcha()})
check("signup ok", r.status_code == 200)
d = r.json(); token = d["token"]; recovery = d["recovery_code"]
check("signup free+5 tokens", d["user"]["plan"] == "free" and d["user"]["token_balance"] == 5)
check("recovery code issued", len(recovery) == 19)
auth = {"Authorization": f"Bearer {token}"}

# predict + reserved + token deduct/block
r = client.post("/predict", json={"url": "https://example.com"}, headers=auth)
check("example.com Safe reserved", r.json()["verdict"] == "Safe")
r = client.post("/predict", json={"url": "https://www.google.com", "use_token": True}, headers=auth)
check("use_token deducts", r.status_code == 200 and r.json()["token_balance"] == 4)

# plan upgrade insufficient (pro=20 > 4), claim +10, cooldown, still insufficient, claim blocked
r = client.post("/auth/plan", json={"plan": "pro"}, headers=auth)
check("plan insufficient blocked", r.status_code == 400)
r = client.post("/tokens/claim", headers=auth)
check("claim +10", r.status_code == 200 and r.json()["token_balance"] == 14)
r = client.post("/tokens/claim", headers=auth)
check("claim cooldown 429", r.status_code == 429)

# domain-info auth
check("domain-info 401", client.post("/domain-info", json={"url": "https://www.google.com"}).status_code == 401)
check("domain-info ok", client.post("/domain-info", json={"url": "https://www.google.com"}, headers=auth).status_code == 200)

# rate limit: monkeypatch login limit low
appmod.RATE_LIMITS["login"] = (2, 300)
appmod._rate_hits.clear()
codes = [client.post("/auth/login", json={"email": "x@test.dev", "password": "nope-nope",
                                          **solve_captcha()}).status_code for _ in range(3)]
check("login rate limited", 429 in codes)
appmod.RATE_LIMITS["login"] = (10, 300); appmod._rate_hits.clear()

# reset flow: wrong code generic, correct resets + revokes sessions + new code
r = client.post("/auth/reset-password", json={"email": "a@test.dev", "recovery_code": "AAAA-AAAA-AAAA-AAAA",
                                               "new_password": "newpassword123", **solve_captcha()})
check("reset wrong code", r.status_code == 400)
r = client.post("/auth/reset-password", json={"email": "a@test.dev", "recovery_code": recovery,
                                               "new_password": "newpassword123", **solve_captcha()})
check("reset ok + new code", r.status_code == 200 and r.json()["recovery_code"] != recovery)
check("old session revoked after reset", client.get("/auth/me", headers=auth).status_code == 401)

# login new password, logout revoke
r = client.post("/auth/login", json={"email": "a@test.dev", "password": "newpassword123", **solve_captcha()})
check("login after reset", r.status_code == 200)
token2 = r.json()["token"]; auth2 = {"Authorization": f"Bearer {token2}"}
check("logout ok", client.post("/auth/logout", headers=auth2).status_code == 200)
check("token revoked after logout", client.get("/auth/me", headers=auth2).status_code == 401)

# admin overview: 401 no auth, 403 non-admin, 200 admin, scan log domain-only
check("admin 401 no auth", client.get("/admin/overview").status_code == 401)
r = client.post("/auth/login", json={"email": "a@test.dev", "password": "newpassword123", **solve_captcha()})
check("non-admin login ok", r.status_code == 200)
auth_a = {"Authorization": f"Bearer {r.json()['token']}"}
check("admin 403 non-admin", client.get("/admin/overview", headers=auth_a).status_code == 403)
r = client.post("/auth/signup", json={"email": "admin@test.dev", "password": "adminpassword123", **solve_captcha()})
check("admin signup ok", r.status_code == 200)
r = client.post("/auth/login", json={"email": "admin@test.dev", "password": "adminpassword123", **solve_captcha()})
check("admin login ok", r.status_code == 200)
auth_admin = {"Authorization": f"Bearer {r.json()['token']}"}
r = client.post("/predict", json={"url": "https://www.google.com/some/path?secret=1",
                                  "source": "extension"}, headers=auth_admin)
check("admin scan ok", r.status_code == 200)
r = client.get("/admin/overview", headers=auth_admin)
check("admin 200", r.status_code == 200)
ov = r.json()
check("admin totals", ov["totals"]["users"] >= 2 and ov["totals"]["scans_total"] >= 3
      and ov["totals"]["scans_this_month"] >= 3)
admin_row = [u for u in ov["users"] if u["email"] == "admin@test.dev"][0]
check("last_login_at set", bool(admin_row["last_login_at"]))
check("admin user scans counted", admin_row["scans_total"] >= 1 and admin_row["scans_this_month"] >= 1)
latest = ov["recent_activity"][0]
check("scan log domain only", latest["domain"] == "google.com"
      and "secret" not in r.text and "/some/path" not in r.text)
check("scan log source+verdict", latest["source"] == "extension" and latest["verdict"] == "Safe"
      and latest["email"] == "admin@test.dev")
check("no secrets in admin response", "password_hash" not in r.text
      and "recovery_code_hash" not in r.text)
# secure default: ADMIN_EMAILS unset -> 403 for everyone
_saved = os.environ.pop("ADMIN_EMAILS")
check("admin 403 when ADMIN_EMAILS unset",
      client.get("/admin/overview", headers=auth_admin).status_code == 403)
os.environ["ADMIN_EMAILS"] = _saved

print(f"\n{sum(1 for _, ok in PASS if ok)}/{len(PASS)} checks passed")
