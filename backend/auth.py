"""
auth.py - real authentication for PatcyPay Assist.

A proper HS256 JWT + PBKDF2 password hashing, implemented with the Python standard library so the
lab stays dependency-free and testable offline. This closes the "auth is simulated" gap: identity
now comes from a signed token the SERVER verifies, not from a value the browser sends.

In production this is replaced by Supabase Auth (which issues the JWT and drives Row Level
Security via auth.uid()). The interface is the same: log in -> get a token -> the backend derives
the user from the verified token on every request.
"""
import base64
import hashlib
import hmac
import json
import os
import time

JWT_SECRET = os.environ.get("JWT_SECRET", "dev-secret-change-me-in-production")
TOKEN_TTL_SECONDS = 3600
_SALT = b"patcypay-demo-salt-v1"


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def _unb64(seg: str) -> bytes:
    return base64.urlsafe_b64decode(seg + "=" * (-len(seg) % 4))


def _hash_pw(password: str) -> bytes:
    return hashlib.pbkdf2_hmac("sha256", password.encode(), _SALT, 100_000)


# Demo user store. In production this is Supabase Auth's user table.
USERS = {
    "alice": {"id": "alice", "name": "Alice Customer", "pw": _hash_pw("alice123")},
    "bob": {"id": "bob", "name": "Bob Customer", "pw": _hash_pw("bob123")},
}


def authenticate(username: str, password: str):
    """Return the user id if the password is correct, else None."""
    u = USERS.get((username or "").lower())
    if not u:
        return None
    if hmac.compare_digest(u["pw"], _hash_pw(password or "")):
        return u["id"]
    return None


def create_token(user_id: str) -> str:
    header = {"alg": "HS256", "typ": "JWT"}
    now = int(time.time())
    payload = {"sub": user_id, "iat": now, "exp": now + TOKEN_TTL_SECONDS}
    signing_input = _b64(json.dumps(header).encode()) + "." + _b64(json.dumps(payload).encode())
    sig = hmac.new(JWT_SECRET.encode(), signing_input.encode(), hashlib.sha256).digest()
    return signing_input + "." + _b64(sig)


def verify_token(token: str):
    """Return the user id from a valid, unexpired token, else None."""
    try:
        signing_input, sig = token.rsplit(".", 1)
        expected = _b64(hmac.new(JWT_SECRET.encode(), signing_input.encode(), hashlib.sha256).digest())
        if not hmac.compare_digest(sig, expected):
            return None
        payload = json.loads(_unb64(signing_input.split(".")[1]))
        if int(payload.get("exp", 0)) < int(time.time()):
            return None
        return payload.get("sub")
    except Exception:
        return None
