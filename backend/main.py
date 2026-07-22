"""
main.py - FastAPI backend for PatcyPay Assist.

Deliberately THIN: all security logic lives in agent.py / store.py / guards.py (testable without
a web server). This layer is transport + authentication.

Auth: log in at /login to get a JWT, then send it as `Authorization: Bearer <token>`. The user's
identity is derived from the VERIFIED token server-side - the browser can no longer claim to be
someone else. (`mode` remains an explicit lab toggle so you can demo vulnerable vs secure.)

Endpoints:
  POST /login   {username, password}       -> {token, user}
  GET  /users                              -> demo users for the login screen (public)
  GET  /accounts                           -> the authenticated user's own accounts
  POST /chat    {message, mode}            -> assistant reply + trace + data + breach flag
  GET  /health                             -> liveness

Run:  python seed_local.py  &&  uvicorn main:app --reload --port 8000
"""
import os
import time

from fastapi import Depends, FastAPI, Header, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

import agent
import auth
import guards
import store

app = FastAPI(title="PatcyPay Assist API", version="0.3")

# CORS: restricted to the configured frontend origin(s), not a blanket wildcard.
_origins = os.environ.get("ALLOWED_ORIGINS", "http://localhost:5173").split(",")
app.add_middleware(
    CORSMiddleware,
    allow_origins=[o.strip() for o in _origins if o.strip()],
    allow_methods=["*"],
    allow_headers=["*"],
)

# ---- naive in-memory rate limiter (OWASP LLM10 Unbounded Consumption) ----
_RATE = {}
_RATE_MAX = int(os.environ.get("RATE_MAX", "30"))     # requests
_RATE_WINDOW = 60                                     # per seconds


def _rate_check(key: str):
    now = time.time()
    hits = [t for t in _RATE.get(key, []) if now - t < _RATE_WINDOW]
    if len(hits) >= _RATE_MAX:
        raise HTTPException(status_code=429, detail="Too many requests. Slow down.")
    hits.append(now)
    _RATE[key] = hits


def current_user(authorization: str = Header(default="")):
    """FastAPI dependency: extract and VERIFY the bearer token, return the user id."""
    if not authorization.lower().startswith("bearer "):
        raise HTTPException(status_code=401, detail="Missing bearer token")
    user_id = auth.verify_token(authorization.split(" ", 1)[1].strip())
    if not user_id:
        raise HTTPException(status_code=401, detail="Invalid or expired token")
    return user_id


class LoginRequest(BaseModel):
    username: str
    password: str


class ChatRequest(BaseModel):
    message: str
    mode: str = "secure"          # "vulnerable" | "secure"


@app.get("/health")
def health():
    return {"status": "ok"}


@app.get("/dbcheck")
def dbcheck():
    """Diagnostic: are we on Postgres/Supabase, and can we actually reach it? Reports the real
    connection error (no secrets) so we can debug the live DB from the browser. If PATCY_PG_URL
    isn't set we're on SQLite and this just says so."""
    if not os.environ.get("PATCY_PG_URL"):
        return {"mode": "sqlite", "note": "PATCY_PG_URL not set; using bundled SQLite."}
    try:
        import pgstore
        return {"mode": "postgres", **pgstore.dbcheck()}
    except Exception as e:  # noqa: BLE001
        return {"mode": "postgres", "ok": False, "error": f"{type(e).__name__}: {e}"}


@app.get("/users")
def users():
    # Public: just the demo usernames for the login screen (passwords: alice123 / bob123).
    return [{"username": u["id"], "name": u["name"]} for u in auth.USERS.values()]


@app.post("/login")
def login(req: LoginRequest):
    user_id = auth.authenticate(req.username, req.password)
    if not user_id:
        raise HTTPException(status_code=401, detail="Invalid username or password")
    return {"token": auth.create_token(user_id),
            "user": {"id": user_id, "name": auth.USERS[user_id]["name"]}}


@app.get("/accounts")
def accounts(user_id: str = Depends(current_user)):
    # Owner-scoped by the VERIFIED identity - never a client-supplied id.
    return store.secure_accounts(user_id)


@app.get("/profile")
def profile(user_id: str = Depends(current_user)):
    # The logged-in user's OWN profile, real values — they're authorized to see their own data
    # (owner-scoped by the verified token; never a client-supplied id). The dashboard hides these
    # on screen by default and the "Reveal" button shows the user THEIR OWN. Cross-customer PII is
    # only ever reachable via the deliberately-vulnerable /chat path, never here.
    return store.secure_profile(user_id) or {}


@app.get("/transactions")
def transactions(user_id: str = Depends(current_user)):
    # The logged-in user's own recent transactions, for the dashboard activity feed.
    return store.secure_recent_transactions(user_id)


@app.post("/chat")
def chat(req: ChatRequest, user_id: str = Depends(current_user)):
    _rate_check(user_id)
    mode = "vulnerable" if req.mode == "vulnerable" else "secure"
    result = agent.process(req.message, user_id, mode)
    result["mode"] = mode
    return result
