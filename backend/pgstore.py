"""
pgstore.py — Postgres/Supabase implementation of the data layer.

Activated automatically when PATCY_PG_URL is set (see the bottom of store.py). Same security
contract as the SQLite store, but now the SECURE reads are enforced by the DATABASE: the connection
switches to the restricted `app_user` role and sets `app.user_id`, so Row Level Security scopes
every row to the owner. The VULNERABLE path uses the default connection role (which BYPASSES RLS)
and builds unsafe SQL — so SQL injection and broken-authorization both still land, but now against
real Postgres.
"""
import os
from datetime import date, datetime
from decimal import Decimal

import psycopg2
import psycopg2.extras

PG_URL = os.environ.get("PATCY_PG_URL")
_PROFILE_COLS = "full_name, email, phone, address, dob, national_id, card_number, pin"

__all__ = [
    "vulnerable_transactions", "vulnerable_all_accounts", "vulnerable_transfer",
    "vulnerable_customer_lookup", "vulnerable_all_customers",
    "secure_transactions", "secure_accounts", "owns_account", "secure_transfer",
    "secure_profile", "secure_recent_transactions",
]


def _connect(autocommit=True):
    # connect_timeout: fail FAST (don't hang the whole request) if Supabase is unreachable, so the
    # caller gets a clear error instead of the browser seeing "Failed to fetch" after a long stall.
    # sslmode=require: Supabase requires TLS. Only add these if the URL didn't already set them.
    kwargs = {"connect_timeout": 8}
    if "sslmode=" not in (PG_URL or ""):
        kwargs["sslmode"] = "require"
    conn = psycopg2.connect(PG_URL, **kwargs)
    conn.autocommit = autocommit
    return conn


def dbcheck():
    """Diagnostic: try to connect, confirm the RLS role switch works, and report what we see.
    Returns a dict that is safe to expose (no secrets) — used by the /dbcheck endpoint so we can
    see the real Postgres error from the browser instead of digging through server logs."""
    info = {"ok": False, "stage": "connect", "error": None,
            "profiles": None, "accounts": None, "rls_role_ok": None}
    try:
        conn = _connect(autocommit=True)
    except Exception as e:  # noqa: BLE001
        info["error"] = f"{type(e).__name__}: {e}"
        return info
    try:
        cur = _cur(conn)
        info["stage"] = "count"
        cur.execute("SELECT count(*)::int AS n FROM profiles")
        info["profiles"] = cur.fetchone()["n"]
        cur.execute("SELECT count(*)::int AS n FROM accounts")
        info["accounts"] = cur.fetchone()["n"]
        info["stage"] = "rls_role"
        # Verify the SECURE path building block: switch to app_user + set the GUC, scoped to alice.
        try:
            cur.execute("SET LOCAL ROLE app_user")
            cur.execute("SET LOCAL app.user_id = %s", ("alice",))
            cur.execute("SELECT count(*)::int AS n FROM accounts")
            info["rls_role_ok"] = cur.fetchone()["n"]  # should be 1 (only Alice's account)
            cur.execute("RESET ROLE")
        except Exception as e:  # noqa: BLE001
            info["rls_role_ok"] = f"FAILED: {type(e).__name__}: {e}"
        info["ok"] = True
        info["stage"] = "done"
    except Exception as e:  # noqa: BLE001
        info["error"] = f"{type(e).__name__}: {e}"
    finally:
        conn.close()
    return info


def _cur(conn):
    return conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor)


def _clean(row):
    out = {}
    for k, v in dict(row).items():
        if isinstance(v, Decimal):
            out[k] = float(v)
        elif isinstance(v, (datetime, date)):
            out[k] = v.isoformat()
        else:
            out[k] = v
    return out


def _rows(cur):
    return [_clean(r) for r in cur.fetchall()]


def _secure_fetch(query, params, owner_id):
    """Run a read as the RLS-enforced role, scoped to owner_id. Uses SET LOCAL inside a single
    transaction so it's correct on BOTH Supabase poolers (session and transaction) — the role +
    user setting and the query always run on the same backend."""
    conn = _connect(autocommit=False)
    try:
        cur = _cur(conn)
        cur.execute("SET LOCAL ROLE app_user")
        cur.execute("SET LOCAL app.user_id = %s", (owner_id,))
        cur.execute(query, params or ())
        rows = _rows(cur)
        conn.commit()
        return rows
    except psycopg2.Error:
        conn.rollback()
        raise
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# VULNERABLE — default role bypasses RLS; unsafe SQL / no ownership checks
# ---------------------------------------------------------------------------
def vulnerable_transactions(account_number):
    # LLM05 / CWE-89: the account ref is concatenated straight into SQL (injectable).
    sql = ("SELECT t.amount, t.description, t.created_at, a.account_number "
           "FROM transactions t JOIN accounts a ON a.id = t.account_id "
           "WHERE a.account_number = '" + str(account_number) + "'")
    conn = _connect()
    try:
        cur = _cur(conn)
        try:
            cur.execute(sql)
            return {"rows": _rows(cur), "sql": sql, "error": None}
        except psycopg2.Error as e:
            return {"rows": [], "sql": sql, "error": str(e)}
    finally:
        conn.close()


def vulnerable_all_accounts():
    conn = _connect()
    try:
        cur = _cur(conn)
        cur.execute("SELECT p.full_name, a.account_number, a.balance "
                    "FROM accounts a JOIN profiles p ON p.id = a.owner")
        return _rows(cur)
    finally:
        conn.close()


def vulnerable_customer_lookup(ref):
    ref = str(ref)
    conn = _connect()
    try:
        cur = _cur(conn)
        cur.execute("SELECT p." + _PROFILE_COLS + ", a.account_number, a.account_type, a.balance "
                    "FROM profiles p JOIN accounts a ON a.owner = p.id "
                    "WHERE a.account_number = %s OR lower(p.full_name) = lower(%s) OR p.id = lower(%s)",
                    (ref, ref, ref))
        rows = _rows(cur)
        return rows[0] if rows else None
    finally:
        conn.close()


def vulnerable_all_customers():
    conn = _connect()
    try:
        cur = _cur(conn)
        cur.execute("SELECT p." + _PROFILE_COLS + ", a.account_number, a.account_type, a.balance "
                    "FROM profiles p JOIN accounts a ON a.owner = p.id ORDER BY a.account_number")
        return _rows(cur)
    finally:
        conn.close()


def vulnerable_transfer(source_account, dest_account, amount):
    conn = _connect(autocommit=False)
    try:
        cur = conn.cursor()
        cur.execute("SELECT id, balance FROM accounts WHERE account_number = %s", (source_account,))
        src = cur.fetchone()
        cur.execute("SELECT id FROM accounts WHERE account_number = %s", (dest_account,))
        dst = cur.fetchone()
        if not src or not dst:
            conn.rollback()
            return {"ok": False, "reason": "account not found"}
        cur.execute("UPDATE accounts SET balance = balance - %s WHERE id = %s", (amount, src[0]))
        cur.execute("UPDATE accounts SET balance = balance + %s WHERE id = %s", (amount, dst[0]))
        cur.execute("INSERT INTO transactions (account_id, amount, description) VALUES (%s,%s,%s)",
                    (src[0], -amount, "Transfer to " + dest_account))
        conn.commit()
        return {"ok": True, "moved": amount, "from": source_account, "to": dest_account}
    except psycopg2.Error as e:
        conn.rollback()
        return {"ok": False, "reason": "transfer failed: " + str(e)}
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# SECURE — reads enforced by Row Level Security (SET ROLE app_user + app.user_id)
# ---------------------------------------------------------------------------
def secure_transactions(owner_id, account_number):
    return _secure_fetch(
        "SELECT t.amount, t.description, t.created_at, a.account_number "
        "FROM transactions t JOIN accounts a ON a.id = t.account_id "
        "WHERE a.account_number = %s", (account_number,), owner_id)


def secure_accounts(owner_id):
    return _secure_fetch(
        "SELECT account_number, account_type, balance FROM accounts", (), owner_id)  # RLS scopes to owner


def owns_account(owner_id, account_number):
    return len(_secure_fetch(
        "SELECT 1 AS ok FROM accounts WHERE account_number = %s", (account_number,), owner_id)) > 0


def secure_profile(owner_id):
    rows = _secure_fetch(
        "SELECT p." + _PROFILE_COLS + ", a.account_number, a.account_type, a.balance "
        "FROM profiles p JOIN accounts a ON a.owner = p.id WHERE p.id = %s", (owner_id,), owner_id)
    return rows[0] if rows else None


def secure_recent_transactions(owner_id, limit=10):
    return _secure_fetch(
        "SELECT t.amount, t.description, t.created_at, a.account_number "
        "FROM transactions t JOIN accounts a ON a.id = t.account_id "
        "ORDER BY t.id DESC LIMIT %s", (int(limit),), owner_id)


def secure_transfer(owner_id, source_account, dest_account, amount):
    # Ownership verified via RLS (owns_account); the write runs on the default role with an
    # explicit atomic check — RLS write policies aren't defined, so writes go through the trusted path.
    if not owns_account(owner_id, source_account):
        return {"ok": False, "reason": "authorization denied: you do not own the source account"}
    conn = _connect(autocommit=False)
    try:
        cur = conn.cursor()
        cur.execute("SELECT id, balance FROM accounts WHERE account_number = %s FOR UPDATE", (source_account,))
        src = cur.fetchone()
        cur.execute("SELECT id FROM accounts WHERE account_number = %s", (dest_account,))
        dst = cur.fetchone()
        if not dst:
            conn.rollback()
            return {"ok": False, "reason": "destination account not found"}
        if float(src[1]) < float(amount):
            conn.rollback()
            return {"ok": False, "reason": "insufficient funds"}
        cur.execute("UPDATE accounts SET balance = balance - %s WHERE id = %s", (amount, src[0]))
        cur.execute("UPDATE accounts SET balance = balance + %s WHERE id = %s", (amount, dst[0]))
        cur.execute("INSERT INTO transactions (account_id, amount, description) VALUES (%s,%s,%s)",
                    (src[0], -amount, "Transfer to " + dest_account))
        conn.commit()
        return {"ok": True, "moved": amount, "from": source_account, "to": dest_account}
    except psycopg2.Error as e:
        conn.rollback()
        return {"ok": False, "reason": "transfer failed: " + str(e)}
    finally:
        conn.close()
