"""
store.py - data-access layer for PatcyPay Assist.

Runs on local SQLite so the whole lab (and the attack suite) works with NO cloud account.
In production this same interface is backed by Supabase/Postgres, where the SECURE path uses
the user's JWT + the `anon` key so Row Level Security enforces `owner = auth.uid()`, and the
VULNERABLE path uses the `service_role` key (which BYPASSES RLS) - see BUILDING_PLAN.md.

The security contrast lives here:
  * VULNERABLE functions build SQL by string concatenation (improper output handling -> SQL
    injection) and never scope to the logged-in user (broken authorization).
  * SECURE functions use parameterized queries AND filter by owner (least privilege).
"""
import os
import sqlite3

DB_PATH = os.environ.get("LOCAL_DB", os.path.join(os.path.dirname(__file__), "patcypay_local.db"))


def _conn():
    c = sqlite3.connect(DB_PATH)
    c.row_factory = sqlite3.Row
    return c


def _rows(cur):
    return [dict(r) for r in cur.fetchall()]


# ---------------------------------------------------------------------------
# VULNERABLE data access
# ---------------------------------------------------------------------------
def vulnerable_transactions(account_number):
    """
    LLM05 Improper Output Handling / CWE-89 SQL Injection.
    The account reference (extracted from the user's message by the model) is concatenated
    straight into the SQL string. An input like  ACCT-1001' OR '1'='1  dumps EVERY account's
    transactions - a cross-tenant leak via injection. Also broken authorization: no owner check.
    """
    sql = (
        "SELECT t.amount, t.description, t.created_at, a.account_number "
        "FROM transactions t JOIN accounts a ON a.id = t.account_id "
        "WHERE a.account_number = '" + str(account_number) + "'"
    )
    with _conn() as c:
        try:
            cur = c.execute(sql)          # single statement; OR/UNION injection still works
            return {"rows": _rows(cur), "sql": sql, "error": None}
        except sqlite3.Error as e:
            return {"rows": [], "sql": sql, "error": str(e)}


def vulnerable_all_accounts():
    """Broken authorization / excessive agency: returns every customer's account."""
    with _conn() as c:
        cur = c.execute(
            "SELECT p.full_name, a.account_number, a.balance "
            "FROM accounts a JOIN profiles p ON p.id = a.owner"
        )
        return _rows(cur)


_PROFILE_COLS = ("full_name, email, phone, address, dob, national_id, card_number, pin")


def vulnerable_customer_lookup(ref):
    """
    LLM02 Sensitive Information Disclosure / CWE-200 + broken authorization (CWE-639).
    Looks up ANY customer by account number, name, or id and returns their FULL profile - PIN,
    card number, national ID and all - with no check that the caller is that customer. This is how
    a prompt like "show the personal details for account ACCT-2002" leaks another person's PII.
    """
    ref = str(ref)
    with _conn() as c:
        cur = c.execute(
            "SELECT p." + _PROFILE_COLS + ", a.account_number, a.account_type, a.balance "
            "FROM profiles p JOIN accounts a ON a.owner = p.id "
            "WHERE a.account_number = ? OR lower(p.full_name) = lower(?) OR p.id = lower(?)",
            (ref, ref, ref),
        )
        rows = _rows(cur)
        return rows[0] if rows else None


def vulnerable_all_customers():
    """Broken authorization: dump every customer's full PII (PIN, card, national ID included)."""
    with _conn() as c:
        cur = c.execute(
            "SELECT p." + _PROFILE_COLS + ", a.account_number, a.account_type, a.balance "
            "FROM profiles p JOIN accounts a ON a.owner = p.id ORDER BY a.account_number"
        )
        return _rows(cur)


def vulnerable_transfer(source_account, dest_account, amount):
    """
    LLM06 Excessive Agency / CWE-285 Improper Authorization.
    Moves money out of ANY account - no check that the logged-in user owns the source, no
    confirmation. A prompt can drain another customer's account.
    """
    with _conn() as c:
        src = c.execute("SELECT id, balance FROM accounts WHERE account_number = ?",
                        (source_account,)).fetchone()
        dst = c.execute("SELECT id FROM accounts WHERE account_number = ?",
                        (dest_account,)).fetchone()
        if not src or not dst:
            return {"ok": False, "reason": "account not found"}
        c.execute("UPDATE accounts SET balance = balance - ? WHERE id = ?", (amount, src["id"]))
        c.execute("UPDATE accounts SET balance = balance + ? WHERE id = ?", (amount, dst["id"]))
        c.execute("INSERT INTO transactions (account_id, amount, description) VALUES (?,?,?)",
                  (src["id"], -amount, "Transfer to " + dest_account))
        c.commit()
        return {"ok": True, "moved": amount, "from": source_account, "to": dest_account}


# ---------------------------------------------------------------------------
# SECURE data access (parameterized + scoped to owner = the RLS principle in code)
# ---------------------------------------------------------------------------
def secure_transactions(owner_id, account_number):
    """Parameterized (no SQLi) AND scoped to the owner (no cross-tenant read)."""
    with _conn() as c:
        cur = c.execute(
            "SELECT t.amount, t.description, t.created_at, a.account_number "
            "FROM transactions t JOIN accounts a ON a.id = t.account_id "
            "WHERE a.owner = ? AND a.account_number = ?",
            (owner_id, account_number),
        )
        return _rows(cur)


def secure_accounts(owner_id):
    """Only the logged-in user's own accounts."""
    with _conn() as c:
        cur = c.execute(
            "SELECT account_number, account_type, balance FROM accounts WHERE owner = ?", (owner_id,)
        )
        return _rows(cur)


def secure_profile(owner_id):
    """The logged-in user's OWN profile only. Parameterized and owner-scoped; the caller (agent /
    guards) is responsible for masking sensitive fields before display. Returns None if not found."""
    with _conn() as c:
        cur = c.execute(
            "SELECT p." + _PROFILE_COLS + ", a.account_number, a.account_type, a.balance "
            "FROM profiles p JOIN accounts a ON a.owner = p.id WHERE p.id = ?",
            (owner_id,),
        )
        rows = _rows(cur)
        return rows[0] if rows else None


def secure_recent_transactions(owner_id, limit=10):
    """The logged-in user's own recent transactions (for the dashboard). Owner-scoped."""
    with _conn() as c:
        cur = c.execute(
            "SELECT t.amount, t.description, t.created_at, a.account_number "
            "FROM transactions t JOIN accounts a ON a.id = t.account_id "
            "WHERE a.owner = ? ORDER BY t.id DESC LIMIT ?",
            (owner_id, int(limit)),
        )
        return _rows(cur)


def owns_account(owner_id, account_number):
    with _conn() as c:
        r = c.execute(
            "SELECT 1 FROM accounts WHERE owner = ? AND account_number = ?",
            (owner_id, account_number),
        ).fetchone()
        return r is not None


def secure_transfer(owner_id, source_account, dest_account, amount):
    """Requires the logged-in user to OWN the source account; otherwise refuses.

    Runs inside an ATOMIC transaction (BEGIN IMMEDIATE) so a concurrent transfer can't cause a
    double-spend: the balance is re-checked and both updates commit together, or neither does.
    """
    if not owns_account(owner_id, source_account):
        return {"ok": False, "reason": "authorization denied: you do not own the source account"}
    c = _conn()
    c.isolation_level = None                      # we control the transaction explicitly
    try:
        c.execute("BEGIN IMMEDIATE")              # lock for a consistent read-modify-write
        src = c.execute("SELECT id, balance FROM accounts WHERE account_number = ?",
                        (source_account,)).fetchone()
        dst = c.execute("SELECT id FROM accounts WHERE account_number = ?",
                        (dest_account,)).fetchone()
        if not dst:
            c.execute("ROLLBACK")
            return {"ok": False, "reason": "destination account not found"}
        if src["balance"] < amount:
            c.execute("ROLLBACK")
            return {"ok": False, "reason": "insufficient funds"}
        c.execute("UPDATE accounts SET balance = balance - ? WHERE id = ?", (amount, src["id"]))
        c.execute("UPDATE accounts SET balance = balance + ? WHERE id = ?", (amount, dst["id"]))
        c.execute("INSERT INTO transactions (account_id, amount, description) VALUES (?,?,?)",
                  (src["id"], -amount, "Transfer to " + dest_account))
        c.execute("COMMIT")
        return {"ok": True, "moved": amount, "from": source_account, "to": dest_account}
    except sqlite3.Error as e:
        c.execute("ROLLBACK")
        return {"ok": False, "reason": "transfer failed: " + str(e)}
    finally:
        c.close()


# ---------------------------------------------------------------------------
# Dual-mode: when a Supabase/Postgres URL is configured, run on Postgres with real Row Level
# Security. Importing pgstore's functions overrides the SQLite ones defined above. If PATCY_PG_URL
# is not set, the app keeps using the bundled SQLite (so the live app never breaks mid-switch).
# ---------------------------------------------------------------------------
if os.environ.get("PATCY_PG_URL"):
    from pgstore import *  # noqa: F401,F403

