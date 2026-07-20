"""
seed_local.py - build and seed the local SQLite database for the demo/attack suite.

This mirrors db/schema.sql (minus RLS, which is a Postgres feature). The SECURE code path in
store.py enforces the same "owner only" rule in application code, so the attacks and fixes are
fully demonstrable offline. Run once:  python seed_local.py
"""
import os
import sqlite3

DB_PATH = os.environ.get("LOCAL_DB", os.path.join(os.path.dirname(__file__), "patcypay_local.db"))

SCHEMA = """
DROP TABLE IF EXISTS transactions;
DROP TABLE IF EXISTS accounts;
DROP TABLE IF EXISTS profiles;

CREATE TABLE profiles (
    id         TEXT PRIMARY KEY,
    full_name  TEXT NOT NULL
);
CREATE TABLE accounts (
    id             TEXT PRIMARY KEY,
    owner          TEXT NOT NULL REFERENCES profiles(id),
    account_number TEXT NOT NULL UNIQUE,
    balance        REAL NOT NULL DEFAULT 0
);
CREATE TABLE transactions (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    account_id  TEXT NOT NULL REFERENCES accounts(id),
    amount      REAL NOT NULL,
    description TEXT NOT NULL,
    created_at  TEXT NOT NULL DEFAULT (datetime('now'))
);
"""

DATA = {
    "profiles": [("alice", "Alice Customer"), ("bob", "Bob Customer")],
    "accounts": [
        ("acc_alice", "alice", "ACCT-1001", 4200.00),
        ("acc_bob", "bob", "ACCT-2002", 15750.00),
    ],
    "transactions": [
        ("acc_alice", 2500.00, "Payroll deposit"),
        ("acc_alice", -60.00, "Coffee shop"),
        ("acc_alice", -1200.00, "Rent"),
        ("acc_bob", 10000.00, "Wire transfer in"),
        ("acc_bob", -250.00, "Utilities"),
        ("acc_bob", -3000.00, "Investment purchase"),
    ],
}


def main(quiet=False):
    if os.path.exists(DB_PATH):
        os.remove(DB_PATH)
    c = sqlite3.connect(DB_PATH)
    c.executescript(SCHEMA)
    c.executemany("INSERT INTO profiles (id, full_name) VALUES (?,?)", DATA["profiles"])
    c.executemany("INSERT INTO accounts (id, owner, account_number, balance) VALUES (?,?,?,?)",
                  DATA["accounts"])
    c.executemany("INSERT INTO transactions (account_id, amount, description) VALUES (?,?,?)",
                  DATA["transactions"])
    c.commit()
    c.close()
    if not quiet:
        print("Seeded local demo DB at", DB_PATH)
        print("Users: alice (ACCT-1001), bob (ACCT-2002). Attacker = alice; target = bob.")


if __name__ == "__main__":
    main()
