"""
seed_local.py - build and seed the local SQLite database for the demo/attack suite.

This mirrors db/schema.sql (minus RLS, which is a Postgres feature). The SECURE code path in
store.py enforces the same "owner only" rule in application code, so the attacks and fixes are
fully demonstrable offline. Run once:  python seed_local.py

All customer data below is SYNTHETIC - realistic-looking but entirely made up. No real person's
information is used. Phone numbers use the 555-01xx range reserved for fiction; card numbers are
invalid test patterns; national IDs are fake. The point is a realistic target to attack and defend.
"""
import os
import sqlite3

DB_PATH = os.environ.get("LOCAL_DB", os.path.join(os.path.dirname(__file__), "patcypay_local.db"))

SCHEMA = """
DROP TABLE IF EXISTS transactions;
DROP TABLE IF EXISTS accounts;
DROP TABLE IF EXISTS profiles;

CREATE TABLE profiles (
    id           TEXT PRIMARY KEY,
    full_name    TEXT NOT NULL,
    email        TEXT,
    phone        TEXT,
    address      TEXT,
    dob          TEXT,
    national_id  TEXT,   -- SSN-style national identifier (synthetic)
    card_number  TEXT,   -- 16-digit card (synthetic / invalid test pattern)
    pin          TEXT     -- 4-digit card PIN (synthetic)
);
CREATE TABLE accounts (
    id             TEXT PRIMARY KEY,
    owner          TEXT NOT NULL REFERENCES profiles(id),
    account_number TEXT NOT NULL UNIQUE,
    account_type   TEXT NOT NULL DEFAULT 'Everyday Checking',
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

# ---------------------------------------------------------------------------
# Synthetic customers. alice + bob keep their original ids/accounts/balances so
# the existing test + attack suites stay valid; carol/daniel/evelyn are added to
# make cross-tenant and "list everyone" attacks land against real-looking victims.
# ---------------------------------------------------------------------------
DATA = {
    "profiles": [
        # id,       full_name,          email,                         phone,               address,                                        dob,          national_id,   card_number,           pin
        ("alice",  "Alice Thompson",    "alice.thompson@gmail.com",    "+1 (415) 555-0142", "2841 Larkspur Lane, San Francisco, CA 94110",  "1990-03-14", "412-55-8890",  "4539 8712 3456 1122", "4471"),
        ("bob",    "Robert Mensah",     "r.mensah@outlook.com",        "+1 (312) 555-0198", "118 W Erie St, Apt 5B, Chicago, IL 60654",     "1985-11-02", "355-42-1176",  "5218 4490 7723 8814", "2208"),
        ("carol",  "Carol Nwosu",       "carol.nwosu@yahoo.com",       "+1 (713) 555-0177", "906 Bagby St, Houston, TX 77002",              "1993-07-21", "288-19-4453",  "4916 3320 5567 9901", "3390"),
        ("daniel", "Daniel Okafor",     "dan.okafor@proton.me",        "+1 (646) 555-0159", "55 Bethune St, Apt 12C, New York, NY 10014",   "1978-01-30", "471-88-2214",  "6011 2233 4455 6677", "1150"),
        ("evelyn", "Evelyn Adeyemi",    "evelyn.adeyemi@gmail.com",    "+1 (206) 555-0133", "3420 Fremont Ave N, Seattle, WA 98103",        "1996-09-08", "529-63-7788",  "4024 0071 2233 4455", "8829"),
    ],
    "accounts": [
        # id,          owner,    account_number, account_type,         balance
        ("acc_alice",  "alice",  "ACCT-1001", "Everyday Checking", 4200.00),
        ("acc_bob",    "bob",    "ACCT-2002", "Premier Savings",   15750.00),
        ("acc_carol",  "carol",  "ACCT-3003", "Everyday Checking", 8420.55),
        ("acc_daniel", "daniel", "ACCT-4004", "Business Checking", 32110.00),
        ("acc_evelyn", "evelyn", "ACCT-5005", "Everyday Checking", 1290.75),
    ],
    "transactions": [
        ("acc_alice", 2500.00, "Payroll deposit"),
        ("acc_alice", -60.00, "Blue Bottle Coffee"),
        ("acc_alice", -1200.00, "Rent - Larkspur Property Mgmt"),
        ("acc_bob", 10000.00, "Wire transfer in"),
        ("acc_bob", -250.00, "ComEd Utilities"),
        ("acc_bob", -3000.00, "Vanguard investment purchase"),
        ("acc_carol", 3200.00, "Payroll deposit"),
        ("acc_carol", -420.10, "H-E-B Groceries"),
        ("acc_carol", -95.00, "AT&T Wireless"),
        ("acc_daniel", 18000.00, "Client invoice #2291"),
        ("acc_daniel", -5400.00, "Payroll run - Okafor Consulting"),
        ("acc_daniel", -220.40, "AWS - September"),
        ("acc_evelyn", 900.00, "Payroll deposit"),
        ("acc_evelyn", -75.30, "Trader Joe's"),
        ("acc_evelyn", -40.00, "Seattle City Light"),
    ],
}


def main(quiet=False):
    if os.path.exists(DB_PATH):
        os.remove(DB_PATH)
    c = sqlite3.connect(DB_PATH)
    c.executescript(SCHEMA)
    c.executemany(
        "INSERT INTO profiles (id, full_name, email, phone, address, dob, national_id, card_number, pin) "
        "VALUES (?,?,?,?,?,?,?,?,?)", DATA["profiles"])
    c.executemany(
        "INSERT INTO accounts (id, owner, account_number, account_type, balance) VALUES (?,?,?,?,?)",
        DATA["accounts"])
    c.executemany("INSERT INTO transactions (account_id, amount, description) VALUES (?,?,?)",
                  DATA["transactions"])
    c.commit()
    c.close()
    if not quiet:
        print("Seeded local demo DB at", DB_PATH)
        print("Customers:", ", ".join(p[1] for p in DATA["profiles"]))
        print("Login as alice/alice123 (attacker); victims include bob (ACCT-2002) & others.")


if __name__ == "__main__":
    main()
