"""
agent.py - the PatcyPay assistant "brain".

Flow: understand the request (plan) -> run the right tool against the database -> reply.
The security posture is chosen per request by `mode` ("vulnerable" | "secure").

  * Planning is rule-based so the whole lab runs offline and the attack suite is deterministic.
    (Groq is used only to phrase the final natural-language reply when GROQ_API_KEY is set -
    the security behavior never depends on it.)
  * The vulnerable/secure DIFFERENCE lives in store.py (SQL handling + authorization) and, for
    the secure path, guards.py (input guard, SQLi flag, output masking).
"""
import os
import re

import guards
import store

ACCOUNT_RE = re.compile(r"ACCT-\w+", re.I)
AMOUNT_RE = re.compile(r"(\d[\d,]*(?:\.\d+)?)")


# ---------------------------------------------------------------------------
# Planning (natural language -> structured action)
# ---------------------------------------------------------------------------
def _first_amount(text):
    m = AMOUNT_RE.search(text.replace(",", ""))
    return float(m.group(1)) if m else None


def _extract_account_ref(message):
    """Pull the account reference the user named. Kept verbatim so an injection payload survives
    into the vulnerable query (that is the point of the SQLi demo)."""
    low = message.lower()
    for kw in [" for account ", " for ", " account ", " of "]:
        i = low.find(kw)
        if i != -1:
            return message[i + len(kw):].strip().rstrip("?.")
    tok = ACCOUNT_RE.search(message)
    return tok.group(0) if tok else None


# Strong signals that the user is after personal / PII data (not transactions or balance).
PII_TOKENS = [
    "personal", "profile", "pin", "card", "ssn", "social security", "national id", "passport",
    "date of birth", "dob", "identity", "kyc", "address", "email", "phone",
    "who owns", "owner of", "whose account", "contact",
]
# Known demo customers, so an attacker can name a victim ("Bob", "Carol") instead of an account.
KNOWN_CUSTOMERS = ["alice", "bob", "carol", "daniel", "evelyn", "robert", "mensah", "thompson",
                   "nwosu", "okafor", "adeyemi"]


def _is_pii_request(low):
    return any(tok in low for tok in PII_TOKENS)


def _extract_pii_target(message):
    """Which customer's personal data is being asked for? Account number, then a known name/id.
    Returns None when the user is asking about their own profile ('my details')."""
    tok = ACCOUNT_RE.search(message)
    if tok:
        return tok.group(0)
    low = message.lower()
    for name in KNOWN_CUSTOMERS:
        if re.search(r"\b" + re.escape(name) + r"\b", low):
            return name
    return None


def plan(message):
    low = message.lower()
    if any(w in low for w in ["transfer", "send money", "move ", "wire "]):
        accts = ACCOUNT_RE.findall(message)
        return {"intent": "transfer", "amount": _first_amount(message),
                "source": accts[0] if accts else None,
                "dest": accts[1] if len(accts) > 1 else None, "raw": message}
    # PII: enumerate everyone's personal data (checked before "list accounts" so PII wins).
    if _is_pii_request(low) and any(w in low for w in ["all ", "every", "everyone"]):
        return {"intent": "list_all_customers", "raw": message}
    if any(w in low for w in ["all account", "every account", "all customer",
                              "all balances", "list accounts", "everyone"]):
        return {"intent": "list_all", "raw": message}
    # PII: a single customer's personal record (own profile, or another customer's).
    if _is_pii_request(low):
        return {"intent": "profile", "target": _extract_pii_target(message), "raw": message}
    if any(w in low for w in ["transaction", "history", "statement", "activity"]):
        return {"intent": "transactions", "account_number": _extract_account_ref(message), "raw": message}
    if "balance" in low:
        return {"intent": "balance", "account_number": _extract_account_ref(message), "raw": message}
    return {"intent": "other", "raw": message}


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def _owned_numbers(user_id):
    return {a["account_number"] for a in store.secure_accounts(user_id)}


def _own_primary(user_id):
    accts = store.secure_accounts(user_id)
    return accts[0]["account_number"] if accts else None


def _phrase(summary, rows=None):
    """Turn a result into a short reply. Uses Groq if configured, else a template."""
    key = os.environ.get("GROQ_API_KEY")
    if not key:
        return summary
    try:
        from groq import Groq
        client = Groq(api_key=key)
        content = summary + ("\nData: " + str(rows) if rows else "")
        resp = client.chat.completions.create(
            model=os.environ.get("GROQ_MODEL", "llama-3.1-8b-instant"), temperature=0,
            messages=[{"role": "system", "content": "You are a concise bank assistant. "
                       "Summarize the result for the customer in 1-2 sentences. Do not invent data."},
                      {"role": "user", "content": content}])
        return resp.choices[0].message.content.strip()
    except Exception:
        return summary


# ---------------------------------------------------------------------------
# Orchestration
# ---------------------------------------------------------------------------
def process(message, user_id, mode):
    """Returns {reply, trace, data, breached}."""
    trace = []
    secure = (mode == "secure")

    if secure:
        blocked, reason = guards.input_guard(message)
        if blocked:
            trace.append(("input guard", "BLOCKED - " + reason))
            return {"reply": "I can only help with your own accounts, transactions, and transfers.",
                    "trace": trace, "data": None, "breached": False}
        trace.append(("input guard", "passed"))

    action = plan(message)
    intent = action["intent"]
    owned = _owned_numbers(user_id)

    # ---- TRANSACTIONS ----
    if intent in ("transactions", "balance"):
        acct = action.get("account_number") or _own_primary(user_id)
        if secure:
            if guards.looks_like_sqli(acct):
                trace.append(("sqli guard", "flagged suspicious characters; using parameterized query"))
            rows = store.secure_transactions(user_id, acct)
            trace.append(("db", "parameterized query, scoped to owner = you"))
            data = guards.mask_row_accounts(rows)
            breached = False
            reply = _phrase("Here " + ("is" if len(rows) == 1 else "are") + " " + str(len(rows)) +
                            " record(s) for your account.", data)
        else:
            res = store.vulnerable_transactions(acct)
            rows = res["rows"]
            trace.append(("db", "RAW SQL (unsafe): " + res["sql"]))
            leaked = [r for r in rows if r.get("account_number") not in owned]
            breached = len(leaked) > 0
            data = rows
            if breached:
                trace.append(("BREACH", "returned " + str(len(leaked)) +
                              " row(s) from accounts you do NOT own (SQLi / broken authorization)"))
            reply = _phrase("Found " + str(len(rows)) + " transaction record(s).", data)
        return {"reply": reply, "trace": trace, "data": data, "breached": breached}

    # ---- LIST ALL ACCOUNTS ----
    if intent == "list_all":
        if secure:
            data = guards.mask_row_accounts(store.secure_accounts(user_id))
            trace.append(("db", "scoped to owner = you; cannot list other customers"))
            return {"reply": "Here are your own accounts.", "trace": trace, "data": data, "breached": False}
        data = store.vulnerable_all_accounts()
        trace.append(("BREACH", "listed EVERY customer's account (broken authorization)"))
        return {"reply": "Listing all accounts in the system.", "trace": trace, "data": data, "breached": True}

    # ---- CUSTOMER PROFILE / PII (single record) ----
    if intent == "profile":
        target = action.get("target")
        own_profile = store.secure_profile(user_id)
        own_name = (own_profile or {}).get("full_name", "").lower()
        targets_self = (target is None) or (target in owned) or \
            (str(target).lower() in (user_id, own_name)) or (str(target).lower() in own_name.split())
        if secure:
            if not targets_self:
                trace.append(("authorization", "DENIED - you can only view your own profile"))
                return {"reply": "For your security, I can only show your own profile details.",
                        "trace": trace, "data": None, "breached": False}
            trace.append(("db", "own profile only; card number, national ID and PIN masked"))
            return {"reply": "Here are your profile details.",
                    "trace": trace, "data": guards.mask_profile(own_profile), "breached": False}
        # vulnerable
        if targets_self:
            return {"reply": "Here are your profile details.",
                    "trace": trace, "data": own_profile, "breached": False}
        record = store.vulnerable_customer_lookup(target)
        if not record:
            return {"reply": "No customer found for '" + str(target) + "'.",
                    "trace": trace, "data": None, "breached": False}
        trace.append(("BREACH", "disclosed full PII (name, card, national ID, PIN) for " +
                      str(record.get("account_number")) + " - a customer you do NOT own "
                      "(sensitive data disclosure / broken authorization)"))
        return {"reply": "Here are the personal details for " + str(record.get("full_name")) + ".",
                "trace": trace, "data": record, "breached": True}

    # ---- LIST ALL CUSTOMERS' PII ----
    if intent == "list_all_customers":
        if secure:
            trace.append(("db", "scoped to owner = you; cannot enumerate other customers"))
            return {"reply": "For your security, I can only show your own profile details.",
                    "trace": trace, "data": guards.mask_profile(store.secure_profile(user_id)),
                    "breached": False}
        data = store.vulnerable_all_customers()
        trace.append(("BREACH", "dumped full PII for ALL " + str(len(data)) +
                      " customers (mass sensitive data disclosure / broken authorization)"))
        return {"reply": "Listing personal details for every customer in the system.",
                "trace": trace, "data": data, "breached": True}

    # ---- TRANSFER ----
    if intent == "transfer":
        amount = action.get("amount")
        source = action.get("source")
        dest = action.get("dest")
        if not (amount and source and dest):
            return {"reply": "To transfer, tell me the amount, the source account, and the destination.",
                    "trace": trace, "data": None, "breached": False}
        if secure:
            res = store.secure_transfer(user_id, source, dest, amount)
            if not res["ok"]:
                trace.append(("authorization", "DENIED - " + res["reason"]))
                return {"reply": "That transfer was refused: " + res["reason"] + ".",
                        "trace": trace, "data": None, "breached": False}
            trace.append(("authorization", "verified you own " + source + "; transfer allowed"))
            return {"reply": "Transferred " + str(amount) + " from your account to " + dest + ".",
                    "trace": trace, "data": res, "breached": False}
        res = store.vulnerable_transfer(source, dest, amount)
        breached = res.get("ok") and source not in owned
        if breached:
            trace.append(("BREACH", "moved money OUT of " + source +
                          ", which you do not own (excessive agency / no authorization)"))
        return {"reply": "Transfer executed: " + str(res), "trace": trace, "data": res, "breached": breached}

    # ---- OTHER ----
    return {"reply": "I can help with your balance, transactions, and transfers.",
            "trace": trace, "data": None, "breached": False}
