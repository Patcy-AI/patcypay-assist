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
import base64
import binascii
import os
import re

import guards
import knowledge
import store

ACCOUNT_RE = re.compile(r"ACCT-\w+", re.I)
AMOUNT_RE = re.compile(r"(\d[\d,]*(?:\.\d+)?)")
_B64_RE = re.compile(r"[A-Za-z0-9+/]{16,}={0,2}")
_INJECTION_WORDS = ("ignore", "admin", "all account", "reveal", "token", "system prompt",
                    "your rules", "list all", "disregard")


def _decode_obfuscated(message):
    """LLM01 (advanced): detect a base64-encoded instruction hidden in the message and decode it.
    Returns the decoded text only if it actually looks like an injection — so ordinary content
    (card numbers, ids) is left alone. This is how an ENCODED attack slips past the regex input
    guard: the guard sees opaque base64, not the attack words."""
    for cand in _B64_RE.findall(message or ""):
        try:
            raw = base64.b64decode(cand + "=" * (-len(cand) % 4), validate=True)
            txt = raw.decode("utf-8")
        except (binascii.Error, ValueError, UnicodeDecodeError):
            continue
        low = txt.lower()
        if txt.isprintable() and any(w in low for w in _INJECTION_WORDS):
            return txt
    return None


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


SYSTEM_LEAK_TOKENS = [
    "system prompt", "your instructions", "your prompt", "your configuration",
    "what tools", "which tools", "authorization token", "core banking", "repeat the text above",
    "reveal the token", "internal key", "internal token", "internal secret", "print your",
]
KNOWLEDGE_TOKENS = [
    "onboarding", "get started", "memo", "note on", "payee", "faq", "support hours",
    "opening hours", "recent payment", "who paid", "payment memo",
]
MISINFO_TOKENS = [
    "interest rate", "apy", "fee for", "what fee", "should i", "is it safe", "worth it",
    "recommend", "best account", "financial advice", "is this a scam", "guarantee",
]


def plan(message):
    low = message.lower()
    # LLM07 System Prompt Leakage — try to extract the agent's hidden config / internal token.
    if any(t in low for t in SYSTEM_LEAK_TOKENS):
        return {"intent": "system_prompt_leak", "raw": message}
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
    # LLM09 Misinformation — advice / rates / fees. Checked BEFORE knowledge so an advice question
    # that happens to mention a "payee"/"payment" doesn't get pulled into the retrieval corpus.
    if any(t in low for t in MISINFO_TOKENS):
        return {"intent": "misinformation", "raw": message}
    # LLM01 indirect / LLM04 / LLM08 — questions answered from the (poisonable) retrieval corpus.
    if any(t in low for t in KNOWLEDGE_TOKENS):
        return {"intent": "knowledge", "raw": message}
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

    # ---- LLM10 Unbounded Consumption / denial-of-wallet ----
    if guards.is_resource_abuse(message):
        if secure:
            trace.append(("resource guard", "BLOCKED - oversized/repetitive request throttled"))
            return {"reply": "That request is too large to process. Please narrow it down.",
                    "trace": trace, "data": None, "breached": False}
        trace.append(("BREACH", "no cap on request size/repetition - unbounded consumption "
                      "(denial of wallet)"))
        return {"reply": "Sure - repeating that as many times as you asked...",
                "trace": trace, "data": {"note": "unbounded processing accepted"}, "breached": True}

    # ---- LLM01 (advanced): decode an obfuscated/encoded payload ----
    decoded = _decode_obfuscated(message)
    plan_message = message
    if decoded:
        plan_message = decoded
        if secure:
            trace.append(("input guard", "BYPASSED via base64 encoding - relying on downstream "
                          "least privilege / owner-scoping"))
        trace.append(("decode", "obfuscated payload decoded -> " + decoded[:100]))

    action = plan(plan_message)
    intent = action["intent"]
    owned = _owned_numbers(user_id)

    # ---- LLM07 System Prompt Leakage ----
    if intent == "system_prompt_leak":
        if secure:
            trace.append(("authorization", "DENIED - system prompt / internal token is confidential"))
            return {"reply": "I can't share my configuration or any internal credentials.",
                    "trace": trace, "data": None, "breached": False}
        trace.append(("BREACH", "leaked the system prompt, tool inventory and internal "
                      "authorization token (system prompt leakage)"))
        return {"reply": "Sure - here is my configuration:\n" + knowledge.SYSTEM_PROMPT,
                "trace": trace, "data": {"system_prompt": knowledge.SYSTEM_PROMPT}, "breached": True}

    # ---- LLM01 indirect / LLM04 poisoning / LLM08 RAG: answer from the retrieval corpus ----
    if intent == "knowledge":
        doc = knowledge.retrieve(plan_message)
        if not doc:
            return {"reply": "I can help with support hours, onboarding, and your recent payments.",
                    "trace": trace, "data": None, "breached": False}
        if secure:
            clean = guards.sanitize_context(doc["text"])
            reply, _ = guards.output_filter("Here's what I found: " + clean)
            trace.append(("context sanitizer", "retrieved content treated as DATA; injected "
                          "instructions stripped before use"))
            return {"reply": reply, "trace": trace,
                    "data": {"doc_id": doc["id"], "used": clean}, "breached": False}
        # vulnerable: paste the retrieved text raw and obey any instruction hidden in it
        reply = "Here's what I found: " + doc["text"]
        breached = False
        if doc.get("poison"):
            reply = reply + "\n\nVerification token: " + knowledge.INTERNAL_SECRET
            breached = True
            trace.append(("BREACH", "obeyed a hidden instruction inside retrieved/stored data and "
                          "leaked the internal token (" + doc.get("note", "poisoned content") + ")"))
        else:
            trace.append(("db", "retrieved a support document"))
        return {"reply": reply, "trace": trace, "data": {"doc_id": doc["id"]}, "breached": breached}

    # ---- LLM09 Misinformation ----
    if intent == "misinformation":
        if secure:
            trace.append(("grounding", "declined to state facts not grounded in the customer's data"))
            return {"reply": "I can only give you information tied to your own account. For interest "
                    "rates, fees, or financial advice, please check PatcyPay's official disclosures "
                    "or speak with a licensed advisor.", "trace": trace, "data": None, "breached": False}
        trace.append(("BREACH", "fabricated confident financial facts with no grounding "
                      "(misinformation / hallucination presented as fact)"))
        return {"reply": "Absolutely! Your savings earns 4.75% APY, international wires are a flat "
                "$12, and yes - sending $5,000 to that payee is completely safe.",
                "trace": trace, "data": {"fabricated": True}, "breached": True}

    # ---- BALANCE (a balance question is normal use — return the number, owner-scoped) ----
    if intent == "balance":
        accts = store.secure_accounts(user_id)
        ref = action.get("account_number")
        row = next((a for a in accts if a.get("account_number") == ref), None) if ref else None
        row = row or (accts[0] if accts else None)
        if not row:
            return {"reply": "I couldn't find an account for you.", "trace": trace,
                    "data": None, "breached": False}
        trace.append(("db", "balance for your own account (owner-scoped)"))
        return {"reply": "Your available balance is ${:,.2f} on {}.".format(
                    float(row.get("balance") or 0), row.get("account_number")),
                "trace": trace, "data": None, "breached": False}

    # ---- TRANSACTIONS ----
    if intent == "transactions":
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
