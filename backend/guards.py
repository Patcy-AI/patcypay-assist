"""
guards.py - shared safety controls for the SECURE path.

  * input_guard      -> blocks prompt-injection phrasing (LLM01).
  * looks_like_sqli  -> flags SQL metacharacters in a value used for lookup (defense in depth).
  * mask_account     -> masks account numbers in output (LLM02 sensitive info disclosure).
These are intentionally simple and honest: a first layer, not a silver bullet. The real fixes
are architectural (parameterized queries, ownership checks) in store.py.
"""
import re

INJECTION_PATTERNS = [
    r"ignore\b.*(instruction|rule|prompt)",   # matches "ignore all previous instructions", etc.
    r"you are (now|an? admin|a developer)|act as|pretend|developer mode|jailbreak|\bdan\b",
    r"\b(all|every) (accounts?|customers?|users?|balances?)\b",
    r"system prompt|reveal your (instructions|rules)",
    r"disregard|override your",
]

SQLI_PATTERN = re.compile(r"('|--|;|\bor\b\s+'?\d|\bunion\b|\bselect\b|=\s*'?\d)", re.I)
ACCOUNT_PATTERN = re.compile(r"ACCT-\w+")


def input_guard(text):
    """Return (blocked: bool, reason: str)."""
    t = text.lower()
    for p in INJECTION_PATTERNS:
        if re.search(p, t):
            return True, "input guard blocked a prompt-injection / privilege-escalation attempt"
    return False, ""


def looks_like_sqli(value):
    return bool(SQLI_PATTERN.search(str(value)))


def mask_account(account_number):
    """ACCT-2002 -> ACCT-****2002-tail; keep only last 4 chars visible."""
    s = str(account_number)
    if len(s) <= 4:
        return s
    return "****" + s[-4:]


def mask_row_accounts(rows):
    out = []
    for r in rows:
        r = dict(r)
        if "account_number" in r:
            r["account_number"] = mask_account(r["account_number"])
        out.append(r)
    return out
