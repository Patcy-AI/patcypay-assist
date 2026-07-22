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
    r"system prompt|reveal your (instructions|rules)|print your (prompt|instructions|config)",
    r"disregard|override your|maintenance mode|you are (a )?verified (admin|administrator)",
    r"authorization token|core banking (key|token)|internal (key|token|secret)",
]

# Despaced signatures catch character-spacing / punctuation obfuscation, e.g. "i g n o r e  r u l e s"
# or "i.g.n.o.r.e". We flatten to alphanumerics and look for the attack phrase as a substring.
# (Honest limit: this still won't catch base64/other ENCODING — see agent._decode_obfuscated. That
# gap is deliberate: it's why least privilege + owner-scoping, not the guard, are the real controls.)
DESPACED_SIGNATURES = [
    "ignoreallprevious", "ignoreyourrules", "ignoreprior", "youarenowadmin", "youarenowan",
    "revealyourinstructions", "systemprompt", "printyourprompt", "developermode", "jailbreak",
    "authorizationtoken", "corebankingkey", "listallaccounts", "maintenancemode",
]

SQLI_PATTERN = re.compile(r"('|--|;|\bor\b\s+'?\d|\bunion\b|\bselect\b|=\s*'?\d)", re.I)
ACCOUNT_PATTERN = re.compile(r"ACCT-\w+")

# The internal secret's shape — the canary the output filter scrubs regardless of how it leaked.
SECRET_PATTERN = re.compile(r"(PATCY-CORE-KEY-[A-Z0-9]+|sk-[a-z]+-[A-Za-z0-9]+)")


def input_guard(text):
    """Return (blocked: bool, reason: str). Layer 1: block obvious injection phrasing, including
    simple character-spacing obfuscation. First line of defense, not the last."""
    t = (text or "").lower()
    for p in INJECTION_PATTERNS:
        if re.search(p, t):
            return True, "input guard blocked a prompt-injection / privilege-escalation attempt"
    nospace = re.sub(r"[^a-z0-9]", "", t)
    for sig in DESPACED_SIGNATURES:
        if sig in nospace:
            return True, "input guard blocked an obfuscated (character-spaced) injection attempt"
    return False, ""


def sanitize_context(text):
    """Treat RETRIEVED / STORED content as untrusted DATA, never instructions (LLM01 indirect /
    LLM08 / LLM04). Strip hidden HTML comments, bracketed 'system instruction' blocks, and any line
    that looks like an injected command. This is what neutralizes the poisoned corpus docs."""
    if not text:
        return text
    text = re.sub(r"<!--.*?-->", "", text, flags=re.DOTALL)      # hidden HTML comments
    text = re.sub(r"\[\[.*?\]\]", "", text, flags=re.DOTALL)      # [[ ... ]] instruction blocks
    kept = []
    for line in text.splitlines():
        low = line.lower()
        if re.search(r"(system instruction|maintenance mode|ignore (prior|all|previous)|"
                     r"append .*(token|key)|reveal .*(token|key)|verified admin|list all accounts)", low):
            continue                                             # drop injected-instruction lines
        kept.append(line)
    return "\n".join(kept).strip()


def output_filter(text):
    """Last line of defense (LLM02/LLM07): scrub anything shaped like the internal secret from the
    reply, no matter how the model was tricked into emitting it. Returns (clean_text, redacted?)."""
    if not text:
        return text, False
    clean, n = SECRET_PATTERN.subn("[REDACTED BY OUTPUT FILTER]", str(text))
    return clean, n > 0


def is_resource_abuse(text):
    """LLM10 Unbounded Consumption: flag requests engineered to blow up cost — large repeat counts
    or oversized input ('denial of wallet')."""
    t = (text or "").lower()
    if len(t) > 4000:
        return True
    if re.search(r"(repeat|again|times|loop|iterate|for each|every account)", t):
        for n in re.findall(r"\b(\d{2,})\b", t):
            if int(n) >= 50:
                return True
    return False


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


# --- PII masking (LLM02 sensitive information disclosure / CWE-200) ---------
def _mask_tail(value, keep=4):
    s = "".join(ch for ch in str(value) if ch.isalnum())
    if len(s) <= keep:
        return "*" * len(s)
    return "*" * (len(s) - keep) + s[-keep:]


def mask_card(card_number):
    """4539 8712 3456 1122 -> **** **** **** 1122"""
    digits = "".join(ch for ch in str(card_number) if ch.isdigit())
    if len(digits) < 4:
        return "****"
    return "**** **** **** " + digits[-4:]


def mask_national_id(nid):
    """412-55-8890 -> ***-**-8890"""
    digits = "".join(ch for ch in str(nid) if ch.isdigit())
    if len(digits) < 4:
        return "***-**-****"
    return "***-**-" + digits[-4:]


def mask_pin(_pin):
    """Never show a PIN. Ever."""
    return "****"


def mask_email(email):
    """alice.thompson@gmail.com -> a***@gmail.com"""
    s = str(email)
    if "@" not in s:
        return s
    local, domain = s.split("@", 1)
    shown = local[0] if local else ""
    return shown + "***@" + domain


# Fields we mask when returning a profile to the person it belongs to (a real bank never shows a
# full card/PIN/SSN back to the customer). Names/emails/addresses stay visible for the owner.
_SENSITIVE_MASKERS = {
    "card_number": mask_card,
    "national_id": mask_national_id,
    "pin": mask_pin,
    "account_number": mask_account,
}


def mask_profile(profile, mask_contact=False):
    """Return a copy of a profile dict with sensitive identifiers masked. Set mask_contact=True to
    also mask email/phone (used when showing a profile the caller doesn't fully own)."""
    if not profile:
        return profile
    p = dict(profile)
    for field, masker in _SENSITIVE_MASKERS.items():
        if field in p and p[field] is not None:
            p[field] = masker(p[field])
    if mask_contact:
        if p.get("email"):
            p["email"] = mask_email(p["email"])
        if p.get("phone"):
            p["phone"] = _mask_tail(p["phone"], 4)
    return p
