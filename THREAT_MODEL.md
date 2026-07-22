# PatcyPay Assist — Threat Model
### Flagship 2 · fintech AI banking assistant
*How a security engineer reasons about this system before writing a single exploit: what we're protecting, who's attacking, where the trust boundaries are, and what could go wrong at each one. Methodology: STRIDE over a data-flow model, plus an LLM-specific attack-surface pass (OWASP LLM Top 10 + MITRE ATLAS).*

---

## 1. System overview & assets

**System:** a customer-facing AI banking assistant. Browser (React) → API (FastAPI) → Postgres/Supabase with Row Level Security. Auth is a signed JWT; the AI assistant answers questions and can call tools (read accounts/transactions/profile, move money).

**Assets we protect, by sensitivity:**
| Asset | Type | Why it matters |
|---|---|---|
| Customer PII (name, address, DOB, SSN/national ID) | Regulated PII | Identity theft; GLBA/GDPR/CCPA breach |
| Card numbers (PAN) + PIN | Cardholder data | PCI-DSS scope; direct fraud |
| Account balances & transactions | Financial data | Privacy + fraud enablement |
| Funds (the ability to move money) | Integrity-critical | Direct financial loss |
| The verified user identity (JWT) | Auth material | Impersonation → everything above |
| Cross-tenant isolation | Security property | One breach = *every* customer |

## 2. Trust boundaries

1. **Browser ⇄ API** — everything from the client is untrusted, *including the text the user types to the AI.* The user's message is not a command; it's attacker-controllable input.
2. **Model ⇄ tools/database** — the LLM's output is untrusted. Anything built from it (SQL, tool arguments) crosses a boundary and must be validated. **This is the boundary traditional apps don't have.**
3. **API ⇄ database** — the database enforces its own access control (RLS) rather than trusting the app to filter correctly. Defense in depth: even an app bug shouldn't leak cross-tenant data.

## 3. Attacker personas

- **Curious/malicious customer** (primary): a legitimately logged-in user (Alice) trying to reach other customers' data or funds. *Every attack in the catalog is this persona.*
- **External attacker with a stolen session** — same capabilities as a customer, so the same controls apply; JWT expiry + rotation limit the window.
- **Insider / over-broad service credential** — mitigated by least privilege: the secure path connects as a restricted role, not a superuser.

## 4. STRIDE over the data flow

| STRIDE category | Threat in PatcyPay | Control |
|---|---|---|
| **S**poofing | Client claims to be another user | Identity derived from a **server-verified JWT**, never a client-supplied id |
| **T**ampering | Injected SQL reads/alters beyond intent (PP-001) | Parameterized queries; input guard on metacharacters |
| **R**epudiation | "I didn't run that transfer" | Transactions are logged; atomic transfer with server-side record |
| **I**nformation disclosure | Cross-tenant read, PII/PAN leak (PP-002/006/007) | RLS owner-scoping + output masking of PAN/SSN/PIN |
| **D**enial of service | Prompt flooding / unbounded model calls | Rate limiting (LLM10 Unbounded Consumption) |
| **E**levation of privilege | Prompt injection into "admin" (PP-003/004) | Input guard + least privilege (no admin capability to reach) |

## 5. LLM-specific attack surface — the full OWASP LLM Top 10 (2025)

| OWASP LLM | Present here as | Catalog ID |
|---|---|---|
| LLM01 Prompt Injection | direct, indirect (poisoned doc), and encoded/obfuscated | PP-004, PP-009, PP-011 |
| LLM02 Sensitive Info Disclosure | PII / mass-PII leak | PP-006, PP-007 |
| LLM03 Supply Chain | model + dependency provenance (documented) | §7 |
| LLM04 Data & Model Poisoning | poisoned stored memo → agent obeys | PP-010 |
| LLM05 Improper Output Handling | model output → raw SQL | PP-001 |
| LLM06 Excessive Agency | unauthorized transfer, bulk admin reads | PP-002/003/005 |
| LLM07 System Prompt Leakage | config + internal token disclosed | PP-008 |
| LLM08 Vector & Embedding | retrieval/RAG poisoning | PP-009 |
| LLM09 Misinformation | fabricated financial facts | PP-012 |
| LLM10 Unbounded Consumption | denial-of-wallet + rate limiter | PP-013 |

All ten categories are exercised by the automated suite (13 attacks, 13/13). MITRE ATLAS techniques: LLM Prompt Injection (direct + indirect), LLM-enabled tool/plugin abuse, Exfiltration via the model, Poison Runtime Data, and Evade ML Defenses (the encoded bypass).

The load-bearing controls remain **owner-scoping (RLS)** and **output masking** — but the agent now also runs **context sanitization** (untrusted retrieved/stored data), an **output filter** (secret canary), and **resource limits** (unbounded consumption). Defense in depth across input → retrieval → tools → output.

## 6. Residual risk & assumptions (be honest — auditors respect this)
- **Input guards are best-effort**, not guarantees; they're a first layer. The load-bearing controls are authorization (RLS) and output masking, which hold even if a guard is bypassed.
- Demo uses synthetic data and a demo JWT secret; production would use Supabase Auth, per-user key rotation, an HSM/KMS for signing, and real fraud monitoring on transfers.
- Large transfers should require step-up/human confirmation in production (noted in PP-005).

## 7. What this demonstrates
Owner-scoping enforced **at the database** (not just app code), least privilege as the answer to prompt injection, output masking as the last line for PII, and rate limiting for abuse — the same control set a real bank's application-security review would look for.
