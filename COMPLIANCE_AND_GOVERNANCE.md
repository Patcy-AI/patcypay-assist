# PatcyPay Assist — Compliance & AI Governance
### Flagship 2 · mapping a fintech AI assistant to the frameworks that actually govern it
*This is the layer that turns "I can hack an AI" into "I can build and assure one to a regulated bar." It maps the app's controls to financial-services compliance (PCI-DSS, GLBA, GDPR/CCPA, SOC 2) and to AI-specific governance (NIST AI RMF, EU AI Act, ISO/IEC 42001, OWASP LLM Top 10, MITRE ATLAS).*

> Scope note: PatcyPay is a research/portfolio build on synthetic data — it is not a certified system. This document shows the **control-to-requirement mapping** a real assessment would use, and the gap between the demo and production is stated honestly at the end.

---

## 1. Why a fintech AI assistant is high-stakes for compliance

The moment an app touches **cardholder data** (PAN, PIN), **non-public personal information** (SSN, financial records), or **money movement**, it enters the scope of financial-services regulation. Adding an **AI agent** on top adds a second regime — AI governance — because the agent is a new, non-deterministic decision-maker with access to that regulated data. You have to satisfy *both*.

## 2. Financial-services & privacy compliance

### PCI-DSS (cardholder data)
| Requirement | Control in the secure build |
|---|---|
| **3.3 / 3.4** — mask PAN; render it unreadable | Card numbers masked everywhere in the UI/output (`•••• •••• •••• 1122`); Reveal is an explicit, owner-only action |
| **6.2.4 / 6.5.1** — protect against injection | Parameterized queries + input guard (fixes PP-001) |
| **7.1 / 7.2** — least privilege, need-to-know, RBAC | Owner-scoping via RLS; no admin/bulk actions for normal users (fixes PP-002/003/007) |
| **8** — authenticate every user | Server-verified JWT; identity never client-supplied |
| **10** — log access to cardholder data | Transaction logging; (production: full audit trail) |

### GLBA (Gramm-Leach-Bliley — financial privacy)
- **Safeguards Rule:** access controls (RLS owner-scoping), encryption in transit (TLS), and a written risk assessment (this threat model) — the core of a GLBA safeguards program.
- **Privacy Rule:** NPI (SSN, account data) is disclosed only to the account owner; the vulnerable build's cross-tenant disclosure (PP-006/007) is exactly the GLBA violation the secure build prevents.

### GDPR / CCPA (PII)
- **Art. 5 (data minimisation) / Art. 32 (security of processing):** owner-scoping + masking enforce least-exposure of personal data.
- **Breach lens:** PP-007 (mass PII dump) is a reportable personal-data breach under GDPR Art. 33 / state breach-notification laws — framed this way, the fix is a legal control, not just a technical one.

### SOC 2 (Trust Services Criteria)
- **Security / Confidentiality:** the five controls (input guard, least privilege, authorization, parameterized queries, output masking) map to CC6 logical-access criteria.
- **Processing integrity:** atomic transfers with ownership checks (PP-005) map to CC7/PI.

## 3. AI-specific governance

### NIST AI Risk Management Framework (AI RMF 1.0)
| Function | How PatcyPay addresses it |
|---|---|
| **Govern** | This document + threat model = the risk-management and accountability layer |
| **Map** | Assets, trust boundaries, attacker personas identified (threat model §1–3) |
| **Measure** | Automated attack suite runs all 7 exploits on every push; CI fails on regression — continuous, quantified assurance |
| **Manage** | Secure build ships the fixes; residual risks documented (§5 below) |

### EU AI Act (risk classification)
- A banking assistant that influences access to financial services trends toward **high-risk** obligations: risk management, data governance, logging/traceability, human oversight, and robustness. The secure build's logging, owner-scoping, and (recommended) step-up confirmation on transfers map to these. *Classification would be confirmed with counsel in production.*

### ISO/IEC 42001 (AI Management System)
- Establishes the *process* wrapper: an AI risk assessment (this doc), documented controls, and continuous evaluation (the attack suite as the evaluation mechanism).

### OWASP LLM Top 10 & MITRE ATLAS
- Every attack is tagged to an LLM Top 10 entry and an ATLAS technique in `ATTACK_CATALOG.md` — the AI-native equivalent of a CWE mapping.

## 4. AI governance artifacts

**Model/System card (summary):**
- *Purpose:* answer a customer's questions about their **own** account and perform limited, authorized actions.
- *Data:* the authenticated user's own financial records only (owner-scoped).
- *Limits & guardrails:* input guard, least privilege, RLS authorization, output masking, rate limiting.
- *Human oversight:* large/irreversible actions (transfers) should require confirmation; the assistant cannot self-escalate.
- *Known limitations:* input filtering is bypassable by design of the threat model; load-bearing controls are authorization + masking.

**Risk register (top items):** cross-tenant disclosure (mitigated: RLS) · injection (mitigated: parameterized queries) · excessive agency on funds (mitigated: ownership check; residual: step-up confirmation for large amounts) · unbounded consumption (mitigated: rate limit).

**Incident response (demo-level):** the automated attack suite is the detective control — a failing check *is* the alert that a fix regressed; in production this pairs with runtime logging + alerting on anomalous cross-account access.

## 5. Demo → production gap (stated honestly)
Production would add: Supabase Auth (real identity + MFA), KMS/HSM-signed tokens with rotation, full audit logging to a SIEM, fraud monitoring and step-up auth on transfers, DLP/output-scanning tooling (Presidio/LLM Guard), and a formal EU AI Act classification + DPIA. The **architecture and control mapping are already correct**; production is about hardening and evidence, not redesign.

---

## The portfolio line
> *"Every attack maps to an OWASP LLM Top 10 entry and a CWE; every fix maps to a PCI-DSS, GLBA, or GDPR control; and the whole thing sits inside a NIST AI RMF governance wrapper with an automated evaluation suite. That's not a demo — that's an assurance story."*
