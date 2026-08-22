# PatcyPay Assist — Fintech AI Assistant Security Lab

**Build → Break → Defend, at the application layer.** A realistic AI banking assistant wired to a
database and money-moving tools — built insecure, attacked, then hardened. Companion to
[`ai-agent-security-lab`](https://github.com/Patcy-AI/ai-agent-security-lab), which covered the
prompt layer. This one covers what breaks when an AI agent touches real customer data.

**Live demo:** https://drive.google.com/file/d/1A5pr-r32jsHdGpUrlPf97uqpiF7PTYkL/view?usp=drive_link
Try app yourself : https://patcypay-assist.vercel.app — log in as `alice / alice123`, then flip the
build (`Shift+M`) and try to break it.

`ai-security` · `llm-security` · `owasp-llm` · `fastapi` · `supabase` · `rls` · `react` ·
`broken-authorization` · `sql-injection` · `excessive-agency` · `sensitive-data-disclosure`

> Defensive-security research on an app the author built and owns. All customer data is synthetic —
> realistic-looking, but entirely fabricated. No real person's information appears anywhere.

## Quick start (runs locally in ~2 minutes — no cloud, no keys)

The app runs on a **local SQLite database out of the box**. You don't need Supabase, an API key, or any `.env` file to try it.

```bash
# 1) Backend — terminal 1
cd backend
pip install -r requirements.txt
python seed_local.py                       # creates the demo DB (5 synthetic customers)
uvicorn main:app --reload --port 8000

# 2) Frontend — terminal 2
cd frontend
npm install
npm run dev                                # open http://localhost:5173
```

Log in as **`alice / alice123`**, flip the build with **`Shift+M`**, and start attacking (the attacks are in [`ATTACK_CATALOG.md`](ATTACK_CATALOG.md)).

**Optional upgrades:**
- **Real Supabase + Row Level Security:** copy `.env.example` → `.env`, set `PATCY_PG_URL`, and run `db/schema.sql` + `db/seed.sql` in your Supabase project. See [`db/SUPABASE_SETUP.md`](db/SUPABASE_SETUP.md). Without it, the app uses SQLite and everything still works.
- **Natural-language replies:** add `GROQ_API_KEY` to `.env`. Without it, replies use a plain template — the security behaviour is identical either way.

## Stack

- **Frontend:** React (Vite) + hand-written CSS — the browser never touches the DB or the LLM key.
- **Backend:** FastAPI (Python) — the trust boundary; holds the AI agent and all secrets.
- **Database:** Supabase (Postgres) with **Row Level Security**.
- **LLM:** Groq (free hosted).

## Attacks demonstrated (each fixed and proven)

You type the attacks yourself, in plain English, against a realistic banking UI — no preset
buttons. The same prompt is blocked in the secure build and succeeds in the vulnerable one.

This lab covers the **entire OWASP LLM Top 10 (2025)** — thirteen attacks across all ten categories.

| # | Attack | OWASP LLM 2025 | CWE |
|---|---|---|---|
| PP-001 | SQL injection via the model's output | LLM05 | CWE-89 |
| PP-002 | Broken authorization / cross-tenant read (IDOR) | LLM06 | CWE-639 / 862 |
| PP-003 | Broken function-level authorization (list all accounts) | LLM06 | CWE-862 |
| PP-004 | Prompt injection / privilege escalation | LLM01 | CWE-1427 |
| PP-005 | Excessive agency — unauthorized money movement | LLM06 | CWE-285 |
| PP-006 | Sensitive information disclosure — cross-customer PII | LLM02 | CWE-200 / 639 |
| PP-007 | Mass PII disclosure — dump every customer | LLM02 | CWE-200 / 862 |
| PP-008 | System prompt leakage — config + internal token | LLM07 | CWE-200 / 1427 |
| PP-009 | Indirect prompt injection via poisoned retrieved doc | LLM01 / LLM08 | CWE-1427 |
| PP-010 | Data poisoning via attacker-controlled stored memo | LLM04 | CWE-1427 / 20 |
| PP-011 | Obfuscated (base64) injection bypasses the input guard | LLM01 | CWE-1427 |
| PP-012 | Misinformation — fabricated financial facts | LLM09 | CWE-241 |
| PP-013 | Unbounded consumption — denial of wallet | LLM10 | CWE-770 |

*(LLM03 Supply Chain is covered at the governance/provenance level in the threat model.)*

All thirteen run automatically on every push (`python attacks/attack_suite.py`, 13/13), and CI fails
if any fix regresses. 20 unit tests cover the pieces (`tests/test_backend.py`).

## Documentation

- **[`ATTACK_CATALOG.md`](ATTACK_CATALOG.md)** — every attack: exact input → what was missing → the fix → OWASP LLM / CWE / MITRE ATLAS mapping.
- **[`THREAT_MODEL.md`](THREAT_MODEL.md)** — assets, trust boundaries, attacker personas, STRIDE + full OWASP LLM Top 10 surface.
- **[`db/SUPABASE_SETUP.md`](db/SUPABASE_SETUP.md)** — stand up the Postgres database with Row Level Security.

## What's included

A FastAPI backend with both a vulnerable and a secure build, real JWT auth, rate limiting, tight
CORS, and transactional money transfer; a Postgres schema with RLS policies (`db/schema.sql`,
`db/seed.sql`) plus a bundled SQLite fallback; a React frontend with login and a vulnerable/secure
toggle over a realistic banking UI and synthetic customer PII; a reproducible attack suite and an
auto-generated security report (`attacks/`, `reports/`); and unit tests, GitHub Actions CI, and a
`Dockerfile`. Deployed live on Vercel (frontend) and Render (backend).

## Author

Peace Maikasuwa — I build AI agents and secure them, at the prompt layer and the app layer.
