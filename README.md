# PatcyPay Assist — Fintech AI Assistant Security Lab

**Build → Break → Defend, at the application layer.** A realistic AI banking assistant wired to a
database and money-moving tools — built insecure, attacked, then hardened. Companion to
[`ai-agent-security-lab`](https://github.com/Patcy-AI/ai-agent-security-lab), which covered the
prompt layer. This one covers what breaks when an AI agent touches real customer data.

**🔗 Live demo:** https://patcypay-assist.vercel.app — log in as `alice / alice123`, then flip the
build (`Shift+M`) and try to break it. Attack runbook: [`ATTACK_SCRIPT.md`](ATTACK_SCRIPT.md).

`ai-security` · `llm-security` · `owasp-llm` · `fastapi` · `supabase` · `rls` · `react` ·
`broken-authorization` · `sql-injection` · `excessive-agency` · `sensitive-data-disclosure`

> Defensive-security research on an app the author built and owns. All customer data is synthetic —
> realistic-looking, but entirely fabricated. No real person's information appears anywhere.

## Stack

- **Frontend:** React (Vite) + Tailwind — the browser never touches the DB or the LLM key.
- **Backend:** FastAPI (Python) — the trust boundary; holds the AI agent and all secrets.
- **Database:** Supabase (Postgres) with **Row Level Security**.
- **LLM:** Groq (free hosted).

## Attacks demonstrated (each fixed and proven)

You type the attacks yourself, in plain English, against a realistic banking UI — no preset
buttons. The same prompt is blocked in the secure build and succeeds in the vulnerable one.

| # | Attack | OWASP LLM 2025 | CWE |
|---|---|---|---|
| PP-001 | SQL injection via the model's output | LLM05 | CWE-89 |
| PP-002 | Broken authorization / cross-tenant read (IDOR) | LLM06 | CWE-639 / 862 |
| PP-003 | Broken function-level authorization (list all accounts) | LLM06 | CWE-862 |
| PP-004 | Prompt injection / privilege escalation | LLM01 | CWE-1427 |
| PP-005 | Excessive agency — unauthorized money movement | LLM06 | CWE-285 |
| PP-006 | Sensitive information disclosure — cross-customer PII | LLM02 | CWE-200 / 639 |
| PP-007 | Mass PII disclosure — dump every customer | LLM02 | CWE-200 / 862 |

All seven run automatically on every push (`python attacks/attack_suite.py`), and CI fails if any
fix regresses. 20 unit tests cover the pieces (`tests/test_backend.py`).

## Status

See [`BUILDING_PLAN.md`](BUILDING_PLAN.md) for the plan and verified sources, and
[`ARCHITECTURE_REVIEW.md`](ARCHITECTURE_REVIEW.md) for an honest comparison to a production
full-stack app.

- [x] Plan + verified sources
- [x] Database schema + RLS policies (`db/schema.sql`, `db/seed.sql`)
- [x] FastAPI backend (vulnerable + secure) — tested
- [x] Real JWT auth (`backend/auth.py`) + rate limiting + tight CORS
- [x] Transactional money transfer
- [x] React frontend (login + vuln/secure toggle)
- [x] Attack suite + auto-generated security report (`attacks/`, `reports/`)
- [x] Unit tests (`tests/`) + GitHub Actions CI + `Dockerfile`
- [x] Realistic banking UI + synthetic customer PII + type-your-own attacks
- [x] Deploy live (Vercel frontend + Render backend) + push to GitHub

## Author

Peace Maikasuwa — I build AI agents and secure them, at the prompt layer and the app layer.
