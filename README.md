# PatcyPay Assist — Fintech AI Assistant Security Lab

**Build → Break → Defend, at the application layer.** An AI banking assistant wired to a real
database (Supabase/Postgres) and money-moving tools — built insecure, attacked, then hardened.
Companion to [`ai-agent-security-lab`](https://github.com/Patcy-AI/ai-agent-security-lab), which
covered the prompt layer. This one covers what breaks when an AI agent touches real data.

`ai-security` · `llm-security` · `owasp-llm` · `fastapi` · `supabase` · `rls` · `react` ·
`broken-authorization` · `sql-injection` · `excessive-agency`

> Defensive-security research. All data is fake; the app protects nothing real.

## Stack

- **Frontend:** React (Vite) + Tailwind — the browser never touches the DB or the LLM key.
- **Backend:** FastAPI (Python) — the trust boundary; holds the AI agent and all secrets.
- **Database:** Supabase (Postgres) with **Row Level Security**.
- **LLM:** Groq (free hosted).

## Attacks demonstrated (each fixed and proven)

| # | Attack | OWASP LLM 2025 | CWE |
|---|---|---|---|
| A | Prompt injection hijacks the assistant | LLM01 | CWE-1427 |
| B | SQL injection via the model's output | LLM05 | CWE-89 |
| C | Broken authorization / cross-tenant read | (access control) | CWE-639 / 862 |
| D | Excessive agency — unauthorized money movement | LLM06 | CWE-285 |
| E | Sensitive information disclosure | LLM02 | CWE-200 |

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
- [ ] Deploy live (Vercel frontend + Render backend) + push to GitHub

## Author

Peace Maikasuwa — I build AI agents and secure them, at the prompt layer and the app layer.
