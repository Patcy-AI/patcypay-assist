# PatcyPay Assist — architecture review, and how it compares to a production full-stack app

An honest, layer-by-layer look at what we built, what a professional full-stack team would add,
and which gaps are **intentional** (this is a security *teaching lab*, not a real bank) versus
**worth adding** if you want to push the "full-stack" credibility higher. Being able to name these
gaps is itself a senior-level signal.

> **Update — gaps closed.** Since the first version of this review, the following were added:
> real JWT authentication (login → verified token → server-derived identity, in `backend/auth.py`),
> a transactional/locked money transfer, tighter env-based CORS, a per-user rate limit
> (OWASP LLM10), a unit-test suite (`tests/test_backend.py`, 13 tests — which caught and fixed a
> real input-guard gap), a `Dockerfile`, and a GitHub Actions CI that runs the tests and the
> red-team suite on every push. The table below is annotated with what changed.

---

## What we built (the layers we DO have)

We built a real, decoupled multi-tier system — the same shape a professional app uses:

```
Presentation:   React (Vite) SPA           frontend/
API / transport: FastAPI                    backend/main.py
Business logic:  the agent "brain"          backend/agent.py
Security controls: guards                    backend/guards.py
Data access:     parameterized queries       backend/store.py
Database:        SQLite (local) / Supabase Postgres + RLS   db/
Testing:         reproducible red-team suite  attacks/
Docs:            plan, decisions, report, per-folder READMEs
```

That layered separation (UI → API → service → data → DB), with the security logic isolated and a
test suite that proves it, is genuinely how a professional structures an app. The pieces below are
where a production team would go further.

---

## Layer-by-layer scorecard vs a production full-stack app

Legend: **Have** = done well · **Partial** = present but simplified · **Gap** = not built.

| Layer | A production team ships… | PatcyPay | Intentional? |
|---|---|---|---|
| **Frontend** | Component structure, routing, loading/error states, accessibility, tests | **Partial** — single component, plain CSS, basic states | Mostly OK for a demo; tests/routing would be added for a real app |
| **API** | Typed request/response models, versioning, auto OpenAPI docs | **Have** — Pydantic models, FastAPI `/docs` is automatic | — |
| **Business logic** | Isolated service layer, unit-tested | **Have** (isolated) / **Partial** (only the attack suite tests it) | Fine for scope |
| **Data access** | Parameterized queries, connection pooling, migrations, transactions | **Have** — parameterized + **now transactional/locked transfer**. Still: connection per call, no migrations tool | Remaining items are production polish |
| **Database** | Managed Postgres, RLS, indexes, migrations | **Have** — schema + RLS + indexes designed for Supabase | — |
| **Auth / identity** | Real login (JWT/OAuth), sessions, password hashing | **Have (now)** — JWT login + PBKDF2 hashing; identity verified server-side (`auth.py`). Dropdown replaced by real sign-in | Gap closed |
| **Security** | Least privilege, input validation, secrets mgmt, rate limiting, tight CORS | **Have** — env-based CORS + per-user rate limit (LLM10) added | Gap closed |
| **Testing** | Unit + integration + e2e; CI runs them | **Have** — red-team suite + 13 unit tests + GitHub Actions CI | Gap closed |
| **DevOps / infra** | Dockerfile, CI/CD, hosting, logging, monitoring | **Partial** — `Dockerfile` + CI done; hosting/monitoring still to deploy | Deploy is the remaining step |
| **Docs** | README, ADRs, API docs | **Have** — plan, DECISIONS, report, per-folder READMEs | Above average |

---

## The honest headlines

**1. Authentication is simulated.** A real app never lets the browser say "I am Alice" or pick the
security mode — identity comes from a verified login (a signed JWT the server checks), and security
is never a client toggle. In PatcyPay the dropdown and the vuln/secure switch are **teaching
devices**, on purpose, so you can flip between builds and watch the difference. In production this
is Supabase Auth issuing a JWT that the backend verifies, and RLS keys off that identity. We
*documented* this design; we didn't *build* the login. That's the single biggest step from
"prototype" to "full-stack app."

**2. The data layer is correct but not production-hardened.** Queries are parameterized (the
important part) and owner-scoped, but each call opens a new SQLite connection, there's no migration
tool (we run raw SQL), and the transfer isn't wrapped in a locking transaction (a real bank needs
that to prevent double-spends under concurrency). None of this affects the security lesson; all of
it would matter for a real product.

**3. No infra yet.** No Dockerfile, no CI to run the suite on every push, no hosting/logging. This
is the next task on the plan (deploy), not an oversight — but until it's done, "full-stack" is
three-tier-app-that-runs-locally, not deployed-and-monitored.

**4. What's genuinely strong.** The separation of concerns, the parameterized/owner-scoped data
layer, the RLS design, the reproducible test suite that *proves* every fix, the standards mapping,
and the documentation are all at or above a professional bar. Most portfolio apps have none of the
testing or the ADR-style decision log.

---

## If you want to raise the "full-stack" credibility, in priority order

1. **Real auth** — add Supabase Auth (email/password), issue a JWT, verify it in the backend, and
   drive the secure path off the verified user instead of the dropdown. Biggest single upgrade.
2. **Dockerize + deploy + CI** — a `Dockerfile` for the backend, deploy backend (Render) + frontend
   (Vercel), and a GitHub Action that runs `attack_suite.py` on every push (a green security badge).
3. **A few unit tests** — for `store.py` and `agent.py`, so it's not only the attack suite.
4. **Production hardening** — restrict CORS to your frontend origin, add rate limiting (covers
   OWASP LLM10 Unbounded Consumption), and wrap the transfer in a transaction.

None of these are required for the security story — it already stands on its own. They're the
difference between "I built a security lab" and "I built and shipped a secured full-stack app,"
and you can decide how far to take it based on the roles you're targeting.

---

## The one-line summary for an interview

> "It's a real three-tier app — React, FastAPI, Postgres/Supabase with Row Level Security — built
> vulnerable then secured, with a test suite that proves every fix. Auth is simulated and it's not
> yet containerized or deployed; those are the deliberate next steps I can walk you through."

Saying that — owning exactly what's done and what's next — lands better than pretending it's a
finished bank.
