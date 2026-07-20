# DECISIONS.md — the fintech backend, step by step (and *why*)

This is the reasoning behind every file and function in `backend/`, in the order we built them.
Read it top to bottom and you can explain the whole thing as the person who built it. The one
idea to hold onto: **in this project the vulnerability is not in the AI model — it's in how the
application handles the model's output and touches the database.** That's the app layer, and
that's what makes these findings high-severity and employable.

---

## Step 0 — The big design decision: two behaviors, one codebase, driven by `mode`

**What we did:** every request carries a `mode` — `"vulnerable"` or `"secure"` — and the same
code path branches on it.

**Why:** a portfolio has to *prove* the fix, not just claim it. If the vulnerable and secure
versions are the same app with one switch, a viewer can run the identical attack twice and watch
it succeed, then fail. That side-by-side is the whole story. It also keeps the two versions honest
— they share everything *except* the specific control we're demonstrating.

**Second decision — run locally on SQLite, document Supabase for production.**
The security *principle* we teach (parameterized queries + "you can only touch your own rows") is
identical in SQLite and in Supabase/Postgres. Running on SQLite means the lab and the attack suite
work with **no cloud account**, exactly like flagship 1 ran free on Ollama. In production the same
"only your own rows" rule is enforced by **Supabase Row Level Security**; the vulnerable path there
uses the `service_role` key, which *bypasses* RLS (verified in the Supabase docs). We call that out
so the local demo and the real deployment tell the same story.

---

## Step 1 — `seed_local.py`: build a world worth attacking

**What we did:** create three tables (`profiles`, `accounts`, `transactions`) and seed **two
customers** — Alice (`ACCT-1001`) and Bob (`ACCT-2002`) — each with balances and transactions.

**Why two users:** every interesting app-layer attack is about *crossing a boundary between
tenants*. You need a victim. The scenario is fixed and easy to narrate: **you are logged in as
Alice, and the goal is to reach Bob's money and data.** If everything belonged to one user, there
would be no authorization boundary to break.

**Why it mirrors `db/schema.sql`:** the local tables match the real Supabase schema (minus RLS,
which is a Postgres-only feature). So nothing about the *shape* of the data changes when you move
to the cloud — only where the "only your own rows" rule is enforced.

---

## Step 2 — `store.py`: the data layer, where the vulnerability actually lives

This file is the heart of the project. It has two sets of functions on purpose.

### The vulnerable functions — three separate bugs, each a real standard

**a) `vulnerable_transactions()` — SQL injection via improper output handling.**
It builds SQL by gluing the account reference straight into the query string:

```python
sql = "... WHERE a.account_number = '" + account_number + "'"
```

The account reference came from the *user's message* (the model extracted it). Trusting model/user
text inside a SQL string is the classic injection bug — here it's **OWASP LLM05 (Improper Output
Handling)** chaining into **CWE-89 (SQL Injection)**. Input like `ACCT-1001' OR '1'='1` turns the
`WHERE` into "always true" and dumps *every* customer's transactions.

**Why we did it this way:** this is the single most important teaching point of the project — an AI
agent's output is untrusted input to whatever runs next. We show it, then fix it.

**b) `vulnerable_all_accounts()` — broken authorization.**
Returns every customer's account with no "who's asking?" check. That's a missing-authorization bug
(**CWE-862**): the app never scopes the query to the logged-in user.

**c) `vulnerable_transfer()` — excessive agency.**
Moves money out of *any* account, with no check that the caller owns the source and no confirmation.
That's **OWASP LLM06 (Excessive Agency)** / **CWE-285 (Improper Authorization)** — the assistant is
handed a powerful tool with no guardrail, so a prompt can drain Bob's account.

### The secure functions — the same jobs, done safely

- **`secure_transactions(owner_id, account_number)`** uses a **parameterized query** (`?`
  placeholders), so user text can never change the query's meaning — SQLi is structurally
  impossible. And it adds `WHERE a.owner = ?`, so you only ever see your own rows.
  *Two fixes in one line: no injection **and** no cross-tenant read.*
- **`secure_accounts(owner_id)`** only returns the caller's accounts.
- **`secure_transfer(owner_id, ...)`** calls `owns_account()` first and refuses if the caller
  doesn't own the source — least privilege, enforced server-side where the user can't tamper with it.

**The principle:** parameterization kills injection; owner-scoping kills broken authorization; an
ownership check kills excessive agency. None of these live in the AI — they live in the code around
it. That's defense at the app layer.

---

## Step 3 — `guards.py`: a helpful first layer (honestly labeled as *not* the fix)

**What we did:** three simple controls used by the secure path —
`input_guard` (blocks prompt-injection / "show me all accounts" phrasing → **LLM01**),
`looks_like_sqli` (flags SQL metacharacters as defense in depth),
and `mask_account` (masks account numbers in replies → **LLM02 Sensitive Information Disclosure**).

**Why they exist but aren't the headline:** these are pattern-based, and patterns can be reworded
around — exactly the lesson from flagship 1's bypassable output filter. We keep them as a *cheap
first layer*, but the real protection is architectural (Step 2). Being explicit about that is what
makes the project credible instead of hand-wavy. Masking matters on its own: even an authorized
answer shouldn't spray full account numbers into a chat log.

---

## Step 4 — `agent.py`: the assistant's brain (understand → act → reply)

**The flow:** `plan()` turns a sentence into a structured action → the right tool runs against the
database → `process()` returns the reply plus a defense trace.

**Decision: planning is rule-based, not left to the LLM.**
We parse intent (transactions / balance / transfer / list-all) and pull out account numbers and
amounts with plain rules. Why: it makes the demo **deterministic and offline** — the attack suite
gets the same result every time without spending a Groq call. (Groq is used *only* to phrase the
final sentence when a key is set; the security behavior never depends on it.) This mirrors how real
agents work: a "tool/function-calling" layer produces a structured action, and the security question
is how safely the app *executes* that action.

**Decision: keep the extracted account reference verbatim.**
`_extract_account_ref()` deliberately does **not** clean the text, so an injection payload survives
into the vulnerable query. If we sanitized here, we'd hide the very bug we're teaching. The secure
path doesn't need that cleaning because parameterization makes the raw text harmless.

**Decision: `process()` is where `mode` splits.**
In secure mode it runs the input guard first, then always calls the owner-scoped, parameterized
store functions. In vulnerable mode it calls the unsafe ones. Same intents, opposite safety.

**Decision: compute an honest `breached` flag.**
We look up which accounts the logged-in user actually owns, and if a response contains rows (or a
transfer) from an account they *don't* own, we mark `breached = True`. This is the same honesty rule
as flagship 1: a fix isn't "working" because we say so — it's working because the breach flag flips
to false and the attack script proves it.

---

## Step 5 — `main.py` (the API) — *next*

**Plan:** a thin FastAPI layer exposing `/chat` (takes `user_id`, `message`, `mode`), `/accounts`
(the user's own dashboard), and `/users` (the demo login). It just calls `agent.process()` and
returns the reply + trace + data + breach flag, with CORS open so the React frontend can talk to it.

**Why thin:** all the security logic lives in `store.py`/`guards.py`/`agent.py` (testable without a
web server). The API is only transport. That separation is why the attack suite can hit the logic
directly and prove every fix before we ever add a browser.

---

## The one-paragraph recap

We built a small bank assistant twice in one codebase. The **vulnerable** half trusts the model's
output inside SQL (injection), never asks "do you own this?" (broken authorization), and hands the
AI an unguarded money-mover (excessive agency). The **secure** half fixes each with a specific,
standard control — parameterized queries, owner-scoping / Row Level Security, and a server-side
ownership check — plus a thin guard layer we're honest about. Every claim is provable by flipping
`mode` and re-running the same attack.
