# Wiring PatcyPay to real Supabase (Postgres + Row Level Security)

Two stages. **Stage 1:** stand up the database in Supabase and prove RLS works — this alone gives
you a "secure database with RLS" demo. **Stage 2:** point the backend at Supabase so the live app
uses it.

---

## Stage 1 — set up the database

1. **Create the project** — supabase.com → New project → name `patcypay-assist`, set a DB password
   (save it), pick a region, create. Wait for it to provision.
2. **Run the schema** — Dashboard → **SQL Editor** → New query → paste all of **`db/schema.sql`** → Run.
   (Creates the tables, the RLS policies, and the restricted `app_user` role.)
3. **Run the seed** — New query → paste all of **`db/seed.sql`** → Run. (Loads the 5 synthetic customers.)

That's it — your data is now live in Supabase with RLS enabled.

## Prove RLS works (run this in the SQL Editor)

Paste and run this to *show* the database enforcing access control:

```sql
-- As the admin (service role / SQL editor bypasses RLS) you see everyone:
select account_number, owner from public.accounts order by 1;

-- Now act as the restricted app role, scoped to Alice:
set role app_user;
set app.user_id = 'alice';
select account_number from public.accounts;                 -- only ACCT-1001
select id, pin, card_number from public.profiles where id='bob';  -- 0 rows: the DB refuses
reset role; reset app.user_id;
```

The takeaway: as admin you can see everyone, but the moment the app connects as a normal user, the
database itself — not the app code — refuses to hand over anyone else's data. That's Row Level
Security.

## Get your connection details (for Stage 2 — keep these secret)

Dashboard → **Project Settings → Database → Connection string** (URI). You'll also see the
**anon** and **service_role** keys under Project Settings → API.

⚠️ Treat the `service_role` key and the DB password as secrets. Put them in environment variables
(locally in `.env`, and in your host's env, e.g. Render) — never in git.

---

## Stage 2 — point the backend at Supabase

The backend already supports a dual-mode data layer:

- If `PATCY_PG_URL` (your Supabase connection string) is set, the app runs on **Postgres/Supabase**
  and owner-scoping is enforced by Row Level Security.
- If not, it falls back to the bundled **SQLite** demo DB.

Set `PATCY_PG_URL` in your local `.env` (and in your host's env vars, e.g. Render) — never in git.
The secure path connects as the restricted `app_user` role and sets `app.user_id`, so the database
itself enforces access control; the vulnerable path uses an RLS-bypassing connection and unsafe SQL.
Same attacks, now provably stopped by Postgres.
