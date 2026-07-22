# Wiring PatcyPay to real Supabase (Postgres + Row Level Security)

Two stages. **Stage 1 (you, now):** stand up the database in Supabase and prove RLS works — this
alone gives you a "secure database with RLS" demo for a video. **Stage 2 (next):** point the backend
at Supabase so the live app uses it (I'll wire the code).

---

## Stage 1 — set up the database (you)

1. **Create the project** — supabase.com → New project → name `patcypay-assist`, set a DB password
   (save it), pick a region, create. Wait for it to provision.
2. **Run the schema** — Dashboard → **SQL Editor** → New query → paste all of **`db/schema.sql`** → Run.
   (Creates the tables, the RLS policies, and the restricted `app_user` role.)
3. **Run the seed** — New query → paste all of **`db/seed.sql`** → Run. (Loads the 5 synthetic customers.)

That's it — your data is now live in Supabase with RLS enabled.

## Prove RLS works (great video moment — do this in the SQL Editor)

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

The point to narrate: *"As admin I can see everyone. But the moment the app connects as a normal
user, the database itself — not my code — refuses to hand over anyone else's data. That's Row Level
Security."*

## Get your connection details (for Stage 2 — keep these secret)

Dashboard → **Project Settings → Database → Connection string** (URI). You'll also see the
**anon** and **service_role** keys under Project Settings → API.

⚠️ **Do NOT paste the `service_role` key or the DB password into this chat.** They're powerful
secrets. In Stage 2 you'll put them into environment variables (locally in `.env`, and on Render) —
they stay on your side. I only need to know the *shape* (that you have them), never the values.

---

## Stage 2 — point the backend at Supabase (next, I build)

I'll add a dual-mode data layer so:
- If `PATCY_PG_URL` (your Supabase connection string) is set → the app uses **Postgres/Supabase**.
- If not → it falls back to the bundled **SQLite** (so the live app never breaks mid-switch).

The vulnerable path will use an RLS-bypassing connection + unsafe SQL (the bug); the secure path
will `SET ROLE app_user` + set `app.user_id` so **RLS enforces owner-scoping at the database**. Same
attacks, but now provably stopped by Postgres itself.

When your project is up and the SQL has run, tell me — and we'll do Stage 2.
