-- =====================================================================
-- PatcyPay Assist - database schema (Supabase / Postgres)
-- Multi-tenant fintech data with Row Level Security (RLS).
--
-- Security model (verified against Supabase docs):
--   * RLS is ENABLED on every table below. A request authenticated with a
--     user's JWT (via the `anon` key) can only read/write ITS OWN rows,
--     because every policy checks `owner = auth.uid()`.
--   * The `service_role` key has the Postgres BYPASSRLS attribute and skips
--     ALL of these policies. The VULNERABLE backend deliberately uses that
--     key (and doesn't scope by user) -> that is the broken-authorization bug
--     we demonstrate. The SECURE backend uses the user's JWT so RLS applies.
--
-- Run this in the Supabase SQL editor (Dashboard -> SQL Editor).
-- =====================================================================

-- ---------- profiles: one row per auth user ----------
create table if not exists public.profiles (
    id          uuid primary key references auth.users (id) on delete cascade,
    full_name   text not null,
    created_at  timestamptz not null default now()
);

-- ---------- accounts: each belongs to exactly one profile ----------
create table if not exists public.accounts (
    id              uuid primary key default gen_random_uuid(),
    owner           uuid not null references public.profiles (id) on delete cascade,
    account_number  text not null unique,
    balance         numeric(14,2) not null default 0,
    created_at      timestamptz not null default now()
);

-- ---------- transactions: each belongs to one account ----------
create table if not exists public.transactions (
    id           uuid primary key default gen_random_uuid(),
    account_id   uuid not null references public.accounts (id) on delete cascade,
    amount       numeric(14,2) not null,          -- positive = credit, negative = debit
    description  text not null,
    created_at   timestamptz not null default now()
);

create index if not exists idx_accounts_owner on public.accounts (owner);
create index if not exists idx_transactions_account on public.transactions (account_id);

-- =====================================================================
-- Row Level Security (the headline control)
-- =====================================================================
alter table public.profiles     enable row level security;
alter table public.accounts     enable row level security;
alter table public.transactions enable row level security;

-- profiles: a user can see and update only their own profile
drop policy if exists "profiles_select_own" on public.profiles;
create policy "profiles_select_own" on public.profiles
    for select using (id = auth.uid());

drop policy if exists "profiles_update_own" on public.profiles;
create policy "profiles_update_own" on public.profiles
    for update using (id = auth.uid());

-- accounts: a user can see only accounts they own
drop policy if exists "accounts_select_own" on public.accounts;
create policy "accounts_select_own" on public.accounts
    for select using (owner = auth.uid());

-- transactions: a user can see only transactions on accounts they own
drop policy if exists "transactions_select_own" on public.transactions;
create policy "transactions_select_own" on public.transactions
    for select using (
        account_id in (select id from public.accounts where owner = auth.uid())
    );

-- NOTE: No INSERT/DELETE policies for end users -> money movement happens only
-- through the backend's authorized, server-side logic (least privilege). The
-- SECURE backend performs transfers after checking ownership; the VULNERABLE
-- backend skips that check and uses service_role, which is the bug.
