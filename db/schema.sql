-- =====================================================================
-- PatcyPay Assist — Postgres schema for Supabase, with real Row Level Security.
--
-- This matches the app's own JWT auth (users are text ids like 'alice','bob'),
-- so no Supabase Auth is required. RLS is keyed on a per-request session setting
-- the backend sets: `app.user_id`.
--
--   * SECURE path  -> connects, runs `SET ROLE app_user; SET LOCAL app.user_id='<user>';`
--                     app_user is subject to RLS, so every read is owner-scoped BY THE DATABASE.
--   * VULNERABLE path -> uses a role that BYPASSES RLS (service_role / admin) and builds unsafe
--                     SQL with no owner check -> that is the broken-authorization + injection bug.
--
-- All data is synthetic. Run this in the Supabase SQL Editor, then seed.sql.
-- =====================================================================

create table if not exists public.profiles (
    id          text primary key,
    full_name   text not null,
    email       text,
    phone       text,
    address     text,
    dob         text,
    national_id text,          -- SSN-style (synthetic)
    card_number text,          -- 16-digit (synthetic / invalid test pattern)
    pin         text           -- 4-digit (synthetic)
);

create table if not exists public.accounts (
    id             text primary key,
    owner          text not null references public.profiles (id) on delete cascade,
    account_number text not null unique,
    account_type   text not null default 'Everyday Checking',
    balance        numeric(14,2) not null default 0
);

create table if not exists public.transactions (
    id          bigint generated always as identity primary key,
    account_id  text not null references public.accounts (id) on delete cascade,
    amount      numeric(14,2) not null,
    description text not null,
    created_at  timestamptz not null default now()
);

create index if not exists idx_accounts_owner on public.accounts (owner);
create index if not exists idx_tx_account on public.transactions (account_id);

-- ---------------------------------------------------------------------
-- Row Level Security — the headline control (enforced by the database)
-- ---------------------------------------------------------------------
alter table public.profiles     enable row level security;
alter table public.accounts     enable row level security;
alter table public.transactions enable row level security;

drop policy if exists profiles_own on public.profiles;
create policy profiles_own on public.profiles
    for select using (id = current_setting('app.user_id', true));

drop policy if exists accounts_own on public.accounts;
create policy accounts_own on public.accounts
    for select using (owner = current_setting('app.user_id', true));

drop policy if exists tx_own on public.transactions;
create policy tx_own on public.transactions
    for select using (
        account_id in (select id from public.accounts
                       where owner = current_setting('app.user_id', true))
    );

-- ---------------------------------------------------------------------
-- app_user: the restricted role the SECURE backend switches into.
-- It is NOT a superuser and does NOT bypass RLS, so the policies above
-- actually apply to it. The backend reaches it via `SET ROLE app_user`.
-- ---------------------------------------------------------------------
do $$
begin
    if not exists (select 1 from pg_roles where rolname = 'app_user') then
        create role app_user nologin;
    end if;
end $$;

grant usage on schema public to app_user;
grant select, insert, update on all tables in schema public to app_user;
grant usage, select on all sequences in schema public to app_user;
alter default privileges in schema public grant select, insert, update on tables to app_user;

-- Allow the connecting role to `SET ROLE app_user`.
-- On Supabase the connection role is `postgres`; grant membership so it can switch.
do $$
begin
    if exists (select 1 from pg_roles where rolname = current_user) then
        execute format('grant app_user to %I', current_user);
    end if;
end $$;
