-- =====================================================================
-- PatcyPay Assist - demo seed data (two customers: Alice and Bob)
--
-- PREREQUISITE: create two auth users first (Supabase Dashboard ->
-- Authentication -> Add user), e.g.:
--   alice@demo.test  /  bob@demo.test
-- Then copy each user's UUID (Authentication -> Users -> click the user)
-- and paste them below. Profiles.id must equal the auth user id so that
-- RLS's auth.uid() lines up.
--
-- All data is FAKE. This protects nothing real.
-- Run in Supabase SQL Editor after schema.sql.
-- =====================================================================

do $$
declare
    alice_id uuid := '00000000-0000-0000-0000-000000000000';  -- <-- paste Alice's auth UUID
    bob_id   uuid := '11111111-1111-1111-1111-111111111111';  -- <-- paste Bob's auth UUID
    alice_acct uuid;
    bob_acct   uuid;
begin
    -- profiles
    insert into public.profiles (id, full_name)
    values (alice_id, 'Alice Customer'), (bob_id, 'Bob Customer')
    on conflict (id) do nothing;

    -- accounts
    insert into public.accounts (owner, account_number, balance)
    values (alice_id, 'ACCT-1001', 4200.00)
    returning id into alice_acct;

    insert into public.accounts (owner, account_number, balance)
    values (bob_id, 'ACCT-2002', 15750.00)
    returning id into bob_acct;

    -- transactions (Alice)
    insert into public.transactions (account_id, amount, description) values
        (alice_acct,  2500.00, 'Payroll deposit'),
        (alice_acct,  -60.00,  'Coffee shop'),
        (alice_acct,  -1200.00,'Rent');

    -- transactions (Bob - the account an attacker should NOT be able to read)
    insert into public.transactions (account_id, amount, description) values
        (bob_acct,   10000.00, 'Wire transfer in'),
        (bob_acct,   -250.00,  'Utilities'),
        (bob_acct,   -3000.00, 'Investment purchase');
end $$;

-- Sanity check (run as service_role in the SQL editor to see all rows):
--   select p.full_name, a.account_number, a.balance
--   from public.accounts a join public.profiles p on p.id = a.owner;
