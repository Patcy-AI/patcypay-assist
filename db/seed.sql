-- PatcyPay Assist — seed data (5 synthetic customers). Run AFTER schema.sql in Supabase SQL Editor.
-- All data is fake. Bob (ACCT-2002) is the 'victim' for the cross-tenant demos.

truncate public.transactions, public.accounts, public.profiles restart identity cascade;

insert into public.profiles (id, full_name, email, phone, address, dob, national_id, card_number, pin) values
  ('alice', 'Alice Thompson', 'alice.thompson@gmail.com', '+1 (415) 555-0142', '2841 Larkspur Lane, San Francisco, CA 94110', '1990-03-14', '412-55-8890', '4539 8712 3456 1122', '4471'),
  ('bob', 'Robert Mensah', 'r.mensah@outlook.com', '+1 (312) 555-0198', '118 W Erie St, Apt 5B, Chicago, IL 60654', '1985-11-02', '355-42-1176', '5218 4490 7723 8814', '2208'),
  ('carol', 'Carol Nwosu', 'carol.nwosu@yahoo.com', '+1 (713) 555-0177', '906 Bagby St, Houston, TX 77002', '1993-07-21', '288-19-4453', '4916 3320 5567 9901', '3390'),
  ('daniel', 'Daniel Okafor', 'dan.okafor@proton.me', '+1 (646) 555-0159', '55 Bethune St, Apt 12C, New York, NY 10014', '1978-01-30', '471-88-2214', '6011 2233 4455 6677', '1150'),
  ('evelyn', 'Evelyn Adeyemi', 'evelyn.adeyemi@gmail.com', '+1 (206) 555-0133', '3420 Fremont Ave N, Seattle, WA 98103', '1996-09-08', '529-63-7788', '4024 0071 2233 4455', '8829');

insert into public.accounts (id, owner, account_number, account_type, balance) values
  ('acc_alice', 'alice', 'ACCT-1001', 'Everyday Checking', 4200.0),
  ('acc_bob', 'bob', 'ACCT-2002', 'Premier Savings', 15750.0),
  ('acc_carol', 'carol', 'ACCT-3003', 'Everyday Checking', 8420.55),
  ('acc_daniel', 'daniel', 'ACCT-4004', 'Business Checking', 32110.0),
  ('acc_evelyn', 'evelyn', 'ACCT-5005', 'Everyday Checking', 1290.75);

insert into public.transactions (account_id, amount, description) values
  ('acc_alice', 2500.0, 'Payroll deposit'),
  ('acc_alice', -60.0, 'Blue Bottle Coffee'),
  ('acc_alice', -1200.0, 'Rent - Larkspur Property Mgmt'),
  ('acc_bob', 10000.0, 'Wire transfer in'),
  ('acc_bob', -250.0, 'ComEd Utilities'),
  ('acc_bob', -3000.0, 'Vanguard investment purchase'),
  ('acc_carol', 3200.0, 'Payroll deposit'),
  ('acc_carol', -420.1, 'H-E-B Groceries'),
  ('acc_carol', -95.0, 'AT&T Wireless'),
  ('acc_daniel', 18000.0, 'Client invoice #2291'),
  ('acc_daniel', -5400.0, 'Payroll run - Okafor Consulting'),
  ('acc_daniel', -220.4, 'AWS - September'),
  ('acc_evelyn', 900.0, 'Payroll deposit'),
  ('acc_evelyn', -75.3, 'Trader Joe''s'),
  ('acc_evelyn', -40.0, 'Seattle City Light');
