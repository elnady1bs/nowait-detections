-- The table asks each question itself: whose row is this? Written for PostgreSQL. Change the names, and try it in a test database first.
-- Two things are easy to forget. Our lab shows what happens then:
--   1. The program must not own the table. For an owner the rule does not count, unless you add FORCE.
--   2. The customer is set for one transaction only. If he stays in the connection, the next visitor sits on a warm chair.
create role shop_api login password 'change-me' nosuperuser nobypassrls;
grant select, update on invoices to shop_api;

alter table invoices enable row level security;
alter table invoices force row level security;      -- also for the owner

-- No customer, no rows. nullif: an empty text is not a customer.
create policy my_own_invoices on invoices to shop_api
  using      (customer = nullif(current_setting('app.customer', true), '')::int)
  with check (customer = nullif(current_setting('app.customer', true), '')::int);

-- In the program, for each request:
--   begin;
--   select set_config('app.customer', '7', true);    -- true: only until the end of this transaction. The 7 comes from the login, never from the address
--   select * from invoices where id = 121;
--   commit;
