-- One database account for each service, and the database itself looks which customer is asked for. PostgreSQL. Tried in lab/trusting-services.
-- Example names: change them. Never put a real password into this file.
create role orders_api login password 'orders';
create role pictures_app login password 'pictures';
revoke all on all tables in schema public from public;
grant select on orders to orders_api;
grant select on pictures to pictures_app;
-- Without a customer the table looks empty. The owner of a table and a superuser are not stopped by this, so no service may be one of them.
alter table orders enable row level security;
create policy only_this_customer on orders for select to orders_api using (customer = nullif(current_setting('app.customer', true), '')::int);
-- The old shared account must go on working in the lab, so it keeps its way. In your house, remove it in the last step.
do $$ begin if exists (select from pg_roles where rolname = 'app') then create policy old_shared_account on orders for select to app using (true); end if; end $$;
