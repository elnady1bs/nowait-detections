-- PostgreSQL. Which account may read which table, and is it more than one service? Run it as an administrator: psql -f who_reads_what.sql
-- It only reads the catalog. Look for: one account that reads everything, an account that owns the tables, and BYPASSRLS.
select r.rolname as account,
       count(*) filter (where has_table_privilege(r.oid, c.oid, 'select')) as may_read,
       count(*) as all_tables,
       count(*) filter (where c.relowner = r.oid) as owns,
       case when r.rolsuper then 'superuser' when r.rolbypassrls then 'goes past row security' else '' end as note
from pg_roles r cross join pg_class c join pg_namespace n on n.oid = c.relnamespace
where r.rolcanlogin and c.relkind in ('r', 'p') and n.nspname not in ('pg_catalog', 'information_schema')
group by r.oid, r.rolname, r.rolsuper, r.rolbypassrls
order by may_read desc, account;
