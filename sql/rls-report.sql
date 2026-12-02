-- supabase-rls-audit: owner-side report.
-- Paste into Supabase Dashboard > SQL Editor and click Run. Read-only; changes nothing.
-- One result table, worst first. The CLI shows what a stranger sees; this shows why.
--
-- severity  CRITICAL  RLS off and the public key can read the table
--           HIGH      a policy lets everyone in (using (true), or only "is logged in": anyone can sign up)
--           MEDIUM    RLS off but the public key has no access; public buckets; security definer functions
--           INFO      RLS on with no policies (the API sees nothing; fine if only your server uses it)
--           OK        RLS on with policies that are not obviously open (still read them once)

with tbl as (
  select c.oid,
         c.relname as name,
         c.relrowsecurity as rls,
         has_table_privilege('anon', c.oid, 'SELECT') or has_table_privilege('authenticated', c.oid, 'SELECT') as api_can_read,
         (select count(*) from pg_policies p where p.schemaname = 'public' and p.tablename = c.relname) as policies
  from pg_class c
  join pg_namespace n on n.oid = c.relnamespace
  where n.nspname = 'public' and c.relkind in ('r', 'p')
),
open_policy as (
  select p.tablename, p.policyname, p.cmd, coalesce(p.qual, p.with_check) as expr
  from pg_policies p
  where p.schemaname = 'public'
    and (coalesce(p.qual, '') in ('true', '(true)')
      or coalesce(p.with_check, '') in ('true', '(true)')
      or coalesce(p.qual, '') ilike '%auth.role()%'
      or coalesce(p.with_check, '') ilike '%auth.role()%')
),
report as (
  select 1 as rank, 'CRITICAL' as severity, name as object,
         'RLS is off and the public key can read every row' as issue,
         format('alter table public.%I enable row level security; then add policies scoped to auth.uid()', name) as fix
  from tbl where not rls and api_can_read
  union all
  select 2, 'HIGH', tablename || ' (policy "' || policyname || '")',
         format('Lets everyone %s: %s', lower(cmd), expr),
         format('drop policy %I on public.%I; then write one scoped to auth.uid()', policyname, tablename)
  from open_policy
  union all
  select 3, 'MEDIUM', name,
         'RLS is off (the public key has no access today, but one GRANT exposes it)',
         format('alter table public.%I enable row level security;', name)
  from tbl where not rls and not api_can_read
  union all
  select 3, 'MEDIUM', 'bucket ' || b.name,
         'Public storage bucket: every file in it can be downloaded by URL',
         'Make it private and serve files with signed URLs, unless it only holds public images'
  from storage.buckets b where b.public
  union all
  select 3, 'MEDIUM', 'function ' || p.proname || '(' || pg_get_function_identity_arguments(p.oid) || ')',
         'SECURITY DEFINER function in public: runs with the owner''s rights and ignores RLS',
         'Make it security invoker, or move it out of the public schema'
  from pg_proc p join pg_namespace n on n.oid = p.pronamespace
  where n.nspname = 'public' and p.prosecdef
  union all
  select 4, 'INFO', name,
         'RLS on with no policies: the API cannot read or write it',
         'Fine if only your server uses it; add policies if the app needs it'
  from tbl where rls and policies = 0
  union all
  select 5, 'OK', name,
         format('RLS on with %s %s', policies, case when policies = 1 then 'policy' else 'policies' end),
         ''
  from tbl where rls and policies > 0 and name not in (select tablename from open_policy)
)
select severity, object, issue, fix
from report
order by rank, object;
