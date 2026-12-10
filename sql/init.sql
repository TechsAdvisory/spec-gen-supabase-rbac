-- spec-gen-supabase-rbac: the framework's own schema. Plain SQL, applied once before generated migrations.
-- It creates only what the framework needs (schema access). App tables are yours.
-- It knows no scope names: scopes are declared in the spec, so adding one never changes this file.

create schema if not exists access;

-- Who the user is: their role. Filled by an administrator or the service role.
create table if not exists access.users (
  user_id uuid primary key references auth.users (id) on delete cascade,
  role    text not null
);

-- The user's concrete values for scopes.
-- One row per value, so a user can have several (e.g. two regions).
create table if not exists access.user_attributes (
  user_id uuid not null references auth.users (id) on delete cascade,
  attr    text not null,   -- e.g. 'tenant'
  value   text not null,   -- e.g. the tenant's id
  primary key (user_id, attr, value)
);

-- What each role may do. Filled only by generated migrations.
create table if not exists access.grants (
  role   text not null,
  action text not null,    -- e.g. 'shipment:read'
  scope  text not null,    -- a scope name from the spec, or 'parent' for child data
  primary key (role, action, scope)
);

-- Nobody reads or writes these tables directly; only the functions below do.
alter table access.users           enable row level security;
alter table access.user_attributes enable row level security;
alter table access.grants          enable row level security;
revoke all on all tables in schema access from anon, authenticated;
grant usage on schema access to authenticated;

-- The functions run as their owner (security definer), because the signed-in user has no access
-- to the tables above. Each one answers only about the signed-in user (auth.uid()).

-- Does my role grant this action with this scope?
create or replace function access.has(act text, sc text) returns boolean
language sql stable security definer set search_path = '' as $$
  select exists (
    select 1 from access.users u
    join access.grants g on g.role = u.role
    where u.user_id = auth.uid() and g.action = act and g.scope = sc
  )
$$;

-- My values for one attribute.
create or replace function access.my(a text) returns text[]
language sql stable security definer set search_path = '' as $$
  select coalesce(array_agg(value), '{}')
  from access.user_attributes
  where user_id = auth.uid() and attr = a
$$;

-- Everything I may do. The app loads this once to decide what to show.
create or replace function access.my_grants() returns table (action text, scope text)
language sql stable security definer set search_path = '' as $$
  select g.action, g.scope from access.users u
  join access.grants g on g.role = u.role
  where u.user_id = auth.uid()
$$;

revoke execute on function access.has(text, text), access.my(text), access.my_grants() from public, anon;
grant  execute on function access.has(text, text), access.my(text), access.my_grants() to authenticated;

-- The access schema is not exposed by the Supabase API. This one wrapper lets the app call
-- supabase.rpc('my_grants') without exposing anything else.
create or replace function public.my_grants() returns table (action text, scope text)
language sql stable set search_path = '' as $$
  select action, scope from access.my_grants()
$$;

revoke execute on function public.my_grants() from public, anon;
grant  execute on function public.my_grants() to authenticated;
