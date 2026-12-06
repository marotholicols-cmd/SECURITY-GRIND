begin;

create table if not exists public.profiles (
  user_id uuid primary key references auth.users (id) on delete cascade,
  created_at timestamptz not null default now(),
  last_seen_at timestamptz not null default now()
);

create index if not exists profiles_last_seen_at_idx
  on public.profiles (last_seen_at desc);

alter table public.profiles enable row level security;
revoke all on table public.profiles from anon, authenticated;
grant select on table public.profiles to authenticated;

drop policy if exists profiles_read_self on public.profiles;
create policy profiles_read_self
  on public.profiles
  for select
  to authenticated
  using ((select auth.uid()) = user_id);

create table if not exists public.portal_members (
  user_id uuid primary key references auth.users (id) on delete cascade,
  is_admin boolean not null default false,
  added_at timestamptz not null default now()
);

alter table public.portal_members enable row level security;
revoke all on table public.portal_members from anon, authenticated;

create or replace function public.record_my_activity()
returns void
language plpgsql
security definer
set search_path = ''
as $function$
declare
  current_user_id uuid := auth.uid();
begin
  if current_user_id is null or (auth.jwt() ->> 'aal') is distinct from 'aal2' then
    raise exception 'Verified multi-factor session required'
      using errcode = '42501';
  end if;
  if not exists (
    select 1 from public.portal_members where user_id = current_user_id
  ) then
    raise exception 'Approved portal member required'
      using errcode = '42501';
  end if;

  insert into public.profiles (user_id, last_seen_at)
  values (current_user_id, now())
  on conflict (user_id)
  do update set last_seen_at = excluded.last_seen_at;
end;
$function$;

revoke all on function public.record_my_activity() from public, anon;
grant execute on function public.record_my_activity() to authenticated;

create or replace function public.portal_usage_summary()
returns table (total_profiles bigint, active_users bigint)
language plpgsql
security definer
set search_path = ''
as $function$
declare
  current_user_id uuid := auth.uid();
begin
  if current_user_id is null or (auth.jwt() ->> 'aal') is distinct from 'aal2' then
    raise exception 'Verified multi-factor session required'
      using errcode = '42501';
  end if;
  if not exists (
    select 1 from public.portal_members
    where user_id = current_user_id and is_admin
  ) then
    raise exception 'Portal administrator role required'
      using errcode = '42501';
  end if;

  return query
    select
      count(*)::bigint,
      count(*) filter (where last_seen_at >= now() - interval '5 minutes')
    from public.profiles;
end;
$function$;

revoke all on function public.portal_usage_summary() from public, anon;
grant execute on function public.portal_usage_summary() to authenticated;

commit;
