begin;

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

  insert into public.profiles (user_id, last_seen_at)
  values (current_user_id, now())
  on conflict (user_id)
  do update set last_seen_at = excluded.last_seen_at;
end;
$function$;

revoke all on function public.record_my_activity() from public, anon;
grant execute on function public.record_my_activity() to authenticated;

commit;
