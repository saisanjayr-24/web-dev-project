create table if not exists public.favourites (
  user_id uuid not null references auth.users(id) on delete cascade,
  player_id integer not null check (player_id >= 0 and player_id < 100000),
  primary key (user_id, player_id)
);

alter table public.favourites enable row level security;
revoke all on table public.favourites from anon;
grant select, insert, delete on table public.favourites to authenticated;

drop policy if exists "Users can read their own favourites" on public.favourites;
create policy "Users can read their own favourites"
  on public.favourites for select to authenticated
  using (auth.uid() = user_id);

drop policy if exists "Users can add their own favourites" on public.favourites;
create policy "Users can add their own favourites"
  on public.favourites for insert to authenticated
  with check (auth.uid() = user_id);

drop policy if exists "Users can remove their own favourites" on public.favourites;
create policy "Users can remove their own favourites"
  on public.favourites for delete to authenticated
  using (auth.uid() = user_id);

create or replace function public.replace_favourites(p_player_ids integer[])
returns integer[]
language plpgsql
security invoker
set search_path = public
as $$
begin
  if auth.uid() is null then
    raise exception 'Authentication required';
  end if;
  if coalesce(array_length(p_player_ids, 1), 0) > 500 then
    raise exception 'Too many favourites';
  end if;
  if exists (
    select 1 from unnest(p_player_ids) as input(player_id)
    where input.player_id < 0 or input.player_id >= 100000
  ) then
    raise exception 'Invalid player id';
  end if;

  delete from public.favourites where user_id = auth.uid();
  insert into public.favourites (user_id, player_id)
  select auth.uid(), input.player_id from unnest(p_player_ids) as input(player_id)
  on conflict do nothing;
  return p_player_ids;
end;
$$;

revoke all on function public.replace_favourites(integer[]) from public, anon;
grant execute on function public.replace_favourites(integer[]) to authenticated;
