-- FCM: solo il servizio backend può leggere i token o gestire la coda.
create extension if not exists pg_cron;
create extension if not exists pg_net;
create table public.dispositivi_push_7k(
 token text primary key check(length(token) between 20 and 4096),
 utente_id uuid not null references public.profili(id) on delete cascade,
 piattaforma text not null check(piattaforma in ('android','web')),
 app text not null check(app in ('club','coach','segreteria','web')),
 registrato_il timestamptz not null default now(),
 aggiornato_il timestamptz not null default now()
);
create index dispositivi_push_7k_uid on public.dispositivi_push_7k(utente_id,aggiornato_il desc);
alter table public.dispositivi_push_7k enable row level security;
revoke all on public.dispositivi_push_7k from public,anon,authenticated;
grant all on public.dispositivi_push_7k to service_role;
alter table public.notifiche_7k add column push_stato text not null default 'attesa' check(push_stato in ('attesa','invio','inviata','saltata','errore')),
 add column push_tentativi int not null default 0,
 add column push_prossimo timestamptz not null default now();
update public.notifiche_7k set push_stato='saltata';
create index notifiche_push_coda_7k on public.notifiche_7k(push_prossimo) where push_stato in ('attesa','invio');
create table settek_private.push_config_7k(id boolean primary key default true check(id), token text not null, ultimo_test timestamptz, esito text);
revoke all on settek_private.push_config_7k from public,anon,authenticated;
insert into settek_private.push_config_7k(token) values(gen_random_uuid()::text||gen_random_uuid()::text);
create function public.settek_push_worker_auth_7k(p_token text) returns boolean language sql security definer set search_path='' as $$
 select exists(select 1 from settek_private.push_config_7k where token=p_token);
$$;
revoke all on function public.settek_push_worker_auth_7k(text) from public,anon,authenticated;
grant execute on function public.settek_push_worker_auth_7k(text) to service_role;
create function public.settek_push_health_7k(p_esito text) returns void language sql security definer set search_path='' as $$
 update settek_private.push_config_7k set ultimo_test=now(),esito=left(p_esito,100);
$$;
revoke all on function public.settek_push_health_7k(text) from public,anon,authenticated;
grant execute on function public.settek_push_health_7k(text) to service_role;
create function public.settek_push_claim_7k() returns table(id uuid,token text,app text,tentativi int) language plpgsql security invoker set search_path='' as $$
begin
 update public.notifiche_7k n set push_stato='saltata'
 where n.push_stato in ('attesa','invio') and n.push_prossimo<=now() and (
 n.letta_il is not null or n.creata_il<now()-interval '1 day' or n.push_tentativi>=3
 or exists(select 1 from public.preferenze_notifiche_7k p where p.utente_id=n.utente_id and
 (not p.push_attive or n.categoria=any(p.categorie_disattivate) or
 (p.silenzio_da is not null and case when p.silenzio_da<p.silenzio_a then (now() at time zone 'Europe/Rome')::time>=p.silenzio_da and (now() at time zone 'Europe/Rome')::time<p.silenzio_a else (now() at time zone 'Europe/Rome')::time>=p.silenzio_da or (now() at time zone 'Europe/Rome')::time<p.silenzio_a end)))
 or not exists(select 1 from public.dispositivi_push_7k d where d.utente_id=n.utente_id and d.registrato_il<=n.creata_il and d.aggiornato_il>now()-interval '60 days'));
 return query
 with c as (select n.id from public.notifiche_7k n where n.push_stato in ('attesa','invio') and n.push_prossimo<=now() order by n.creata_il limit 15 for update skip locked),
 u as (update public.notifiche_7k n set push_stato='invio',push_tentativi=n.push_tentativi+1,push_prossimo=now()+interval '3 minutes' from c where n.id=c.id returning n.id,n.utente_id,n.creata_il,n.push_tentativi)
 select u.id,d.token,d.app,u.push_tentativi from u cross join lateral (select x.token,x.app from public.dispositivi_push_7k x where x.utente_id=u.utente_id and x.registrato_il<=u.creata_il and x.aggiornato_il>now()-interval '60 days' order by x.aggiornato_il desc,x.token limit 1) d;
end $$;
revoke all on function public.settek_push_claim_7k() from public,anon,authenticated;
grant execute on function public.settek_push_claim_7k() to service_role;
grant select,update on public.notifiche_7k to service_role;
-- Il token del worker resta sul database; il job non contiene credenziali.
create function settek_private.push_tick_7k() returns bigint language sql security definer set search_path='' as $$
 select net.http_post(url:='https://kfznxbkmtiuwfkfjywpp.supabase.co/functions/v1/push-7k',headers:=jsonb_build_object('Content-Type','application/json','x-7k-worker',token),body:='{"action":"worker"}'::jsonb,timeout_milliseconds:=10000) from settek_private.push_config_7k;
$$;
revoke all on function settek_private.push_tick_7k() from public,anon,authenticated;
