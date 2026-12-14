-- Centro notifiche 7K. Nessuna notifica retroattiva. Push esterne non attive.
create table public.notifiche_7k (
 id uuid primary key default gen_random_uuid(),
 utente_id uuid not null references public.profili(id) on delete cascade,
 categoria text not null check(categoria in ('allenamenti','trasferte','modifiche','adesioni','trasporto','comunicazioni','video','promemoria','assegnazioni')),
 titolo text not null,
 messaggio text not null,
 origine text not null,
 evento_id uuid,
 atleta_id uuid,
 creata_il timestamptz not null default now(),
 letta_il timestamptz
);
create index notifiche_7k_utente_data on public.notifiche_7k(utente_id,creata_il desc);
create index notifiche_7k_non_lette on public.notifiche_7k(utente_id) where letta_il is null;
alter table public.notifiche_7k enable row level security;
revoke all on public.notifiche_7k from public,anon,authenticated;
grant select,update(letta_il) on public.notifiche_7k to authenticated;
grant all on public.notifiche_7k to service_role;
create policy "7k notifiche personali" on public.notifiche_7k for select to authenticated using (utente_id=(select auth.uid()));
create policy "7k lettura personale" on public.notifiche_7k for update to authenticated using (utente_id=(select auth.uid())) with check (utente_id=(select auth.uid()));
create table public.preferenze_notifiche_7k(
 utente_id uuid primary key references public.profili(id) on delete cascade default auth.uid(),
 push_attive boolean not null default true,
 categorie_disattivate text[] not null default '{}',
 silenzio_da time,
 silenzio_a time,
 check(categorie_disattivate <@ array['allenamenti','trasferte','modifiche','adesioni','trasporto','comunicazioni','video','promemoria','assegnazioni']::text[]),
 check((silenzio_da is null and silenzio_a is null) or (silenzio_da is not null and silenzio_a is not null and silenzio_da<>silenzio_a))
);
alter table public.preferenze_notifiche_7k enable row level security;
revoke all on public.preferenze_notifiche_7k from public,anon,authenticated;
grant select,insert,update(push_attive,categorie_disattivate,silenzio_da,silenzio_a) on public.preferenze_notifiche_7k to authenticated;
grant all on public.preferenze_notifiche_7k to service_role;
create policy "7k preferenze proprie" on public.preferenze_notifiche_7k for select to authenticated using (utente_id=(select auth.uid()));
create policy "7k preferenze inserisci" on public.preferenze_notifiche_7k for insert to authenticated with check (utente_id=(select auth.uid()));
create policy "7k preferenze modifica" on public.preferenze_notifiche_7k for update to authenticated using (utente_id=(select auth.uid())) with check (utente_id=(select auth.uid()));

create function settek_private.notifica_evento_7k() returns trigger
language plpgsql security definer set search_path='' as $fn$
declare
 j jsonb; o jsonb; v_attore uuid:=auth.uid(); v_evento uuid; v_atleta uuid; v_gruppo uuid; v_stagione uuid;
 v_categoria text; v_titolo text; v_msg text; v_nome text; v_dest text:='tutti'; v_data date; v_ora text;
 v_risposta boolean:=false; v_trasporto boolean:=false; v_old_trasporto text; v_new_trasporto text;
begin
 if tg_op='DELETE' then j:=to_jsonb(old); else j:=to_jsonb(new); end if;
 if tg_op='UPDATE' then o:=to_jsonb(old); end if;
 v_evento:=(j->>'id')::uuid;
 if tg_table_name='allenamenti' then
  if tg_op='UPDATE' and (j-'creato_il')=(o-'creato_il') then return new; end if;
  v_gruppo:=(j->>'gruppo_id')::uuid;
  select stagione_id into v_stagione from public.gruppi where id=v_gruppo;
  v_data:=(j->>'data')::date; v_ora:=left(j->>'ora',5);
  v_categoria:=case when tg_op='INSERT' then 'allenamenti' else 'modifiche' end;
  v_titolo:=case tg_op when 'INSERT' then 'Nuovo allenamento' when 'DELETE' then 'Allenamento annullato' else 'Allenamento modificato' end;
  v_msg:=concat_ws(' · ',to_char(v_data,'DD/MM/YYYY'),v_ora,nullif(j->>'luogo',''));
 elsif tg_table_name='uscite' then
  if tg_op='UPDATE' and (j-'creata_il')=(o-'creata_il') then return new; end if;
  v_stagione:=(j->>'stagione_id')::uuid; v_data:=(j->>'data_uscita')::date;
  v_categoria:=case when tg_op='INSERT' then 'trasferte' else 'modifiche' end;
  v_titolo:=case tg_op when 'INSERT' then 'Nuova gara o trasferta' when 'DELETE' then 'Trasferta annullata' else 'Trasferta modificata' end;
  v_msg:=concat_ws(' · ',j->>'titolo',to_char(v_data,'DD/MM/YYYY'),left(j->>'ora_ritrovo',5),j->>'luogo');
 elsif tg_table_name in ('comunicazioni','materiali') then
  v_stagione:=(j->>'stagione_id')::uuid; v_gruppo:=(j->>'gruppo_id')::uuid;
  v_categoria:=case when tg_table_name='comunicazioni' then 'comunicazioni' else 'video' end;
  v_titolo:=case when tg_table_name='comunicazioni' then 'Nuova comunicazione' else 'Nuovo materiale tecnico' end;
  v_msg:=j->>'titolo'; v_dest:=coalesce(j->>'destinatari','tutti');
 elsif tg_table_name in ('risposte_allenamenti','adesioni_uscite_extra','prenotazioni_pulmini') then
  v_atleta:=(j->>'atleta_id')::uuid; v_risposta:=true;
  select gruppo_id,stagione_id,concat_ws(' ',nome,cognome) into v_gruppo,v_stagione,v_nome from public.atleti where id=v_atleta;
  if tg_table_name='risposte_allenamenti' then
   if tg_op='UPDATE' and j->>'risposta' is not distinct from o->>'risposta' then return new; end if;
   v_evento:=(j->>'allenamento_id')::uuid;
   select data into v_data from public.allenamenti where id=v_evento;
   v_msg:='Allenamento';
  elsif tg_table_name='adesioni_uscite_extra' then
   if tg_op='UPDATE' and j->>'risposta' is not distinct from o->>'risposta' and j->>'usa_trasporto' is not distinct from o->>'usa_trasporto' then return new; end if;
   v_evento:=(j->>'uscita_id')::uuid;
   select data_uscita,titolo into v_data,v_msg from public.uscite where id=v_evento;
   v_trasporto:=tg_op='UPDATE' and j->>'risposta' is not distinct from o->>'risposta' and j->>'usa_trasporto' is distinct from o->>'usa_trasporto';
  else
   if tg_op='UPDATE' and j->>'stato' is not distinct from o->>'stato' then return new; end if;
   select u.id,u.data_uscita,u.titolo into v_evento,v_data,v_msg from public.pulmini p join public.uscite u on u.id=p.uscita_id where p.id=(j->>'pulmino_id')::uuid;
   v_trasporto:=true;
  end if;
  v_categoria:=case when v_trasporto then 'trasporto' else 'adesioni' end;
  v_titolo:=case when v_trasporto then case when tg_op='DELETE' or j->>'usa_trasporto'='false' then 'Rinuncia trasporto' else 'Variazione trasporto' end
   when tg_op='DELETE' or j->>'risposta'='non_partecipo' then 'Disdetta atleta' else 'Adesione atleta' end;
  v_msg:=concat_ws(' · ',v_nome,v_msg,to_char(v_data,'DD/MM/YYYY'),case when tg_table_name='adesioni_uscite_extra' and j->>'risposta'='partecipo' then case when j->>'usa_trasporto'='true' then 'Richiede pulmino' else 'Trasporto autonomo' end when tg_table_name='prenotazioni_pulmini' and tg_op<>'DELETE' then j->>'stato' end);
 else
  return null;
 end if;
 -- Non inviare modifiche a eventi passati o stagioni archiviate; nessun avviso durante cancellazioni a cascata.
 if v_data is not null and v_data<(now() at time zone 'Europe/Rome')::date then return null; end if;
 if v_stagione is null or not exists(select 1 from public.stagioni s where s.id=v_stagione and not s.archiviata) then return null; end if;
 if v_risposta and (v_evento is null or v_data is null) then return null; end if;
 with ruoli as (
  select id as uid,ruolo from public.profili union select utente_id,ruolo from public.profili_ruoli_7k
 ), bambini as (
  select a.id,a.gruppo_id,concat_ws(' ',a.nome,a.cognome) nome from public.atleti a
  where a.stagione_id=v_stagione and (v_gruppo is null or a.gruppo_id=v_gruppo) and (not v_risposta or a.id=v_atleta)
 ), destinatari as (
  select r.uid,null::text figlio from ruoli r where r.ruolo='segreteria'
  union all
  select r.uid,null from ruoli r where r.ruolo='direttivo' and tg_table_name='comunicazioni' and v_dest in ('tutti','direttivo')
  union all
  select r.uid,null from ruoli r where r.ruolo='allenatore' and v_dest in ('tutti','allenatori') and (
   (not v_risposta and exists(select 1 from public.allenatori_gruppi ag join public.gruppi g on g.id=ag.gruppo_id where ag.allenatore_id=r.uid and g.stagione_id=v_stagione and (v_gruppo is null or g.id=v_gruppo)))
   or (v_risposta and exists(select 1 from public.allenatori_gruppi ag where ag.allenatore_id=r.uid and ag.gruppo_id=v_gruppo))
   or exists(select 1 from public.allenatori_atleti aa join bambini b on b.id=aa.atleta_id where aa.allenatore_id=r.uid)
  )
  union all
  select r.uid,b.nome from ruoli r join public.genitori_atleti ga on ga.genitore_id=r.uid join bambini b on b.id=ga.atleta_id
   where r.ruolo='genitore' and v_dest in ('tutti','genitori') and not v_risposta
  union all
  select r.uid,b.nome from ruoli r join public.atleta_account_7k aa on aa.utente_id=r.uid join bambini b on b.id=aa.atleta_id
   where r.ruolo='atleta' and v_dest in ('tutti','genitori') and not v_risposta
 )
 insert into public.notifiche_7k(utente_id,categoria,titolo,messaggio,origine,evento_id,atleta_id)
 select d.uid,v_categoria,v_titolo,concat_ws(' · ',v_msg,string_agg(distinct d.figlio,', ' order by d.figlio)),tg_table_name,v_evento,v_atleta
 from destinatari d where d.uid is distinct from v_attore group by d.uid;
 return null;
end
$fn$;
revoke all on function settek_private.notifica_evento_7k() from public,anon,authenticated;
create trigger notifica_7k after insert or update or delete on public.allenamenti for each row execute function settek_private.notifica_evento_7k();
create trigger notifica_7k after insert or update or delete on public.uscite for each row execute function settek_private.notifica_evento_7k();
create trigger notifica_7k after insert or update or delete on public.risposte_allenamenti for each row execute function settek_private.notifica_evento_7k();
create trigger notifica_7k after insert or update or delete on public.adesioni_uscite_extra for each row execute function settek_private.notifica_evento_7k();
create trigger notifica_7k after insert or update or delete on public.prenotazioni_pulmini for each row execute function settek_private.notifica_evento_7k();
create trigger notifica_7k after insert on public.comunicazioni for each row execute function settek_private.notifica_evento_7k();
create trigger notifica_7k after insert on public.materiali for each row execute function settek_private.notifica_evento_7k();
