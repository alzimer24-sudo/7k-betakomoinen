-- Da installare dopo iscrizione-genitori-adesioni-condivise.sql.
-- Il ruolo Atleta resta distinto, non viene collegato come genitore.
grant select on public.atleta_account_7k to authenticated;
create policy "7k atleta legge solo il proprio collegamento" on public.atleta_account_7k for select to authenticated
using (utente_id=(select auth.uid()) and exists(select 1 from public.profili p where p.id=(select auth.uid()) and p.ruolo='atleta'));
create policy "7k atleta legge la propria scheda operativa" on public.atleti for select to authenticated
using (exists(select 1 from public.atleta_account_7k aa where aa.utente_id=(select auth.uid()) and aa.atleta_id=atleti.id));
create policy "7k atleta legge il proprio calendario" on public.allenamenti for select to authenticated
using (exists(select 1 from public.atleta_account_7k aa join public.atleti a on a.id=aa.atleta_id where aa.utente_id=(select auth.uid()) and a.gruppo_id=allenamenti.gruppo_id));
create policy "7k atleta legge le proprie presenze" on public.presenze_allenamenti for select to authenticated
using (exists(select 1 from public.atleta_account_7k aa where aa.utente_id=(select auth.uid()) and aa.atleta_id=presenze_allenamenti.atleta_id));
create policy "7k atleta legge la propria adesione condivisa" on public.risposte_allenamenti for select to authenticated
using (exists(select 1 from public.atleta_account_7k aa where aa.utente_id=(select auth.uid()) and aa.atleta_id=risposte_allenamenti.atleta_id));
create policy "7k atleta inserisce la propria adesione" on public.risposte_allenamenti for insert to authenticated
with check (genitore_id=(select auth.uid()) and exists(select 1 from public.atleta_account_7k aa join public.atleti a on a.id=aa.atleta_id join public.allenamenti al on al.gruppo_id=a.gruppo_id where aa.utente_id=(select auth.uid()) and aa.atleta_id=risposte_allenamenti.atleta_id and al.id=risposte_allenamenti.allenamento_id));
create policy "7k atleta modifica la propria adesione" on public.risposte_allenamenti for update to authenticated
using (exists(select 1 from public.atleta_account_7k aa where aa.utente_id=(select auth.uid()) and aa.atleta_id=risposte_allenamenti.atleta_id))
with check (genitore_id=(select auth.uid()) and exists(select 1 from public.atleta_account_7k aa join public.atleti a on a.id=aa.atleta_id join public.allenamenti al on al.gruppo_id=a.gruppo_id where aa.utente_id=(select auth.uid()) and aa.atleta_id=risposte_allenamenti.atleta_id and al.id=risposte_allenamenti.allenamento_id));
create policy "7k atleta legge le proprie trasferte condivise" on public.adesioni_uscite_extra for select to authenticated
using (exists(select 1 from public.atleta_account_7k aa where aa.utente_id=(select auth.uid()) and aa.atleta_id=adesioni_uscite_extra.atleta_id));
create policy "7k atleta inserisce la propria trasferta" on public.adesioni_uscite_extra for insert to authenticated
with check (genitore_id=(select auth.uid()) and exists(select 1 from public.atleta_account_7k aa join public.atleti a on a.id=aa.atleta_id join public.uscite u on u.stagione_id=a.stagione_id where aa.utente_id=(select auth.uid()) and aa.atleta_id=adesioni_uscite_extra.atleta_id and u.id=adesioni_uscite_extra.uscita_id));
create policy "7k atleta modifica la propria trasferta" on public.adesioni_uscite_extra for update to authenticated
using (exists(select 1 from public.atleta_account_7k aa where aa.utente_id=(select auth.uid()) and aa.atleta_id=adesioni_uscite_extra.atleta_id))
with check (genitore_id=(select auth.uid()) and exists(select 1 from public.atleta_account_7k aa join public.atleti a on a.id=aa.atleta_id join public.uscite u on u.stagione_id=a.stagione_id where aa.utente_id=(select auth.uid()) and aa.atleta_id=adesioni_uscite_extra.atleta_id and u.id=adesioni_uscite_extra.uscita_id));
-- Nessun nuovo permesso su quote, rate, versamenti, dati di fratelli o contatti.
-- Impedisce di trasformare una risposta esistente in una risposta per un altro evento/atleta.
-- Timestamp del server, non controllato dal dispositivo. Le modifiche concorrenti sono rilevate dal client.
create schema if not exists settek_private;
revoke all on schema settek_private from public,anon,authenticated;
create function settek_private.proteggi_adesione_7k() returns trigger
language plpgsql security invoker set search_path='' as $$
begin
 if tg_op='UPDATE' then
   if new.id is distinct from old.id or new.atleta_id is distinct from old.atleta_id
   or (to_jsonb(new)->>'allenamento_id') is distinct from (to_jsonb(old)->>'allenamento_id')
   or (to_jsonb(new)->>'uscita_id') is distinct from (to_jsonb(old)->>'uscita_id') then
     raise exception 'Evento e atleta non sono modificabili';
   end if;
 end if;
 new.aggiornato_il=clock_timestamp();
 return new;
end $$;
revoke all on function settek_private.proteggi_adesione_7k() from public,anon,authenticated;
create trigger settek_adesione_identita_7k before insert or update on public.risposte_allenamenti
for each row execute function settek_private.proteggi_adesione_7k();
create trigger settek_extra_identita_7k before insert or update on public.adesioni_uscite_extra
for each row execute function settek_private.proteggi_adesione_7k();
-- Storico immutabile tramite il client. Non si altera il contenuto delle adesioni esistenti.
create table public.storico_adesioni_7k (
 id bigint generated always as identity primary key,
 origine text not null check(origine in ('risposte_allenamenti','adesioni_uscite_extra')),
 evento_id uuid not null, atleta_id uuid not null, autore_id uuid,
 risposta_precedente text, risposta_nuova text not null,
 trasporto_precedente boolean, trasporto_nuovo boolean,
 registrato_il timestamptz not null default clock_timestamp()
);
alter table public.storico_adesioni_7k enable row level security;
revoke all on public.storico_adesioni_7k from public,anon,authenticated;
grant select on public.storico_adesioni_7k to authenticated;
create policy "7k segreteria consulta storico adesioni" on public.storico_adesioni_7k for select to authenticated using(public.utente_segreteria());
create function settek_private.registra_storico_adesione_7k() returns trigger
language plpgsql security definer set search_path='' as $$
declare v_old jsonb; v_new jsonb:=to_jsonb(new);
begin
 if tg_op='UPDATE' then
  v_old:=to_jsonb(old);
  if old.risposta is not distinct from new.risposta and (v_old->>'usa_trasporto') is not distinct from (v_new->>'usa_trasporto') then return new; end if;
 end if;
 insert into public.storico_adesioni_7k(origine,evento_id,atleta_id,autore_id,risposta_precedente,risposta_nuova,trasporto_precedente,trasporto_nuovo)
 values(tg_table_name,coalesce(v_new->>'allenamento_id',v_new->>'uscita_id')::uuid,new.atleta_id,auth.uid(),v_old->>'risposta',new.risposta,(v_old->>'usa_trasporto')::boolean,(v_new->>'usa_trasporto')::boolean);
 return new;
end $$;
revoke all on function settek_private.registra_storico_adesione_7k() from public,anon,authenticated;
create trigger settek_adesione_storico_7k after insert or update on public.risposte_allenamenti
for each row execute function settek_private.registra_storico_adesione_7k();
create trigger settek_extra_storico_7k after insert or update on public.adesioni_uscite_extra
for each row execute function settek_private.registra_storico_adesione_7k();

-- L'atleta legge il saldo della propria scheda, usando lo stesso conteggio esistente.
create policy "7k atleta legge propria dotazione" on public.dotazioni_allenamenti_7k for select to authenticated
using (exists(select 1 from public.atleta_account_7k aa where aa.utente_id=(select auth.uid()) and aa.atleta_id=dotazioni_allenamenti_7k.atleta_id));
create or replace view public.saldo_allenamenti_7k with (security_invoker=true) as
select c.atleta_id,c.stagione_id,d.uscite_acquistate,c.uscite_utilizzate,c.assenze,c.appelli_registrati,d.uscite_acquistate-c.uscite_utilizzate as uscite_residue
from public.conteggio_allenamenti_7k c left join public.dotazioni_allenamenti_7k d on d.atleta_id=c.atleta_id
where public.utente_segreteria() or public.utente_direttivo() or exists(select 1 from public.genitori_atleti ga where ga.genitore_id=auth.uid() and ga.atleta_id=c.atleta_id)
or exists(select 1 from public.atleta_account_7k aa where aa.utente_id=auth.uid() and aa.atleta_id=c.atleta_id);
