-- Accesso minimo ai dati Auth: il backend non riceve privilegi diretti sulla tabella auth.users.
grant usage on schema settek_private to service_role;
create function settek_private.account_da_email_7k(p_email text)
returns uuid language sql stable security definer set search_path='' as $$
 select id from auth.users where lower(email)=lower(btrim(p_email)) and deleted_at is null limit 1
$$;
revoke all on function settek_private.account_da_email_7k(text) from public,anon,authenticated;
grant execute on function settek_private.account_da_email_7k(text) to service_role;
-- Ruoli supplementari adulti: una sola identita Auth, ruolo principale invariato.
create table public.profili_ruoli_7k(
 utente_id uuid not null references public.profili(id) on delete cascade,
 ruolo text not null check(ruolo in ('genitore','allenatore','autista','direttivo')),
 creato_il timestamptz not null default now(), primary key(utente_id,ruolo)
);
alter table public.profili_ruoli_7k enable row level security;
revoke all on public.profili_ruoli_7k from public,anon,authenticated;
grant select on public.profili_ruoli_7k to authenticated;
grant select,insert,delete on public.profili_ruoli_7k to service_role;
create policy "7k leggi ruoli autorizzati" on public.profili_ruoli_7k for select to authenticated using(utente_id=(select auth.uid()) or public.utente_segreteria());
create function public.settek_ruoli_account_7k() returns text[]
language sql stable security invoker set search_path='' as $$
 select coalesce(array_agg(distinct r),'{}'::text[]) from (
 select ruolo r from public.profili where id=(select auth.uid())
 union select ruolo from public.profili_ruoli_7k where utente_id=(select auth.uid())
 ) x;
$$;
revoke all on function public.settek_ruoli_account_7k() from public,anon;
grant execute on function public.settek_ruoli_account_7k() to authenticated;
alter policy "7k coach legge pulmino per atleta assegnato" on "public"."adesioni_uscite_extra" using (((EXISTS ( SELECT 1
   FROM profili p
  WHERE ((p.id = auth.uid()) AND ((p.ruolo = 'allenatore'::text OR EXISTS (SELECT 1 FROM public.profili_ruoli_7k rr WHERE rr.utente_id=p.id AND rr.ruolo='allenatore')))))) AND ((EXISTS ( SELECT 1
   FROM allenatori_atleti aa
  WHERE ((aa.allenatore_id = auth.uid()) AND (aa.atleta_id = adesioni_uscite_extra.atleta_id)))) OR (EXISTS ( SELECT 1
   FROM (atleti a
     JOIN allenatori_gruppi ag ON ((ag.gruppo_id = a.gruppo_id)))
  WHERE ((a.id = adesioni_uscite_extra.atleta_id) AND (ag.allenatore_id = auth.uid())))))));
alter policy "7k coach individuali legge calendario" on "public"."allenamenti" using (((EXISTS ( SELECT 1
   FROM profili pr
  WHERE ((pr.id = ( SELECT auth.uid() AS uid)) AND ((pr.ruolo = 'allenatore'::text OR EXISTS (SELECT 1 FROM public.profili_ruoli_7k rr WHERE rr.utente_id=pr.id AND rr.ruolo='allenatore')))))) AND (EXISTS ( SELECT 1
   FROM (allenatori_atleti aa
     JOIN atleti a ON ((a.id = aa.atleta_id)))
  WHERE ((aa.allenatore_id = ( SELECT auth.uid() AS uid)) AND (a.gruppo_id = allenamenti.gruppo_id))))));
alter policy "7k coach crea comunicazioni gruppo" on "public"."comunicazioni" with check (((autore_id = auth.uid()) AND (destinatari = 'tutti'::text) AND (gruppo_id IS NOT NULL) AND (EXISTS ( SELECT 1
   FROM profili p
  WHERE ((p.id = auth.uid()) AND ((p.ruolo = 'allenatore'::text OR EXISTS (SELECT 1 FROM public.profili_ruoli_7k rr WHERE rr.utente_id=p.id AND rr.ruolo='allenatore')))))) AND (EXISTS ( SELECT 1
   FROM ((allenatori_gruppi ag
     JOIN gruppi g ON ((g.id = ag.gruppo_id)))
     JOIN stagioni s ON ((s.id = g.stagione_id)))
  WHERE ((ag.allenatore_id = auth.uid()) AND (g.id = comunicazioni.gruppo_id) AND (g.stagione_id = comunicazioni.stagione_id) AND (NOT s.archiviata))))));
alter policy "Utenti leggono comunicazioni destinate al proprio ruolo" on "public"."comunicazioni" using ((EXISTS ( SELECT 1
   FROM profili p
  WHERE ((p.id = ( SELECT auth.uid() AS uid)) AND ((comunicazioni.destinatari = 'tutti'::text) OR ((comunicazioni.destinatari = p.ruolo OR EXISTS (SELECT 1 FROM public.profili_ruoli_7k rr WHERE rr.utente_id=p.id AND (rr.ruolo=comunicazioni.destinatari OR (rr.ruolo='allenatore' AND comunicazioni.destinatari='allenatori'))))) OR ((comunicazioni.destinatari = 'genitori'::text) AND ((p.ruolo = 'genitore'::text OR EXISTS (SELECT 1 FROM public.profili_ruoli_7k rr WHERE rr.utente_id=p.id AND rr.ruolo='genitore')))))))));
alter policy "Genitore inserisce i propri contatti" on "public"."contatti_genitori" with check (((genitore_id = ( SELECT auth.uid() AS uid)) AND (EXISTS ( SELECT 1
   FROM profili p
  WHERE ((p.id = ( SELECT auth.uid() AS uid)) AND ((p.ruolo = 'genitore'::text OR EXISTS (SELECT 1 FROM public.profili_ruoli_7k rr WHERE rr.utente_id=p.id AND rr.ruolo='genitore'))))))));
alter policy "Genitore modifica i propri contatti" on "public"."contatti_genitori" using (((genitore_id = ( SELECT auth.uid() AS uid)) AND (EXISTS ( SELECT 1
   FROM profili p
  WHERE ((p.id = ( SELECT auth.uid() AS uid)) AND ((p.ruolo = 'genitore'::text OR EXISTS (SELECT 1 FROM public.profili_ruoli_7k rr WHERE rr.utente_id=p.id AND rr.ruolo='genitore')))))))) with check ((genitore_id = ( SELECT auth.uid() AS uid)));
alter policy "7k coach pubblica video gruppo" on "public"."materiali" with check (((tipo = 'video'::text) AND (gruppo_id IS NOT NULL) AND (file_path IS NOT NULL) AND (split_part(file_path, '/'::text, 1) = (auth.uid())::text) AND (split_part(file_path, '/'::text, 2) = (gruppo_id)::text) AND (url = ('https://kfznxbkmtiuwfkfjywpp.supabase.co/storage/v1/object/authenticated/video-7k/'::text || file_path)) AND (EXISTS ( SELECT 1
   FROM profili p
  WHERE ((p.id = auth.uid()) AND ((p.ruolo = 'allenatore'::text OR EXISTS (SELECT 1 FROM public.profili_ruoli_7k rr WHERE rr.utente_id=p.id AND rr.ruolo='allenatore')))))) AND (EXISTS ( SELECT 1
   FROM ((allenatori_gruppi ag
     JOIN gruppi g ON ((g.id = ag.gruppo_id)))
     JOIN stagioni s ON ((s.id = g.stagione_id)))
  WHERE ((ag.allenatore_id = auth.uid()) AND (g.id = materiali.gruppo_id) AND (g.stagione_id = materiali.stagione_id) AND (NOT s.archiviata))))));
alter policy "Allenatore legge materiali dei propri gruppi" on "public"."materiali" using (((EXISTS ( SELECT 1
   FROM profili p
  WHERE ((p.id = ( SELECT auth.uid() AS uid)) AND ((p.ruolo = 'allenatore'::text OR EXISTS (SELECT 1 FROM public.profili_ruoli_7k rr WHERE rr.utente_id=p.id AND rr.ruolo='allenatore')))))) AND ((gruppo_id IS NULL) OR (EXISTS ( SELECT 1
   FROM allenatori_gruppi ag
  WHERE ((ag.gruppo_id = materiali.gruppo_id) AND (ag.allenatore_id = ( SELECT auth.uid() AS uid))))))));
alter policy "Genitore legge materiali dei propri figli" on "public"."materiali" using (((EXISTS ( SELECT 1
   FROM profili p
  WHERE ((p.id = ( SELECT auth.uid() AS uid)) AND ((p.ruolo = 'genitore'::text OR EXISTS (SELECT 1 FROM public.profili_ruoli_7k rr WHERE rr.utente_id=p.id AND rr.ruolo='genitore')))))) AND (EXISTS ( SELECT 1
   FROM (genitori_atleti ga
     JOIN atleti a ON ((a.id = ga.atleta_id)))
  WHERE ((ga.genitore_id = ( SELECT auth.uid() AS uid)) AND (a.stagione_id = materiali.stagione_id) AND ((materiali.gruppo_id IS NULL) OR (a.gruppo_id = materiali.gruppo_id)))))));
alter policy "7k coach individuali aggiorna presenze" on "public"."presenze_allenamenti" using (((EXISTS ( SELECT 1
   FROM profili pr
  WHERE ((pr.id = ( SELECT auth.uid() AS uid)) AND ((pr.ruolo = 'allenatore'::text OR EXISTS (SELECT 1 FROM public.profili_ruoli_7k rr WHERE rr.utente_id=pr.id AND rr.ruolo='allenatore')))))) AND (EXISTS ( SELECT 1
   FROM ((allenatori_atleti aa
     JOIN atleti a ON ((a.id = aa.atleta_id)))
     JOIN allenamenti al ON ((al.gruppo_id = a.gruppo_id)))
  WHERE ((aa.allenatore_id = ( SELECT auth.uid() AS uid)) AND (aa.atleta_id = presenze_allenamenti.atleta_id) AND (al.id = presenze_allenamenti.allenamento_id)))))) with check (((EXISTS ( SELECT 1
   FROM profili pr
  WHERE ((pr.id = ( SELECT auth.uid() AS uid)) AND ((pr.ruolo = 'allenatore'::text OR EXISTS (SELECT 1 FROM public.profili_ruoli_7k rr WHERE rr.utente_id=pr.id AND rr.ruolo='allenatore')))))) AND (EXISTS ( SELECT 1
   FROM ((allenatori_atleti aa
     JOIN atleti a ON ((a.id = aa.atleta_id)))
     JOIN allenamenti al ON ((al.gruppo_id = a.gruppo_id)))
  WHERE ((aa.allenatore_id = ( SELECT auth.uid() AS uid)) AND (aa.atleta_id = presenze_allenamenti.atleta_id) AND (al.id = presenze_allenamenti.allenamento_id))))));
alter policy "7k coach individuali inserisce presenze" on "public"."presenze_allenamenti" with check (((EXISTS ( SELECT 1
   FROM profili pr
  WHERE ((pr.id = ( SELECT auth.uid() AS uid)) AND ((pr.ruolo = 'allenatore'::text OR EXISTS (SELECT 1 FROM public.profili_ruoli_7k rr WHERE rr.utente_id=pr.id AND rr.ruolo='allenatore')))))) AND (EXISTS ( SELECT 1
   FROM ((allenatori_atleti aa
     JOIN atleti a ON ((a.id = aa.atleta_id)))
     JOIN allenamenti al ON ((al.gruppo_id = a.gruppo_id)))
  WHERE ((aa.allenatore_id = ( SELECT auth.uid() AS uid)) AND (aa.atleta_id = presenze_allenamenti.atleta_id) AND (al.id = presenze_allenamenti.allenamento_id))))));
alter policy "7k coach individuali legge presenze" on "public"."presenze_allenamenti" using (((EXISTS ( SELECT 1
   FROM profili pr
  WHERE ((pr.id = ( SELECT auth.uid() AS uid)) AND ((pr.ruolo = 'allenatore'::text OR EXISTS (SELECT 1 FROM public.profili_ruoli_7k rr WHERE rr.utente_id=pr.id AND rr.ruolo='allenatore')))))) AND (EXISTS ( SELECT 1
   FROM ((allenatori_atleti aa
     JOIN atleti a ON ((a.id = aa.atleta_id)))
     JOIN allenamenti al ON ((al.gruppo_id = a.gruppo_id)))
  WHERE ((aa.allenatore_id = ( SELECT auth.uid() AS uid)) AND (aa.atleta_id = presenze_allenamenti.atleta_id) AND (al.id = presenze_allenamenti.allenamento_id))))));
alter policy "7k coach individuali legge adesioni" on "public"."risposte_allenamenti" using (((EXISTS ( SELECT 1
   FROM profili pr
  WHERE ((pr.id = ( SELECT auth.uid() AS uid)) AND ((pr.ruolo = 'allenatore'::text OR EXISTS (SELECT 1 FROM public.profili_ruoli_7k rr WHERE rr.utente_id=pr.id AND rr.ruolo='allenatore')))))) AND (EXISTS ( SELECT 1
   FROM ((allenatori_atleti aa
     JOIN atleti a ON ((a.id = aa.atleta_id)))
     JOIN allenamenti al ON ((al.gruppo_id = a.gruppo_id)))
  WHERE ((aa.allenatore_id = ( SELECT auth.uid() AS uid)) AND (aa.atleta_id = risposte_allenamenti.atleta_id) AND (al.id = risposte_allenamenti.allenamento_id))))));
alter policy "7k coach crea trasferte stagione assegnata" on "public"."uscite" with check (((autore_id = auth.uid()) AND (EXISTS ( SELECT 1
   FROM profili p
  WHERE ((p.id = auth.uid()) AND ((p.ruolo = 'allenatore'::text OR EXISTS (SELECT 1 FROM public.profili_ruoli_7k rr WHERE rr.utente_id=p.id AND rr.ruolo='allenatore')))))) AND (EXISTS ( SELECT 1
   FROM ((allenatori_gruppi ag
     JOIN gruppi g ON ((g.id = ag.gruppo_id)))
     JOIN stagioni s ON ((s.id = g.stagione_id)))
  WHERE ((ag.allenatore_id = auth.uid()) AND (g.stagione_id = uscite.stagione_id) AND (NOT s.archiviata))))));
alter policy "7k coach carica video gruppo" on "storage"."objects" with check (((bucket_id = 'video-7k'::text) AND ((storage.foldername(name))[1] = (auth.uid())::text) AND (array_length(storage.foldername(name), 1) = 2) AND (EXISTS ( SELECT 1
   FROM profili p
  WHERE ((p.id = auth.uid()) AND ((p.ruolo = 'allenatore'::text OR EXISTS (SELECT 1 FROM public.profili_ruoli_7k rr WHERE rr.utente_id=p.id AND rr.ruolo='allenatore')))))) AND (EXISTS ( SELECT 1
   FROM ((allenatori_gruppi ag
     JOIN gruppi g ON ((g.id = ag.gruppo_id)))
     JOIN stagioni s ON ((s.id = g.stagione_id)))
  WHERE ((ag.allenatore_id = auth.uid()) AND ((g.id)::text = (storage.foldername(objects.name))[2]) AND (NOT s.archiviata))))));
alter policy "7k coach rimuove upload non pubblicato" on "storage"."objects" using (((bucket_id = 'video-7k'::text) AND (split_part(name, '/'::text, 1) = (auth.uid())::text) AND (EXISTS ( SELECT 1
   FROM profili p
  WHERE ((p.id = auth.uid()) AND ((p.ruolo = 'allenatore'::text OR EXISTS (SELECT 1 FROM public.profili_ruoli_7k rr WHERE rr.utente_id=p.id AND rr.ruolo='allenatore')))))) AND (EXISTS ( SELECT 1
   FROM allenatori_gruppi ag
  WHERE ((ag.allenatore_id = auth.uid()) AND ((ag.gruppo_id)::text = split_part(objects.name, '/'::text, 2))))) AND (NOT (EXISTS ( SELECT 1
   FROM materiali m
  WHERE (m.file_path = objects.name))))));

CREATE OR REPLACE FUNCTION public.settek_collega_genitori_7k(p_atleta uuid, p_genitori jsonb, p_precedenti uuid[])
 RETURNS uuid
 LANGUAGE plpgsql
 SET search_path TO ''
AS $function$
declare v_genitore uuid; v_g jsonb; v_ids uuid[]:='{}'; v_vecchi uuid[]; v_email text; v_tel text;
begin
 if auth.uid() is null or not coalesce(public.utente_segreteria(),false) then raise exception 'Accesso riservato alla Segreteria' using errcode='42501'; end if;
 if p_genitori is null or jsonb_typeof(p_genitori)<>'array' or jsonb_array_length(p_genitori)>2 or p_precedenti is null then raise exception 'Genitori non validi'; end if;
 perform 1 from public.atleti where id=p_atleta for update;
 if not found then raise exception 'Atleta non disponibile'; end if;
 select coalesce(array_agg(genitore_anagrafica_id),'{}'::uuid[]) into v_vecchi from public.anagrafica_genitori_atleti where atleta_id=p_atleta;
 if not(v_vecchi @> p_precedenti and p_precedenti @> v_vecchi) then raise exception 'Collegamenti modificati nel frattempo: ricaricare la scheda'; end if;
 perform pg_catalog.pg_advisory_xact_lock(70412026);
 for v_g in select value from jsonb_array_elements(p_genitori) loop
   if nullif(v_g->>'id','') is not null then
     select id into v_genitore from public.anagrafica_genitori where id=(v_g->>'id')::uuid;
     if not found then raise exception 'Genitore non disponibile'; end if;
   else
     v_email:=nullif(lower(btrim(v_g->>'email')),''); v_tel:=nullif(btrim(v_g->>'telefono'),'');
     if coalesce(btrim(v_g->>'nome'),'')='' or coalesce(btrim(v_g->>'cognome'),'')='' or (v_email is null and v_tel is null) then raise exception 'Compilare nome, cognome e almeno un recapito'; end if;
     if exists(select 1 from public.anagrafica_genitori g where (v_email is not null and lower(btrim(g.email))=v_email) or (v_tel is not null and regexp_replace(g.telefono,'[^0-9+]','','g')=regexp_replace(v_tel,'[^0-9+]','','g'))) then
       raise exception 'Recapito gia presente: selezionare il genitore esistente o verificare i dati';
     end if;
     insert into public.anagrafica_genitori(nome,cognome,email,telefono) values (btrim(v_g->>'nome'),btrim(v_g->>'cognome'),v_email,v_tel) returning id into v_genitore;
   end if;
   if v_genitore=any(v_ids) then raise exception 'Genitori duplicati'; end if;
   v_ids:=array_append(v_ids,v_genitore);
   insert into public.anagrafica_genitori_atleti(genitore_anagrafica_id,atleta_id) values (v_genitore,p_atleta) on conflict do nothing;
   insert into public.genitori_atleti(genitore_id,atleta_id)
   select g.profilo_id,p_atleta from public.anagrafica_genitori g join public.profili pr on pr.id=g.profilo_id and (pr.ruolo = 'genitore'::text OR EXISTS (SELECT 1 FROM public.profili_ruoli_7k rr WHERE rr.utente_id=pr.id AND rr.ruolo='genitore')) where g.id=v_genitore on conflict do nothing;
 end loop;
 -- Revoca solo gli account esplicitamente collegati ai contatti rimossi, senza toccare altri accessi.
 delete from public.genitori_atleti ga using public.anagrafica_genitori g
 where ga.atleta_id=p_atleta and ga.genitore_id=g.profilo_id and g.id=any(v_vecchi) and not(g.id=any(v_ids))
 and not exists(select 1 from public.anagrafica_genitori g2 where g2.profilo_id=g.profilo_id and g2.id=any(v_ids));
 delete from public.anagrafica_genitori_atleti where atleta_id=p_atleta and not(genitore_anagrafica_id=any(v_ids));
 return p_atleta;
end $function$;

CREATE OR REPLACE FUNCTION public.settek_invito_collega_7k(p_operatore uuid, p_tipo text, p_scheda uuid, p_email text, p_utente uuid DEFAULT NULL::uuid, p_nome text DEFAULT NULL::text, p_cognome text DEFAULT NULL::text)
 RETURNS jsonb
 LANGUAGE plpgsql
 SET search_path TO ''
AS $function$
declare v_nome text; v_cognome text; v_email text; v_profilo uuid; v_ruolo text;
begin
 if not exists(select 1 from public.profili where id=p_operatore and ruolo='segreteria') then
  raise exception 'Accesso riservato alla Segreteria' using errcode='42501';
 end if;
 if p_tipo is null or p_tipo not in ('genitore','allenatore','autista','atleta','direttivo')
 or p_email is null or length(p_email)>254 or lower(p_email) like '%.invalid' or p_email !~ '^[^[:space:]@]+@[^[:space:]@]+\.[^[:space:]@]+$' then
  raise exception 'Dati invito non validi';
 end if;
 if p_tipo='genitore' then
  select nome,cognome,email,profilo_id into v_nome,v_cognome,v_email,v_profilo from public.anagrafica_genitori where id=p_scheda for update;
 elsif p_tipo='allenatore' then
  select nome,cognome,email,profilo_id into v_nome,v_cognome,v_email,v_profilo from public.anagrafica_allenatori where id=p_scheda for update;
 elsif p_tipo='autista' then
  select nome,cognome,email,profilo_id into v_nome,v_cognome,v_email,v_profilo from public.anagrafica_autisti where id=p_scheda for update;
 elsif p_tipo='atleta' then
  select nome,cognome into v_nome,v_cognome from public.atleti where id=p_scheda for update;
  select utente_id into v_profilo from public.atleta_account_7k where atleta_id=p_scheda;
 elsif p_tipo='direttivo' then
  if p_scheda is not null then raise exception 'Invito direttivo separato dalle anagrafiche'; end if;
  v_nome:=btrim(p_nome);v_cognome:=btrim(p_cognome);
 end if;
 if coalesce(v_nome,'')='' or coalesce(v_cognome,'')='' or length(v_nome)>100 or length(v_cognome)>100 then
  raise exception 'Scheda o nominativo non valido';
 end if;
 if v_profilo is not null then raise exception 'La scheda ha gia un account collegato'; end if;
 if nullif(btrim(v_email),'') is not null and lower(btrim(v_email))<>lower(btrim(p_email)) and not(p_tipo='autista' and v_email ~ '^autista\.[^@]+@7kracing\.invalid
  raise exception 'Email diversa da quella in anagrafica: correggere prima la scheda';
 end if;
 if p_tipo='genitore' and not exists(select 1 from public.anagrafica_genitori_atleti where genitore_anagrafica_id=p_scheda) then
  raise exception 'Collegare almeno un figlio al genitore prima di invitarlo';
 end if;
 if p_utente is null then
  return jsonb_build_object('nome',v_nome,'cognome',v_cognome);
 end if;
 if settek_private.account_da_email_7k(p_email) is distinct from p_utente then
  raise exception 'Account non corrispondente all email invitata';
 end if;
 select ruolo into v_ruolo from public.profili where id=p_utente;
 if found then
  if v_ruolo='atleta' or p_tipo='atleta' then raise exception 'Accesso personale atleta separato dagli accessi adulti'; end if;
  if v_ruolo<>p_tipo then insert into public.profili_ruoli_7k(utente_id,ruolo) values(p_utente,p_tipo) on conflict do nothing; end if;
 else
  insert into public.profili(id,nome,cognome,ruolo) values(p_utente,v_nome,v_cognome,p_tipo);
 end if;
 if p_tipo='autista' and exists(select 1 from public.anagrafica_autisti where profilo_id=p_utente and id<>p_scheda) then raise exception 'Account gia associato a un altro autista'; end if;
 if p_tipo='genitore' then
  update public.anagrafica_genitori set profilo_id=p_utente,email=lower(p_email) where id=p_scheda;
  insert into public.genitori_atleti(genitore_id,atleta_id)
  select p_utente,atleta_id from public.anagrafica_genitori_atleti where genitore_anagrafica_id=p_scheda on conflict do nothing;
 elsif p_tipo='allenatore' then
  update public.anagrafica_allenatori set profilo_id=p_utente,email=lower(p_email) where id=p_scheda;
  insert into public.allenatori_gruppi(allenatore_id,gruppo_id)
  select p_utente,gruppo_id from public.anagrafica_allenatori_gruppi where allenatore_id=p_scheda on conflict do nothing;
  insert into public.allenatori_atleti(allenatore_id,atleta_id)
  select p_utente,atleta_id from public.anagrafica_allenatori_atleti where allenatore_id=p_scheda on conflict do nothing;
 elsif p_tipo='autista' then
  update public.anagrafica_autisti set profilo_id=p_utente,email=lower(p_email) where id=p_scheda;
 elsif p_tipo='atleta' then
  insert into public.atleta_account_7k(utente_id,atleta_id) values(p_utente,p_scheda);
 end if;
 return jsonb_build_object('collegato',true,'ruolo',p_tipo);
end $function$;

CREATE OR REPLACE FUNCTION public.settek_salva_allenatore_assegnazioni(p_id uuid, p_nome text, p_cognome text, p_telefono text, p_email text, p_profilo_id uuid, p_gruppi uuid[], p_atleti uuid[], p_gruppi_precedenti uuid[], p_atleti_precedenti uuid[])
 RETURNS uuid
 LANGUAGE plpgsql
 SET search_path TO ''
AS $function$
declare
 v_id uuid;
 v_profilo uuid;
 v_gruppi uuid[];
 v_atleti uuid[];
begin
 if auth.uid() is null or not coalesce(public.utente_segreteria(),false) then
   raise exception 'Accesso riservato alla Segreteria' using errcode='42501';
 end if;
 if p_gruppi is null or p_atleti is null or p_gruppi_precedenti is null or p_atleti_precedenti is null
 or array_position(p_gruppi,null) is not null or array_position(p_atleti,null) is not null then
   raise exception 'Selezione non valida';
 end if;
 if p_id is not null then
   select id,profilo_id into v_id,v_profilo from public.anagrafica_allenatori where id=p_id for update;
   if not found then raise exception 'Scheda non disponibile: ricaricare'; end if;
   if v_profilo is not null and v_profilo is distinct from p_profilo_id then
      raise exception 'Account collegato non modificabile';
   end if;
 end if;
 if p_profilo_id is not null then
   perform 1 from public.profili where id=p_profilo_id and (ruolo='allenatore' or exists(select 1 from public.profili_ruoli_7k r where r.utente_id=p_profilo_id and r.ruolo='allenatore')) for update;
   if not found then raise exception 'Account allenatore non valido'; end if;
   if exists(select 1 from public.anagrafica_allenatori where profilo_id=p_profilo_id and id is distinct from p_id) then
      raise exception 'Account gia collegato';
   end if;
 end if;
 select coalesce(array_agg(id order by id),'{}'::uuid[]) into v_gruppi from (
    select gruppo_id as id from public.anagrafica_allenatori_gruppi where allenatore_id=p_id
    union select gruppo_id from public.allenatori_gruppi where allenatore_id=p_profilo_id
 ) q;
 select coalesce(array_agg(id order by id),'{}'::uuid[]) into v_atleti from (
    select atleta_id as id from public.anagrafica_allenatori_atleti where allenatore_id=p_id
    union select atleta_id from public.allenatori_atleti where allenatore_id=p_profilo_id
 ) q;
 if not (v_gruppi @> p_gruppi_precedenti and p_gruppi_precedenti @> v_gruppi
 and v_atleti @> p_atleti_precedenti and p_atleti_precedenti @> v_atleti) then
   raise exception 'Assegnazioni cambiate nel frattempo: ricaricare la scheda';
 end if;
 if p_id is null then
   insert into public.anagrafica_allenatori(nome,cognome,telefono,email,profilo_id)
   values (p_nome,p_cognome,p_telefono,p_email,p_profilo_id) returning id into v_id;
 else
   update public.anagrafica_allenatori set nome=p_nome,cognome=p_cognome,telefono=p_telefono,email=p_email,profilo_id=p_profilo_id
    where id=p_id returning id into v_id;
 end if;
 if v_id is null then raise exception 'Salvataggio anagrafica non riuscito'; end if;
 insert into public.anagrafica_allenatori_gruppi(allenatore_id,gruppo_id)
 select v_id,x from unnest(p_gruppi) x on conflict do nothing;
 insert into public.anagrafica_allenatori_atleti(allenatore_id,atleta_id)
 select v_id,x from unnest(p_atleti) x on conflict do nothing;
 delete from public.anagrafica_allenatori_gruppi where allenatore_id=v_id and not(gruppo_id=any(p_gruppi));
 delete from public.anagrafica_allenatori_atleti where allenatore_id=v_id and not(atleta_id=any(p_atleti));
 if p_profilo_id is not null then
   insert into public.allenatori_gruppi(allenatore_id,gruppo_id)
   select p_profilo_id,x from unnest(p_gruppi) x on conflict do nothing;
   insert into public.allenatori_atleti(allenatore_id,atleta_id)
   select p_profilo_id,x from unnest(p_atleti) x on conflict do nothing;
   delete from public.allenatori_gruppi where allenatore_id=p_profilo_id and not(gruppo_id=any(p_gruppi));
   delete from public.allenatori_atleti where allenatore_id=p_profilo_id and not(atleta_id=any(p_atleti));
 end if;
 return v_id;
end;
$function$;

CREATE OR REPLACE FUNCTION public.settek_trasporti_autista()
 RETURNS TABLE(uscita_id uuid, data_uscita date, titolo text, luogo text, punto_ritrovo text, ora_ritrovo time without time zone, ora_partenza time without time zone, nome text, cognome text, gruppo text)
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO ''
AS $function$
BEGIN

  IF auth.uid() IS NULL OR NOT EXISTS (
    SELECT 1
    FROM public.profili p
    WHERE p.id = auth.uid()
      AND (p.ruolo = 'autista'::text OR EXISTS (SELECT 1 FROM public.profili_ruoli_7k rr WHERE rr.utente_id=p.id AND rr.ruolo='autista'))
  ) THEN
    RAISE EXCEPTION
      'Accesso riservato al ruolo Autista.'
      USING ERRCODE = '42501';
  END IF;

  RETURN QUERY
  SELECT
    u.id,
    u.data_uscita,
    u.titolo,
    u.luogo,
    u.punto_ritrovo,
    u.ora_ritrovo,
    u.ora_partenza,
    a.nome,
    a.cognome,
    g.nome
  FROM public.adesioni_uscite_extra x
  JOIN public.uscite u
    ON u.id = x.uscita_id
  JOIN public.atleti a
    ON a.id = x.atleta_id
  LEFT JOIN public.gruppi g
    ON g.id = a.gruppo_id
  WHERE x.risposta = 'partecipo'
    AND x.usa_trasporto IS TRUE
    AND u.data_uscita >=
      (now() AT TIME ZONE 'Europe/Rome')::date
  ORDER BY
    u.data_uscita,
    u.ora_ritrovo NULLS LAST,
    u.id,
    a.cognome,
    a.nome;

END;
$function$;

CREATE OR REPLACE FUNCTION public.utente_direttivo()
 RETURNS boolean
 LANGUAGE sql
 STABLE SECURITY DEFINER
 SET search_path TO ''
AS $function$
  select exists (
    select 1
    from public.profili
    where id = (select auth.uid())
      and (ruolo = 'direttivo' or exists(select 1 from public.profili_ruoli_7k r where r.utente_id=auth.uid() and r.ruolo='direttivo'))
  );
$function$;

-- Preflight + collegamento atomico: tutti i ruoli richiesti devono appartenere alla stessa persona.
create function public.settek_invito_multiplo_7k(p_operatore uuid,p_email text,p_schede jsonb,p_utente uuid default null,p_conferma_esistente boolean default false)
returns jsonb language plpgsql security invoker set search_path='' as $$
declare s jsonb; info jsonb; n text; c text; tipo text; tipi text[]:='{}'; esistente uuid; ruolo_esistente text; n_esistente text; c_esistente text;
begin
 if not exists(select 1 from public.profili where id=p_operatore and ruolo='segreteria') then raise exception 'Accesso riservato alla Segreteria';end if;
 if jsonb_typeof(p_schede) is distinct from 'array' or jsonb_array_length(p_schede) not between 1 and 4 then raise exception 'Selezione ruoli non valida';end if;
 perform pg_catalog.pg_advisory_xact_lock(hashtextextended(lower(btrim(p_email)),0));
 for s in select value from jsonb_array_elements(p_schede) loop
  tipo:=s->>'tipo';
  if tipo is null or tipo not in ('genitore','allenatore','autista','direttivo') or tipo=any(tipi) then raise exception 'Un solo nominativo per ciascun ruolo';end if;
  tipi:=array_append(tipi,tipo);
  info:=public.settek_invito_collega_7k(p_operatore,tipo,(s->>'scheda_id')::uuid,p_email,null,s->>'nome',s->>'cognome');
  if n is null then n:=info->>'nome';c:=info->>'cognome';
  elsif lower(btrim(n))<>lower(btrim(info->>'nome')) or lower(btrim(c))<>lower(btrim(info->>'cognome')) then raise exception 'Nominativi diversi: verificare le anagrafiche prima di unire i ruoli';end if;
 end loop;
 esistente:=settek_private.account_da_email_7k(p_email);
 select pr.ruolo,pr.nome,pr.cognome into ruolo_esistente,n_esistente,c_esistente from public.profili pr where pr.id=esistente;
 if esistente is not null and (p_utente is null or p_utente=esistente) and ruolo_esistente is not null then
  if not p_conferma_esistente then raise exception 'Account gia esistente: confermare esplicitamente il collegamento';end if;
  if ruolo_esistente='atleta' or lower(btrim(n_esistente)) is distinct from lower(btrim(n)) or lower(btrim(c_esistente)) is distinct from lower(btrim(c)) then raise exception 'Account esistente non corrispondente al nominativo: verifica manuale';end if;
 elsif esistente is not null and p_utente is null then raise exception 'Account senza profilo: verifica manuale';
 end if;
 if p_utente is null then return jsonb_build_object('nome',n,'cognome',c,'utente_esistente',esistente);end if;
 if esistente is distinct from p_utente then raise exception 'Account non corrispondente';end if;
 for s in select value from jsonb_array_elements(p_schede) loop
  perform public.settek_invito_collega_7k(p_operatore,s->>'tipo',(s->>'scheda_id')::uuid,p_email,p_utente,s->>'nome',s->>'cognome');
 end loop;
 return jsonb_build_object('collegato',true,'ruoli',tipi);
end $$;
revoke all on function public.settek_invito_multiplo_7k(uuid,text,jsonb,uuid,boolean) from public,anon,authenticated;
grant execute on function public.settek_invito_multiplo_7k(uuid,text,jsonb,uuid,boolean) to service_role;
) then
  raise exception 'Email diversa da quella in anagrafica: correggere prima la scheda';
 end if;
 if p_tipo='genitore' and not exists(select 1 from public.anagrafica_genitori_atleti where genitore_anagrafica_id=p_scheda) then
  raise exception 'Collegare almeno un figlio al genitore prima di invitarlo';
 end if;
 if p_utente is null then
  return jsonb_build_object('nome',v_nome,'cognome',v_cognome);
 end if;
 if settek_private.account_da_email_7k(p_email) is distinct from p_utente then
  raise exception 'Account non corrispondente all email invitata';
 end if;
 select ruolo into v_ruolo from public.profili where id=p_utente;
 if found then
  if v_ruolo='atleta' or p_tipo='atleta' then raise exception 'Accesso personale atleta separato dagli accessi adulti'; end if;
  if v_ruolo<>p_tipo then insert into public.profili_ruoli_7k(utente_id,ruolo) values(p_utente,p_tipo) on conflict do nothing; end if;
 else
  insert into public.profili(id,nome,cognome,ruolo) values(p_utente,v_nome,v_cognome,p_tipo);
 end if;
 if p_tipo='autista' and exists(select 1 from public.anagrafica_autisti where profilo_id=p_utente and id<>p_scheda) then raise exception 'Account gia associato a un altro autista'; end if;
 if p_tipo='genitore' then
  update public.anagrafica_genitori set profilo_id=p_utente,email=lower(p_email) where id=p_scheda;
  insert into public.genitori_atleti(genitore_id,atleta_id)
  select p_utente,atleta_id from public.anagrafica_genitori_atleti where genitore_anagrafica_id=p_scheda on conflict do nothing;
 elsif p_tipo='allenatore' then
  update public.anagrafica_allenatori set profilo_id=p_utente,email=lower(p_email) where id=p_scheda;
  insert into public.allenatori_gruppi(allenatore_id,gruppo_id)
  select p_utente,gruppo_id from public.anagrafica_allenatori_gruppi where allenatore_id=p_scheda on conflict do nothing;
  insert into public.allenatori_atleti(allenatore_id,atleta_id)
  select p_utente,atleta_id from public.anagrafica_allenatori_atleti where allenatore_id=p_scheda on conflict do nothing;
 elsif p_tipo='autista' then
  update public.anagrafica_autisti set profilo_id=p_utente,email=lower(p_email) where id=p_scheda;
 elsif p_tipo='atleta' then
  insert into public.atleta_account_7k(utente_id,atleta_id) values(p_utente,p_scheda);
 end if;
 return jsonb_build_object('collegato',true,'ruolo',p_tipo);
end $function$;

CREATE OR REPLACE FUNCTION public.settek_salva_allenatore_assegnazioni(p_id uuid, p_nome text, p_cognome text, p_telefono text, p_email text, p_profilo_id uuid, p_gruppi uuid[], p_atleti uuid[], p_gruppi_precedenti uuid[], p_atleti_precedenti uuid[])
 RETURNS uuid
 LANGUAGE plpgsql
 SET search_path TO ''
AS $function$
declare
 v_id uuid;
 v_profilo uuid;
 v_gruppi uuid[];
 v_atleti uuid[];
begin
 if auth.uid() is null or not coalesce(public.utente_segreteria(),false) then
   raise exception 'Accesso riservato alla Segreteria' using errcode='42501';
 end if;
 if p_gruppi is null or p_atleti is null or p_gruppi_precedenti is null or p_atleti_precedenti is null
 or array_position(p_gruppi,null) is not null or array_position(p_atleti,null) is not null then
   raise exception 'Selezione non valida';
 end if;
 if p_id is not null then
   select id,profilo_id into v_id,v_profilo from public.anagrafica_allenatori where id=p_id for update;
   if not found then raise exception 'Scheda non disponibile: ricaricare'; end if;
   if v_profilo is not null and v_profilo is distinct from p_profilo_id then
      raise exception 'Account collegato non modificabile';
   end if;
 end if;
 if p_profilo_id is not null then
   perform 1 from public.profili where id=p_profilo_id and (ruolo='allenatore' or exists(select 1 from public.profili_ruoli_7k r where r.utente_id=p_profilo_id and r.ruolo='allenatore')) for update;
   if not found then raise exception 'Account allenatore non valido'; end if;
   if exists(select 1 from public.anagrafica_allenatori where profilo_id=p_profilo_id and id is distinct from p_id) then
      raise exception 'Account gia collegato';
   end if;
 end if;
 select coalesce(array_agg(id order by id),'{}'::uuid[]) into v_gruppi from (
    select gruppo_id as id from public.anagrafica_allenatori_gruppi where allenatore_id=p_id
    union select gruppo_id from public.allenatori_gruppi where allenatore_id=p_profilo_id
 ) q;
 select coalesce(array_agg(id order by id),'{}'::uuid[]) into v_atleti from (
    select atleta_id as id from public.anagrafica_allenatori_atleti where allenatore_id=p_id
    union select atleta_id from public.allenatori_atleti where allenatore_id=p_profilo_id
 ) q;
 if not (v_gruppi @> p_gruppi_precedenti and p_gruppi_precedenti @> v_gruppi
 and v_atleti @> p_atleti_precedenti and p_atleti_precedenti @> v_atleti) then
   raise exception 'Assegnazioni cambiate nel frattempo: ricaricare la scheda';
 end if;
 if p_id is null then
   insert into public.anagrafica_allenatori(nome,cognome,telefono,email,profilo_id)
   values (p_nome,p_cognome,p_telefono,p_email,p_profilo_id) returning id into v_id;
 else
   update public.anagrafica_allenatori set nome=p_nome,cognome=p_cognome,telefono=p_telefono,email=p_email,profilo_id=p_profilo_id
    where id=p_id returning id into v_id;
 end if;
 if v_id is null then raise exception 'Salvataggio anagrafica non riuscito'; end if;
 insert into public.anagrafica_allenatori_gruppi(allenatore_id,gruppo_id)
 select v_id,x from unnest(p_gruppi) x on conflict do nothing;
 insert into public.anagrafica_allenatori_atleti(allenatore_id,atleta_id)
 select v_id,x from unnest(p_atleti) x on conflict do nothing;
 delete from public.anagrafica_allenatori_gruppi where allenatore_id=v_id and not(gruppo_id=any(p_gruppi));
 delete from public.anagrafica_allenatori_atleti where allenatore_id=v_id and not(atleta_id=any(p_atleti));
 if p_profilo_id is not null then
   insert into public.allenatori_gruppi(allenatore_id,gruppo_id)
   select p_profilo_id,x from unnest(p_gruppi) x on conflict do nothing;
   insert into public.allenatori_atleti(allenatore_id,atleta_id)
   select p_profilo_id,x from unnest(p_atleti) x on conflict do nothing;
   delete from public.allenatori_gruppi where allenatore_id=p_profilo_id and not(gruppo_id=any(p_gruppi));
   delete from public.allenatori_atleti where allenatore_id=p_profilo_id and not(atleta_id=any(p_atleti));
 end if;
 return v_id;
end;
$function$;

CREATE OR REPLACE FUNCTION public.settek_trasporti_autista()
 RETURNS TABLE(uscita_id uuid, data_uscita date, titolo text, luogo text, punto_ritrovo text, ora_ritrovo time without time zone, ora_partenza time without time zone, nome text, cognome text, gruppo text)
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO ''
AS $function$
BEGIN

  IF auth.uid() IS NULL OR NOT EXISTS (
    SELECT 1
    FROM public.profili p
    WHERE p.id = auth.uid()
      AND (p.ruolo = 'autista'::text OR EXISTS (SELECT 1 FROM public.profili_ruoli_7k rr WHERE rr.utente_id=p.id AND rr.ruolo='autista'))
  ) THEN
    RAISE EXCEPTION
      'Accesso riservato al ruolo Autista.'
      USING ERRCODE = '42501';
  END IF;

  RETURN QUERY
  SELECT
    u.id,
    u.data_uscita,
    u.titolo,
    u.luogo,
    u.punto_ritrovo,
    u.ora_ritrovo,
    u.ora_partenza,
    a.nome,
    a.cognome,
    g.nome
  FROM public.adesioni_uscite_extra x
  JOIN public.uscite u
    ON u.id = x.uscita_id
  JOIN public.atleti a
    ON a.id = x.atleta_id
  LEFT JOIN public.gruppi g
    ON g.id = a.gruppo_id
  WHERE x.risposta = 'partecipo'
    AND x.usa_trasporto IS TRUE
    AND u.data_uscita >=
      (now() AT TIME ZONE 'Europe/Rome')::date
  ORDER BY
    u.data_uscita,
    u.ora_ritrovo NULLS LAST,
    u.id,
    a.cognome,
    a.nome;

END;
$function$;

CREATE OR REPLACE FUNCTION public.utente_direttivo()
 RETURNS boolean
 LANGUAGE sql
 STABLE SECURITY DEFINER
 SET search_path TO ''
AS $function$
  select exists (
    select 1
    from public.profili
    where id = (select auth.uid())
      and (ruolo = 'direttivo' or exists(select 1 from public.profili_ruoli_7k r where r.utente_id=auth.uid() and r.ruolo='direttivo'))
  );
$function$;

-- Preflight + collegamento atomico: tutti i ruoli richiesti devono appartenere alla stessa persona.
create function public.settek_invito_multiplo_7k(p_operatore uuid,p_email text,p_schede jsonb,p_utente uuid default null,p_conferma_esistente boolean default false)
returns jsonb language plpgsql security invoker set search_path='' as $$
declare s jsonb; info jsonb; n text; c text; tipo text; tipi text[]:='{}'; esistente uuid; ruolo_esistente text; n_esistente text; c_esistente text;
begin
 if not exists(select 1 from public.profili where id=p_operatore and ruolo='segreteria') then raise exception 'Accesso riservato alla Segreteria';end if;
 if jsonb_typeof(p_schede) is distinct from 'array' or jsonb_array_length(p_schede) not between 1 and 4 then raise exception 'Selezione ruoli non valida';end if;
 perform pg_catalog.pg_advisory_xact_lock(hashtextextended(lower(btrim(p_email)),0));
 for s in select value from jsonb_array_elements(p_schede) loop
  tipo:=s->>'tipo';
  if tipo is null or tipo not in ('genitore','allenatore','autista','direttivo') or tipo=any(tipi) then raise exception 'Un solo nominativo per ciascun ruolo';end if;
  tipi:=array_append(tipi,tipo);
  info:=public.settek_invito_collega_7k(p_operatore,tipo,(s->>'scheda_id')::uuid,p_email,null,s->>'nome',s->>'cognome');
  if n is null then n:=info->>'nome';c:=info->>'cognome';
  elsif lower(btrim(n))<>lower(btrim(info->>'nome')) or lower(btrim(c))<>lower(btrim(info->>'cognome')) then raise exception 'Nominativi diversi: verificare le anagrafiche prima di unire i ruoli';end if;
 end loop;
 esistente:=settek_private.account_da_email_7k(p_email);
 select pr.ruolo,pr.nome,pr.cognome into ruolo_esistente,n_esistente,c_esistente from public.profili pr where pr.id=esistente;
 if esistente is not null and (p_utente is null or p_utente=esistente) and ruolo_esistente is not null then
  if not p_conferma_esistente then raise exception 'Account gia esistente: confermare esplicitamente il collegamento';end if;
  if ruolo_esistente='atleta' or lower(btrim(n_esistente)) is distinct from lower(btrim(n)) or lower(btrim(c_esistente)) is distinct from lower(btrim(c)) then raise exception 'Account esistente non corrispondente al nominativo: verifica manuale';end if;
 elsif esistente is not null and p_utente is null then raise exception 'Account senza profilo: verifica manuale';
 end if;
 if p_utente is null then return jsonb_build_object('nome',n,'cognome',c,'utente_esistente',esistente);end if;
 if esistente is distinct from p_utente then raise exception 'Account non corrispondente';end if;
 for s in select value from jsonb_array_elements(p_schede) loop
  perform public.settek_invito_collega_7k(p_operatore,s->>'tipo',(s->>'scheda_id')::uuid,p_email,p_utente,s->>'nome',s->>'cognome');
 end loop;
 return jsonb_build_object('collegato',true,'ruoli',tipi);
end $$;
revoke all on function public.settek_invito_multiplo_7k(uuid,text,jsonb,uuid,boolean) from public,anon,authenticated;
grant execute on function public.settek_invito_multiplo_7k(uuid,text,jsonb,uuid,boolean) to service_role;

revoke all on function public.settek_invito_collega_7k(uuid,text,uuid,text,uuid,text,text) from public,anon,authenticated;
grant execute on function public.settek_invito_collega_7k(uuid,text,uuid,text,uuid,text,text) to service_role;
