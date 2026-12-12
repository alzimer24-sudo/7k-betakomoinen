-- Salvataggio atomico delle assegnazioni; nessuna modifica a quote, calendari o atleti.
-- SECURITY INVOKER: applica i permessi RLS della Segreteria, senza privilegi aggiuntivi.
create function public.settek_salva_allenatore_assegnazioni(
 p_id uuid, p_nome text, p_cognome text, p_telefono text, p_email text,
 p_profilo_id uuid, p_gruppi uuid[], p_atleti uuid[],
 p_gruppi_precedenti uuid[], p_atleti_precedenti uuid[]
) returns uuid
language plpgsql security invoker set search_path = ''
as $$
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
   perform 1 from public.profili where id=p_profilo_id and ruolo='allenatore' for update;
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
$$;
revoke all on function public.settek_salva_allenatore_assegnazioni(uuid,text,text,text,text,uuid,uuid[],uuid[],uuid[],uuid[]) from public,anon;
grant execute on function public.settek_salva_allenatore_assegnazioni(uuid,text,text,text,text,uuid,uuid[],uuid[],uuid[],uuid[]) to authenticated;

create function public.settek_elimina_scheda_allenatore(p_id uuid) returns uuid
language plpgsql security invoker set search_path = ''
as $$
declare v_profilo uuid; v_id uuid;
begin
 if auth.uid() is null or not coalesce(public.utente_segreteria(),false) then
   raise exception 'Accesso riservato alla Segreteria' using errcode='42501';
 end if;
 select profilo_id into v_profilo from public.anagrafica_allenatori where id=p_id for update;
 if not found then raise exception 'Scheda non disponibile'; end if;
 if v_profilo is not null then
   delete from public.allenatori_gruppi where allenatore_id=v_profilo;
   delete from public.allenatori_atleti where allenatore_id=v_profilo;
 end if;
 delete from public.anagrafica_allenatori where id=p_id returning id into v_id;
 if v_id is null then raise exception 'Eliminazione non riuscita'; end if;
 return v_id;
end;
$$;
revoke all on function public.settek_elimina_scheda_allenatore(uuid) from public,anon;
grant execute on function public.settek_elimina_scheda_allenatore(uuid) to authenticated;
