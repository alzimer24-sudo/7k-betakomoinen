-- Abilitare solo dopo verifica in ambiente di test. Non modifica righe esistenti.
-- Entrambi i genitori autorizzati leggono la stessa adesione. Le policy INSERT restano invariate.
alter policy "Genitore legge risposte dei propri figli" on public.risposte_allenamenti
 using (exists(select 1 from public.genitori_atleti ga where ga.atleta_id=risposte_allenamenti.atleta_id and ga.genitore_id=(select auth.uid())));
alter policy "Genitore modifica risposta del proprio figlio" on public.risposte_allenamenti
 using (exists(select 1 from public.genitori_atleti ga where ga.atleta_id=risposte_allenamenti.atleta_id and ga.genitore_id=(select auth.uid())));
alter policy "Genitore legge adesioni extra propri figli" on public.adesioni_uscite_extra
 using (exists(select 1 from public.genitori_atleti ga where ga.atleta_id=adesioni_uscite_extra.atleta_id and ga.genitore_id=(select auth.uid())));
alter policy "Genitore modifica adesioni extra propri figli" on public.adesioni_uscite_extra
 using (exists(select 1 from public.genitori_atleti ga where ga.atleta_id=adesioni_uscite_extra.atleta_id and ga.genitore_id=(select auth.uid())));
-- WITH CHECK esistenti richiedono genitore_id = auth.uid(): l'ultimo autore viene quindi aggiornato.
-- Aggiornamento atomico dei legami, senza alterare la contabilita.
create function public.settek_collega_genitori_7k(p_atleta uuid,p_genitori jsonb,p_precedenti uuid[])
returns uuid language plpgsql security invoker set search_path='' as $$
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
   select g.profilo_id,p_atleta from public.anagrafica_genitori g join public.profili pr on pr.id=g.profilo_id and pr.ruolo='genitore' where g.id=v_genitore on conflict do nothing;
 end loop;
 -- Revoca solo gli account esplicitamente collegati ai contatti rimossi, senza toccare altri accessi.
 delete from public.genitori_atleti ga using public.anagrafica_genitori g
 where ga.atleta_id=p_atleta and ga.genitore_id=g.profilo_id and g.id=any(v_vecchi) and not(g.id=any(v_ids))
 and not exists(select 1 from public.anagrafica_genitori g2 where g2.profilo_id=g.profilo_id and g2.id=any(v_ids));
 delete from public.anagrafica_genitori_atleti where atleta_id=p_atleta and not(genitore_anagrafica_id=any(v_ids));
 return p_atleta;
end $$;
revoke all on function public.settek_collega_genitori_7k(uuid,jsonb,uuid[]) from public,anon;
grant execute on function public.settek_collega_genitori_7k(uuid,jsonb,uuid[]) to authenticated;

create function public.settek_iscrivi_atleta_con_genitori(p_atleta jsonb,p_genitori jsonb,p_minorenne boolean)
returns uuid language plpgsql security invoker set search_path='' as $$
declare v_atleta uuid;
begin
 if auth.uid() is null or not coalesce(public.utente_segreteria(),false) then raise exception 'Accesso riservato alla Segreteria' using errcode='42501'; end if;
 if p_genitori is null or jsonb_typeof(p_genitori)<>'array' or jsonb_array_length(p_genitori)>2 then raise exception 'Genitori non validi'; end if;
 if p_minorenne is null or (p_minorenne and jsonb_array_length(p_genitori)=0) then raise exception 'Per un minorenne inserire almeno un genitore o tutore'; end if;
 if not exists(select 1 from public.gruppi g where g.id=(p_atleta->>'gruppo_id')::uuid and g.stagione_id=(p_atleta->>'stagione_id')::uuid) then raise exception 'Gruppo e stagione non validi'; end if;
 insert into public.atleti(stagione_id,gruppo_id,nome,cognome,anno_nascita,residenza,comune_residenza,usa_trasporto)
 values ((p_atleta->>'stagione_id')::uuid,(p_atleta->>'gruppo_id')::uuid,p_atleta->>'nome',p_atleta->>'cognome',
 (p_atleta->>'anno_nascita')::smallint,p_atleta->>'residenza',p_atleta->>'comune_residenza',coalesce((p_atleta->>'usa_trasporto')::boolean,false)) returning id into v_atleta;
 perform public.settek_collega_genitori_7k(v_atleta,p_genitori,'{}'::uuid[]);
 return v_atleta;
end $$;
revoke all on function public.settek_iscrivi_atleta_con_genitori(jsonb,jsonb,boolean) from public,anon;
grant execute on function public.settek_iscrivi_atleta_con_genitori(jsonb,jsonb,boolean) to authenticated;
