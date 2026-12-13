-- Servizio di invito: solo il backend autenticato può chiamare questa RPC.
-- Il ruolo dell'operatore viene verificato sul database; il destinatario non sceglie il proprio ruolo.
create function public.settek_invito_collega_7k(
 p_operatore uuid,p_tipo text,p_scheda uuid,p_email text,p_utente uuid default null,
 p_nome text default null,p_cognome text default null
) returns jsonb
language plpgsql security invoker set search_path='' as $$
declare v_nome text; v_cognome text; v_email text; v_profilo uuid; v_ruolo text;
begin
 if not exists(select 1 from public.profili where id=p_operatore and ruolo='segreteria') then
  raise exception 'Accesso riservato alla Segreteria' using errcode='42501';
 end if;
 if p_tipo is null or p_tipo not in ('genitore','allenatore','autista','atleta','direttivo')
 or p_email is null or length(p_email)>254 or p_email !~ '^[^[:space:]@]+@[^[:space:]@]+\.[^[:space:]@]+$' then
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
 if nullif(btrim(v_email),'') is not null and lower(btrim(v_email))<>lower(btrim(p_email)) then
  raise exception 'Email diversa da quella in anagrafica: correggere prima la scheda';
 end if;
 if p_tipo='genitore' and not exists(select 1 from public.anagrafica_genitori_atleti where genitore_anagrafica_id=p_scheda) then
  raise exception 'Collegare almeno un figlio al genitore prima di invitarlo';
 end if;
 if p_utente is null then
  return jsonb_build_object('nome',v_nome,'cognome',v_cognome);
 end if;
 if not exists(select 1 from auth.users u where u.id=p_utente and lower(u.email)=lower(p_email)) then
  raise exception 'Account non corrispondente all email invitata';
 end if;
 select ruolo into v_ruolo from public.profili where id=p_utente;
 if found then raise exception 'Account gia profilato: verifica manuale necessaria'; end if;
 insert into public.profili(id,nome,cognome,ruolo) values(p_utente,v_nome,v_cognome,p_tipo);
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
end $$;
revoke all on function public.settek_invito_collega_7k(uuid,text,uuid,text,uuid,text,text) from public,anon,authenticated;
grant execute on function public.settek_invito_collega_7k(uuid,text,uuid,text,uuid,text,text) to service_role;
