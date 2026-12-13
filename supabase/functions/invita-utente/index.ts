import { createClient } from "npm:@supabase/supabase-js@2.49.4";
const headers={"Access-Control-Allow-Origin":"https://alzimer24-sudo.github.io","Access-Control-Allow-Headers":"authorization, x-client-info, apikey, content-type","Access-Control-Allow-Methods":"POST, OPTIONS","Content-Type":"application/json","Cache-Control":"no-store"};
const reply=(body:object,status=200)=>new Response(JSON.stringify(body),{status,headers});
Deno.serve(async(req)=>{
 if(req.method==="OPTIONS")return new Response(null,{status:204,headers});
 if(req.method!=="POST")return reply({success:false,errore:"Metodo non consentito"},405);
 try{
  const url=Deno.env.get("SUPABASE_URL"),key=Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")||JSON.parse(Deno.env.get("SUPABASE_SECRET_KEYS")||"{}").default;
  if(!url||!key)return reply({success:false,errore:"Configurazione server non disponibile"},500);
  const admin=createClient(url,key,{auth:{persistSession:false,autoRefreshToken:false}});
  const token=req.headers.get("Authorization")?.match(/^Bearer\s+(\S+)$/i)?.[1];
  if(!token)return reply({success:false,errore:"Accesso richiesto"},401);
  const {data:identity,error:identityError}=await admin.auth.getUser(token);
  if(identityError||!identity.user)return reply({success:false,errore:"Sessione non valida"},401);
  const {data:profile,error:profileError}=await admin.from("profili").select("ruolo").eq("id",identity.user.id).maybeSingle();
  if(profileError||profile?.ruolo!=="segreteria")return reply({success:false,errore:"Accesso riservato alla Segreteria"},403);
  const b=await req.json();
  const tipo=String(b.tipo||"").trim(),email=String(b.email||"").trim().toLowerCase();
  const scheda=b.scheda_id??null;
  if(!["genitore","allenatore","autista","atleta","direttivo"].includes(tipo)||email.length>254||!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email))return reply({success:false,errore:"Dati invito non validi"},400);
  if(tipo==="direttivo"?scheda!==null:typeof scheda!=="string"||!/^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/i.test(scheda))return reply({success:false,errore:"Scheda non valida"},400);
  if(tipo==="atleta"&&b.conferma_autorizzazione!==true)return reply({success:false,errore:"Confermare autorizzazione all’accesso personale"},400);
  const args={p_operatore:identity.user.id,p_tipo:tipo,p_scheda:scheda,p_email:email,p_utente:null,p_nome:tipo==="direttivo"?String(b.nome||"").trim():null,p_cognome:tipo==="direttivo"?String(b.cognome||"").trim():null};
  const {data:check,error:checkError}=await admin.rpc("settek_invito_collega_7k",args);
  if(checkError||!check?.nome||!check?.cognome)return reply({success:false,errore:checkError?.message||"Scheda non disponibile"},400);
  const {data:invito,error:inviteError}=await admin.auth.admin.inviteUserByEmail(email,{data:{nome:check.nome,cognome:check.cognome},redirectTo:"https://alzimer24-sudo.github.io/7k-betakomoinen/reset-password.html"});
  if(inviteError||!invito.user?.id)return reply({success:false,errore:inviteError?.message||"Invito non confermato"},400);
  const {data:linked,error:linkError}=await admin.rpc("settek_invito_collega_7k",{...args,p_utente:invito.user.id});
  if(linkError||linked?.collegato!==true){console.error("Collegamento invito fallito",linkError?.code);return reply({success:false,errore:"Invito creato ma collegamento non riuscito. Non ripetere l’invito: verifica con la Segreteria."},409);}
  return reply({success:true,successo:true,messaggio:"Invito inviato e account collegato",ruolo:tipo});
 }catch(e){console.error("Invito 7K",e instanceof Error?e.name:"errore");return reply({success:false,errore:"Operazione non completata. Verificare prima di riprovare."},500);}
});
