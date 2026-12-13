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
  const email=String(b.email||"").trim().toLowerCase();
  if(email.length>254||!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)||email.endsWith(".invalid"))return reply({success:false,errore:"Inserire un indirizzo email personale valido"},400);
  const items=Array.isArray(b.schede)?b.schede:[b];
  if(!items.length||items.length>4)return reply({success:false,errore:"Selezione ruoli non valida"},400);
  const schede=items.map((s)=>({tipo:String(s.tipo||"").trim(),scheda_id:s.scheda_id??null,nome:String(s.nome||"").trim(),cognome:String(s.cognome||"").trim()}));
  for(const s of schede){
    if(!["genitore","allenatore","autista","atleta","direttivo"].includes(s.tipo))return reply({success:false,errore:"Ruolo non valido"},400);
    if(s.tipo==="direttivo"?s.scheda_id!==null:typeof s.scheda_id!=="string"||!/^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/i.test(s.scheda_id))return reply({success:false,errore:"Scheda non valida"},400);
  }
  const athlete=schede.some(s=>s.tipo==="atleta");
  if(athlete&&(schede.length!==1||b.conferma_autorizzazione!==true))return reply({success:false,errore:"Accesso atleta separato: confermare autorizzazione"},400);
  const s=schede[0];
  const rpc=athlete?"settek_invito_collega_7k":"settek_invito_multiplo_7k";
  const args=athlete?{p_operatore:identity.user.id,p_tipo:"atleta",p_scheda:s.scheda_id,p_email:email,p_utente:null,p_nome:null,p_cognome:null}:{p_operatore:identity.user.id,p_email:email,p_schede:schede,p_utente:null,p_conferma_esistente:b.conferma_esistente===true};
  const {data:check,error:checkError}=await admin.rpc(rpc,args);
  if(checkError||!check?.nome||!check?.cognome)return reply({success:false,errore:checkError?.message||"Scheda non disponibile"},400);
  let uid=check.utente_esistente||null;
  const existing=Boolean(uid);
  if(!uid){
    const {data:invito,error:inviteError}=await admin.auth.admin.inviteUserByEmail(email,{data:{nome:check.nome,cognome:check.cognome},redirectTo:"https://alzimer24-sudo.github.io/7k-betakomoinen/reset-password.html"});
    if(inviteError||!invito.user?.id)return reply({success:false,errore:inviteError?.message||"Invito non confermato"},400);
    uid=invito.user.id;
  }
  const {data:linked,error:linkError}=await admin.rpc(rpc,{...args,p_utente:uid});
  if(linkError||linked?.collegato!==true){console.error("Collegamento invito fallito",linkError?.code);return reply({success:false,errore:existing?"Collegamento ruoli non riuscito: "+(linkError?.message||"verificare le schede"):"Invito creato ma collegamento non riuscito. Non ripetere l’invito: verifica con la Segreteria."},409);}
  return reply({success:true,successo:true,email_inviata:!existing,messaggio:existing?"Ruoli aggiunti all’account esistente":"Invito inviato e account collegato",ruoli:schede.map(s=>s.tipo)});
 }catch(e){console.error("Invito 7K",e instanceof Error?e.name:"errore");return reply({success:false,errore:"Operazione non completata. Verificare prima di riprovare."},500);}
});
