// Stateless Worker. All state lives in <user>/gphotos-e2ee/vault.json: {v:2, salt, box}.
// box is sealed with env.SERVER_SECRET: {p: PAT, a: hash(auth key), wk: wrapped master key, s: sessions, t: authenticators, f: fails, until}
// The public repo therefore exposes nothing that allows offline password guessing.
const REPO='gphotos-e2ee',DAYS=30;
const CORS={'Access-Control-Allow-Origin':'*','Access-Control-Allow-Headers':'*, Authorization','Access-Control-Allow-Methods':'GET,POST,PATCH,DELETE,OPTIONS'};
const R=(b,status=200,h={})=>new Response(b,{status,headers:{...CORS,...h}});
const J=o=>R(JSON.stringify(o),200,{'Content-Type':'application/json','Cache-Control':'no-store'});
const enc=new TextEncoder(),dec=new TextDecoder();
class E extends Error{constructor(status,msg){super(msg);this.status=status}}
const b64=u=>btoa(String.fromCharCode(...new Uint8Array(u)));
const unb64=s=>Uint8Array.from(atob(s),c=>c.charCodeAt(0));
const rid=()=>[...crypto.getRandomValues(new Uint8Array(8))].map(x=>x.toString(16).padStart(2,'0')).join('');
const hash=async s=>b64(await crypto.subtle.digest('SHA-256',enc.encode(s)));
async function skey(env,label){
  if(!env.SERVER_SECRET||env.SERVER_SECRET.length<32)throw new E(500,'SERVER_SECRET missing');
  return crypto.subtle.importKey('raw',await crypto.subtle.digest('SHA-256',enc.encode(label+'|'+env.SERVER_SECRET)),'AES-GCM',false,['encrypt','decrypt'])}
async function seal(env,label,o){const iv=crypto.getRandomValues(new Uint8Array(12)),c=new Uint8Array(await crypto.subtle.encrypt({name:'AES-GCM',iv},await skey(env,label),enc.encode(JSON.stringify(o))));return b64([...iv,...c])}
async function open(env,label,t){const b=unb64(t);return JSON.parse(dec.decode(await crypto.subtle.decrypt({name:'AES-GCM',iv:b.slice(0,12)},await skey(env,label),b.slice(12))))}

const gh=(pat,path,o={})=>fetch('https://api.github.com/'+path,{cache:'no-store',...o,headers:{Authorization:'Bearer '+pat,'User-Agent':'gphotos-worker',Accept:'application/vnd.github+json'}});
const file=u=>`repos/${u}/${REPO}/contents/vault.json`;
async function read(env,u,pat){
  const r=await gh(pat,file(u));
  if(r.status===401)throw new E(424,'bad token');
  if(!r.ok)throw new E(401,'Wrong username or password');
  const f=await r.json(),v=JSON.parse(atob(f.content.replace(/\s/g,'')));
  return{u,sha:f.sha,salt:v.salt,box:await open(env,'vault:'+u,v.box)}}
// the raw copy may lag, so it is used only to find the PAT; the API copy is authoritative
async function load(env,u){
  const r=await fetch(`https://raw.githubusercontent.com/${u}/${REPO}/HEAD/vault.json?v=${Date.now()}`);
  if(!r.ok)throw new E(401,'Wrong username or password');
  return read(env,u,(await open(env,'vault:'+u,(await r.json()).box)).p)}
async function save(env,v){
  const content=btoa(JSON.stringify({v:2,salt:v.salt,box:await seal(env,'vault:'+v.u,v.box)}));
  const r=await gh(v.box.p,file(v.u),{method:'PUT',body:JSON.stringify({message:'vault',content,sha:v.sha})});
  if(!r.ok)throw new E(409,'Busy, please try again')}

async function totp(secret,step){
  const A='ABCDEFGHIJKLMNOPQRSTUVWXYZ234567',bits=[...secret].map(c=>A.indexOf(c).toString(2).padStart(5,'0')).join('');
  const key=await crypto.subtle.importKey('raw',new Uint8Array(bits.match(/.{8}/g).map(x=>parseInt(x,2))),{name:'HMAC',hash:'SHA-1'},false,['sign']);
  const m=new DataView(new ArrayBuffer(8));m.setUint32(4,step);
  const h=new Uint8Array(await crypto.subtle.sign('HMAC',key,m.buffer)),o=h[19]&15;
  return String((new DataView(h.buffer).getUint32(o)&0x7fffffff)%1e6).padStart(6,'0')}
// returns the matching time step; a step at or before `last` was already used
async function match(secret,code,last=0){const n=Math.floor(Date.now()/30000);
  for(const s of[n-1,n,n+1])if(s>last&&await totp(secret,s)===code)return s;return 0}

// password (+ code if enabled). Every attempt that gets an answer has been written to the repo first or with the result.
async function prove(env,v,a,code){
  const b=v.box;if(b.until>Date.now())throw new E(429,'Too many attempts. Try again in 15 minutes.');
  let ok=typeof a==='string'&&await hash(a)===b.a,why='Wrong username or password';
  if(ok&&b.t.length){ok=false;why=code?'Wrong or already used code':'Enter your authenticator code';
    for(const t of b.t){const s=await match(t.k,code,t.l);if(s){t.l=s;ok=true;break}}}
  if(!ok){if(code||await hash(a||'')!==b.a){b.f=(b.f||0)+1;if(b.f>=10){b.until=Date.now()+900000;b.f=0}await save(env,v)}throw new E(401,why)}
  b.f=0}

async function session(env,req){
  let t;try{t=await open(env,'session',(req.headers.get('Authorization')||'').slice(7))}catch{throw new E(401,'signed out')}
  if(!(t.e>Date.now()))throw new E(401,'signed out');
  const v=await read(env,t.u,t.p);
  if(!v.box.s.some(s=>s.id===t.id))throw new E(401,'signed out');
  return{v,t}}
// IP and approximate location as Cloudflare sees them; kept only inside the sealed box
const where=req=>{const c=req.cf||{},s=x=>String(x||'').slice(0,60);
  return{ip:s(req.headers.get('CF-Connecting-IP')),city:s(c.city),region:s(c.region),cc:s(c.country)}};
const name=u=>{u=String(u||'').toLowerCase();if(!/^[\w-]{1,39}$/.test(u))throw new E(400,'Bad username');return u};
async function owner(pat,u){const r=await gh(pat,'user');if(!r.ok||(await r.json()).login.toLowerCase()!==u)throw new E(400,'GitHub rejected this token for this username')}

async function route(req,env){
  const url=new URL(req.url),p=url.pathname;
  let m=p.match(/^\/(?:s\/([\w-]{1,39})\/([sd][0-9a-f]{16})\/(m|c\d{1,4})|dl\/([\w.-]{1,100})\/([\w.-]{1,100}))$/);
  if(m&&req.method==='GET'){ // public ciphertext
    const u=name(m[1]||req.headers.get('X-User'));
    const up=await fetch(`https://github.com/${u}/${REPO}/releases/download/${m[2]||m[4]}/${m[3]||m[5]}`,{headers:{'User-Agent':'gphotos-worker'}});
    return R(up.ok?up.body:null,up.status,{'Content-Type':'application/octet-stream'})}
  if(req.method==='POST'&&p==='/open'){
    let t;try{t=await open(env,'share',(await req.text()).slice(0,2000))}catch{throw new E(400,'bad link')}
    if(!(Date.now()<t.e))throw new E(410,'expired');return J(t)}
  if(req.method==='POST'&&p==='/mint'){
    await session(env,req);const{h,s,e,m}=await req.json();
    if(!(e>Date.now()&&e<=Date.now()+31*864e5))throw new E(400,'bad expiry');
    return R(await seal(env,'share',{h,s,e,m}))}
  if(req.method==='POST'&&['/signup','/salt','/login','/token','/account'].includes(p)){
    const q=await req.json();
    if(p==='/signup'){const u=name(q.u);await owner(q.pat,u);
      await save(env,{u,salt:q.salt,box:{p:q.pat,a:await hash(q.a),wk:q.wk,s:[],t:[],f:0}}).catch(()=>{throw new E(409,'Could not create the vault. If one exists, use Log in.')});
      return J({})}
    if(p==='/salt')return J({salt:(await load(env,name(q.u))).salt});
    if(p==='/login'){const v=await load(env,name(q.u));await prove(env,v,q.a,q.c);
      const id=rid(),e=Date.now()+DAYS*864e5;
      v.box.s=[...v.box.s.filter(s=>s.e>Date.now()),{id,e,d:String(q.d||'Unknown').slice(0,60),t:Date.now(),seen:Date.now(),...where(req)}].slice(-20);
      await save(env,v);return J({t:await seal(env,'session',{u:v.u,id,e,p:v.box.p}),wk:v.box.wk})}
    if(p==='/token'){const u=name(q.u);await owner(q.pat,u);const v=await read(env,u,q.pat);await prove(env,v,q.a,q.c);
      v.box.p=q.pat;v.box.s=[];await save(env,v);return J({})} // signs out everywhere
    const{v,t}=await session(env,req),b=v.box;
    if(q.op==='list'){ // refresh this session's last activity, at most hourly unless the IP changed
      const cur=b.s.find(s=>s.id===t.id),now=where(req);
      if(cur.ip!==now.ip||!(Date.now()-cur.seen<36e5)){Object.assign(cur,now,{seen:Date.now()});await save(env,v).catch(()=>{})}}
    if(q.op==='list')return J({me:t.id,s:b.s.filter(s=>s.e>Date.now()),t:b.t.map(({id,n})=>({id,n}))});
    if(q.op==='logout')b.s=b.s.filter(s=>s.id!==t.id);
    else{await prove(env,v,q.a,q.c);
      if(q.op==='revoke')b.s=b.s.filter(s=>q.id==='others'?s.id===t.id:s.id!==q.id);
      else if(q.op==='password'){v.salt=q.salt;b.a=await hash(q.na);b.wk=q.wk;b.s=b.s.filter(s=>s.id===t.id)}
      else if(q.op==='totp-add'){const l=/^[A-Z2-7]{32}$/.test(q.k)&&await match(q.k,q.nc);if(!l)throw new E(400,'The code from the new app is wrong');
        if(b.t.length>=5)throw new E(400,'Limit is 5 authenticators');b.t.push({id:rid(),n:String(q.n||'Authenticator').slice(0,40),k:q.k,l})}
      else if(q.op==='totp-remove')b.t=b.t.filter(x=>x.id!==q.id);
      else throw new E(400,'Unknown action')}
    await save(env,v);return J({})}
  m=p.match(/^\/(gh|up)\/(.*)$/);if(!m)throw new E(404,'not found');
  const{v}=await session(env,req);
  const target=new URL(`https://${m[1]==='gh'?'api':'uploads'}.github.com/${m[2]}${url.search}`),base=`/repos/${v.u}/${REPO}/`,pl=target.pathname.toLowerCase();
  // releases and tags only: no session may touch vault.json through the proxy
  if(!pl.startsWith(base+'releases')&&!pl.startsWith(base+'git/refs/tags/'))throw new E(403,'forbidden');
  const h={Authorization:'Bearer '+v.box.p,'User-Agent':'gphotos-worker',Accept:req.headers.get('Accept')||'application/vnd.github+json'};
  if(req.headers.get('Content-Type'))h['Content-Type']=req.headers.get('Content-Type');
  const up=await fetch(target,{method:req.method,headers:h,body:['GET','HEAD','DELETE'].includes(req.method)?undefined:await req.arrayBuffer()});
  return R(up.status===204?null:up.body,up.status===401?424:up.status,{'Content-Type':up.headers.get('Content-Type')||'application/json'})}
export default{async fetch(req,env){
  if(req.method==='OPTIONS')return R(null,204);
  try{return await route(req,env)}catch(e){return e instanceof E?R(e.message,e.status):R('error',500)}}};
