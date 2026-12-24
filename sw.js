/* caches only the app page and icons; GitHub and worker requests are never touched */
const C='gpx-shell-v1';
const SHELL=['./','index.html','manifest.webmanifest','icon-192.png','icon-512.png','apple-touch-icon.png'].map(p=>new URL(p,self.location).href);
self.addEventListener('install',e=>{self.skipWaiting();e.waitUntil(caches.open(C).then(c=>c.addAll(SHELL)))});
self.addEventListener('activate',e=>e.waitUntil(caches.keys().then(ks=>Promise.all(ks.filter(k=>k.startsWith('gpx-shell-')&&k!==C).map(k=>caches.delete(k)))).then(()=>clients.claim())));
self.addEventListener('fetch',e=>{const u=e.request.url.split(/[?#]/)[0];
  if(e.request.method!=='GET'||!SHELL.includes(u))return;
  /* network first, so a new upload shows up; cache is the offline fallback */
  e.respondWith(fetch(e.request,{cache:'no-cache'}).then(r=>{if(r.ok){const copy=r.clone();e.waitUntil(caches.open(C).then(c=>c.put(u,copy)))}return r}).catch(()=>caches.match(u).then(r=>r||Response.error())))});
