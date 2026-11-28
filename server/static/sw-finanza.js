// Gestione finanziaria senza internet: pagina, librerie e ultima copia dei dati restano sul dispositivo.
// Con internet si usa sempre la versione nuova (e si aggiorna la copia); senza, si usa la copia.
const COPIA = 'finanza-v1';
self.addEventListener('install', () => self.skipWaiting());
self.addEventListener('activate', e => e.waitUntil(self.clients.claim()));
self.addEventListener('message', e => { if (e.data === 'cancella-copia') e.waitUntil(caches.delete(COPIA)); });   // all'uscita dall'account
self.addEventListener('fetch', e => {
  const r = e.request; if (r.method !== 'GET') return;
  const u = new URL(r.url), qui = u.origin === self.location.origin;
  const pagina = r.mode === 'navigate' && qui && u.pathname === '/';
  const dati = qui && (u.pathname === '/api/company/data' || u.pathname === '/api/company/me');
  const fisso = (qui && u.pathname.startsWith('/static/')) || u.hostname === 'cdnjs.cloudflare.com' || /appgestione\.it\/static\/resta-qui\.js/.test(u.href);
  if (!pagina && !dati && !fisso) return;
  const chiave = pagina ? u.origin + '/' : r.url;
  e.respondWith(fetch(r).then(res => {
    if ((res.ok || res.type === 'opaque') && !res.redirected) { const cp = res.clone(); caches.open(COPIA).then(c => c.put(chiave, cp)); }
    return res;
  }).catch(() => caches.open(COPIA).then(c => c.match(chiave)).then(m => {
    if (!m) return Response.error();
    if (!dati) return m;
    const h = new Headers(m.headers); h.set('X-Copia-Offline', '1');
    return m.blob().then(b => new Response(b, { status: m.status, headers: h }));
  })));
});
