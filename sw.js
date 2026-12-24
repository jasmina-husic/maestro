/*
 * Service worker dell'area riservata (pubblico, non cifrato). Ambito = la base del sito.
 *
 * - Navigazioni: con una chiave in IndexedDB serve l'index.html DECIFRATO dell'app (rotte SPA e
 *   ricariche funzionano) o la pagina .html chiesta se esiste nel manifesto; senza chiave il guscio
 *   di accesso. esci.html passa sempre dalla rete.
 * - Altre GET nell'ambito: percorso → manifesto → blob cifrato (Cache Storage, prima la cache: i
 *   nomi dipendono dal contenuto) → AES-GCM → risposta col Content-Type giusto. Le risposte decifrate
 *   non vengono mai salvate.
 * - Nuova pubblicazione: accesso/stato.json (riletto a ogni navigazione) nomina il manifesto
 *   attuale; quando cambia si carica il nuovo e si potano i blob in cache che non servono piu'
 *   (si tiene anche il manifesto precedente, per le pagine gia' aperte).
 * - Il worker puo' essere fermato in ogni momento: la chiave si ricarica da IndexedDB.
 */
'use strict';

const SCOPE = new URL(self.registration.scope).pathname;
/* Su github.io l'origine e' condivisa da tutti i siti di progetto dello stesso account: nomi legati alla base. */
const DB = `maestro-accesso:${SCOPE}`;
const PREFISSO_CACHE = `maestro:${SCOPE}:`;
const CACHE_CIFRATI = `${PREFISSO_CACHE}cifrati-v1`;
const CACHE_GUSCIO = `${PREFISSO_CACHE}guscio-v1`;
const GUSCIO = ['', 'accesso/accesso.js', 'accesso/accesso.css', 'esci.html', 'accesso/esci.js'];
const PUBBLICI = new Set(['sw.js', 'robots.txt', 'esci.html', '404.html', '.nojekyll']);
const AAD = 'maestro/v1\0';
const te = new TextEncoder();

const TIPI = {
  html: 'text/html; charset=utf-8', htm: 'text/html; charset=utf-8', js: 'text/javascript; charset=utf-8',
  mjs: 'text/javascript; charset=utf-8', css: 'text/css; charset=utf-8', json: 'application/json; charset=utf-8',
  map: 'application/json; charset=utf-8', webmanifest: 'application/manifest+json', txt: 'text/plain; charset=utf-8',
  md: 'text/markdown; charset=utf-8', xml: 'application/xml', svg: 'image/svg+xml', png: 'image/png',
  jpg: 'image/jpeg', jpeg: 'image/jpeg', gif: 'image/gif', webp: 'image/webp', avif: 'image/avif', ico: 'image/x-icon',
  woff: 'font/woff', woff2: 'font/woff2', ttf: 'font/ttf', otf: 'font/otf', mp3: 'audio/mpeg', m4a: 'audio/mp4',
  ogg: 'audio/ogg', oga: 'audio/ogg', wav: 'audio/wav', mp4: 'video/mp4', webm: 'video/webm', pdf: 'application/pdf',
  wasm: 'application/wasm',
};
const tipo = (rel) => TIPI[(rel.match(/\.([a-z0-9]+)$/i) || [])[1]?.toLowerCase()] || 'application/octet-stream';

/* ---------------------------------------------------------------- IndexedDB (apri, usa, chiudi) */
function apriDb() {
  return new Promise((ok, ko) => {
    const r = indexedDB.open(DB, 1);
    r.onupgradeneeded = () => r.result.createObjectStore('chiavi');
    r.onsuccess = () => ok(r.result);
    r.onerror = () => ko(r.error);
  });
}
async function db(modo, fn) {
  const d = await apriDb();
  return new Promise((ok, ko) => {
    const t = d.transaction('chiavi', modo);
    const req = fn(t.objectStore('chiavi'));
    t.oncomplete = () => (d.close(), ok(req && req.result));
    t.onerror = t.onabort = () => (d.close(), ko(t.error));
  });
}
const leggiSessione = async () => {
  const s = await db('readonly', (st) => st.get('attuale'));
  return s && s.ck ? s : null;
};
const salvaM = (m) =>
  db('readwrite', (st) => {
    const r = st.get('attuale');
    r.onsuccess = () => r.result && st.put({ ...r.result, m }, 'attuale');
    return r;
  });

/* ---------------------------------------------------------------- stato in memoria */
let sessione = null; // { ck, chiave, m }
let manifesti = null; // { m, file, precedente: { m, file } | null }
let coda = Promise.resolve();

async function cancellaTutto() {
  sessione = null;
  manifesti = null;
  await db('readwrite', (st) => st.delete('attuale')).catch(() => {});
  for (const k of await caches.keys()) if (k.startsWith(PREFISSO_CACHE)) await caches.delete(k);
}

async function blobCifrato(nome) {
  const url = `${SCOPE}d/${nome}.bin`;
  const cache = await caches.open(CACHE_CIFRATI);
  const c = await cache.match(url);
  if (c) return new Uint8Array(await c.arrayBuffer());
  const r = await fetch(url, { credentials: 'same-origin' });
  if (!r.ok) throw new Error(`blob ${r.status}`);
  const buf = await r.arrayBuffer();
  await cache.put(url, new Response(buf, { headers: { 'Content-Type': 'application/octet-stream' } })).catch(() => {});
  return new Uint8Array(buf);
}

async function decifra(ck, percorso, u8, z) {
  if (u8[0] !== 1) throw new Error('versione del blob sconosciuta');
  const pt = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: u8.subarray(1, 13), additionalData: te.encode(AAD + percorso) },
    ck,
    u8.subarray(13),
  );
  if (!z) return new Uint8Array(pt);
  return new Uint8Array(await new Response(new Blob([pt]).stream().pipeThrough(new DecompressionStream('gzip'))).arrayBuffer());
}

async function caricaManifesto(m, ck) {
  const dati = await decifra(ck, '\0manifest', await blobCifrato(m), true);
  return JSON.parse(new TextDecoder().decode(dati)).file;
}

async function pota() {
  if (!manifesti) return;
  const tieni = new Set([manifesti.m, ...Object.values(manifesti.file).map((v) => v[0])]);
  if (manifesti.precedente) {
    tieni.add(manifesti.precedente.m);
    for (const v of Object.values(manifesti.precedente.file)) tieni.add(v[0]);
  }
  const cache = await caches.open(CACHE_CIFRATI);
  for (const req of await cache.keys()) {
    const nome = new URL(req.url).pathname.split('/').pop().replace(/\.bin$/, '');
    if (!tieni.has(nome)) await cache.delete(req);
  }
}

/** Sessione e manifesto pronti (null = nessuna chiave). `aggiorna`: rilegge IndexedDB e stato.json. */
async function statoInterno(aggiorna) {
  if (!aggiorna && sessione && manifesti) return true;
  if (aggiorna || !sessione) sessione = await leggiSessione();
  if (!sessione) {
    manifesti = null;
    return null;
  }
  let m = (manifesti && manifesti.m) || sessione.m;
  if (aggiorna || !m) {
    try {
      const r = await fetch(`${SCOPE}accesso/stato.json`, { cache: 'no-store' });
      if (r.ok) {
        const st = await r.json();
        if (st.chiave !== sessione.chiave) {
          await cancellaTutto(); // chiave ruotata: la sessione non vale piu'
          return null;
        }
        m = st.m;
      }
    } catch {
      /* offline: si resta sul manifesto noto */
    }
  }
  if (!m) throw new Error('nessun manifesto disponibile');
  if (!manifesti || manifesti.m !== m) {
    let file;
    try {
      file = await caricaManifesto(m, sessione.ck);
    } catch (e) {
      if (manifesti) return true; // il nuovo non arriva: si tiene quello in uso
      if (!sessione.m || sessione.m === m) throw e;
      m = sessione.m;
      file = await caricaManifesto(m, sessione.ck);
    }
    manifesti = { m, file, precedente: manifesti ? { m: manifesti.m, file: manifesti.file } : null };
    if (sessione.m !== m) {
      sessione.m = m;
      await salvaM(m).catch(() => {});
    }
    pota().catch(() => {});
  }
  return true;
}
function stato(aggiorna) {
  const p = coda.then(() => statoInterno(aggiorna));
  coda = p.catch(() => {});
  return p;
}
const voce = (rel) => (manifesti && (manifesti.file[rel] || (manifesti.precedente && manifesti.precedente.file[rel]))) || null;

/* ---------------------------------------------------------------- risposte */
async function rispondi(rel, req) {
  const v = voce(rel);
  const dati = await decifra(sessione.ck, rel, await blobCifrato(v[0]), v[1]);
  const intestazioni = { 'Content-Type': tipo(rel), 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff' };
  const range = req.headers.get('Range');
  const mr = range && /^bytes=(\d*)-(\d*)$/.exec(range.trim());
  if (mr && (mr[1] || mr[2])) {
    const tot = dati.length;
    let da = mr[1] ? Number(mr[1]) : Math.max(0, tot - Number(mr[2]));
    let a = mr[1] && mr[2] ? Math.min(Number(mr[2]), tot - 1) : tot - 1;
    if (da >= tot || da > a) return new Response(null, { status: 416, headers: { 'Content-Range': `bytes */${tot}` } });
    return new Response(dati.slice(da, a + 1), {
      status: 206,
      headers: { ...intestazioni, 'Content-Range': `bytes ${da}-${a}/${tot}`, 'Accept-Ranges': 'bytes', 'Content-Length': String(a - da + 1) },
    });
  }
  return new Response(dati, { status: 200, headers: { ...intestazioni, 'Accept-Ranges': 'bytes' } });
}

async function reteOppureCache(req) {
  try {
    return await fetch(req);
  } catch (e) {
    const c = await caches.match(req.url, { cacheName: CACHE_GUSCIO, ignoreSearch: true });
    if (c) return c;
    throw e;
  }
}

async function guscio() {
  let r = null;
  try {
    r = await fetch(SCOPE, { cache: 'no-cache' });
    if (!r.ok) r = null;
  } catch {
    r = null;
  }
  if (!r) r = await caches.match(SCOPE, { cacheName: CACHE_GUSCIO });
  if (!r) return paginaErrore();
  return new Response(await r.blob(), { status: 200, headers: { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' } });
}

function paginaErrore() {
  const html = `<!doctype html><html lang="it"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex,nofollow"><title>Area riservata</title>
<body style="font:1.05rem/1.5 system-ui,sans-serif;max-width:30rem;margin:10vh auto;padding:1rem"><h1>Contenuto non disponibile</h1>
<p>Forse sei offline e questa pagina non e' ancora stata aperta su questo dispositivo. <span lang="en">Content unavailable (offline?).</span></p>
<p><a href="">Riprova</a> · <a href="${SCOPE}esci.html">Esci</a></p></body></html>`;
  return new Response(html, { status: 503, headers: { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' } });
}

async function navigazione(rel, req) {
  if (rel === 'esci.html') return reteOppureCache(req);
  try {
    if (!(await stato(true))) return guscio();
    const nome = /\.html?$/i.test(rel) && rel !== 'index.html' && voce(rel) ? rel : 'index.html';
    return await rispondi(nome, req);
  } catch {
    return paginaErrore();
  }
}

async function risorsa(rel, req) {
  try {
    if ((await stato(false)) && voce(rel)) return await rispondi(rel, req);
  } catch {
    /* sotto: la rete risponde come farebbe senza worker (404.html per l'ignoto) */
  }
  return fetch(req);
}

/* ---------------------------------------------------------------- eventi */
self.addEventListener('install', (e) => {
  e.waitUntil(
    caches
      .open(CACHE_GUSCIO)
      .then((c) => c.addAll(GUSCIO.map((p) => new Request(SCOPE + p, { cache: 'reload' }))))
      .catch(() => {})
      .then(() => self.skipWaiting()),
  );
});

self.addEventListener('activate', (e) => {
  e.waitUntil(
    caches
      .keys()
      .then((ks) => Promise.all(ks.filter((k) => k.startsWith(PREFISSO_CACHE) && k !== CACHE_CIFRATI && k !== CACHE_GUSCIO).map((k) => caches.delete(k))))
      .then(() => self.clients.claim()),
  );
});

self.addEventListener('message', (e) => {
  if (e.data === 'esci') {
    sessione = null;
    manifesti = null;
    e.waitUntil(
      cancellaTutto().then(() => e.ports[0] && e.ports[0].postMessage('ok')),
    );
  }
});

self.addEventListener('fetch', (e) => {
  const req = e.request;
  if (req.method !== 'GET') return;
  const url = new URL(req.url);
  if (url.origin !== self.location.origin || !url.pathname.startsWith(SCOPE)) return;
  let rel;
  try {
    rel = decodeURIComponent(url.pathname.slice(SCOPE.length));
  } catch {
    return;
  }
  if (rel.startsWith('d/')) return; // blob cifrati: li chiede solo il worker stesso
  if (req.mode === 'navigate') return e.respondWith(navigazione(rel, req));
  if (PUBBLICI.has(rel) || rel.startsWith('accesso/')) return e.respondWith(reteOppureCache(req));
  e.respondWith(risorsa(rel, req));
});
