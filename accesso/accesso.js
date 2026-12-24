/*
 * Guscio di accesso (pubblico, non cifrato). Deriva la chiave dalla password, sblocca la chiave del
 * contenuto come CryptoKey NON estraibile, la salva in IndexedDB per il service worker, registra il
 * service worker e va all'app (o all'indirizzo chiesto per primo: questa pagina e' anche 404.html).
 * Deve restare allineato a tools/pubblica/cripto.mjs (apriChiave).
 */
(function () {
  'use strict';
  var BASE = document.documentElement.getAttribute('data-base') || '/';
  var DB = 'maestro-accesso:' + BASE;
  var te = new TextEncoder();
  var $ = function (id) { return document.getElementById(id); };
  var subtle = window.crypto && window.crypto.subtle;
  var ERRORE_CREDENZIALI = 'Nome utente o password non corretti. · Wrong username or password.';

  function b64(s) {
    var bin = atob(s), u8 = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) u8[i] = bin.charCodeAt(i);
    return u8;
  }
  function hex(buf) {
    return Array.prototype.map.call(new Uint8Array(buf), function (b) { return ('0' + b.toString(16)).slice(-2); }).join('');
  }
  function unisci(a, b) { var u = new Uint8Array(a.length + b.length); u.set(a, 0); u.set(b, a.length); return u; }
  function normalizzaUtente(u) { return String(u).normalize('NFKC').trim().toLowerCase(); }

  function apriDb() {
    return new Promise(function (ok, ko) {
      var r = indexedDB.open(DB, 1);
      r.onupgradeneeded = function () { r.result.createObjectStore('chiavi'); };
      r.onsuccess = function () { ok(r.result); };
      r.onerror = function () { ko(r.error); };
    });
  }
  function db(modo, fn) {
    return apriDb().then(function (d) {
      return new Promise(function (ok, ko) {
        var t = d.transaction('chiavi', modo), st = t.objectStore('chiavi'), req = fn(st);
        t.oncomplete = function () { d.close(); ok(req && req.result); };
        t.onerror = t.onabort = function () { d.close(); ko(t.error); };
      });
    });
  }
  var leggiSessione = function () { return db('readonly', function (s) { return s.get('attuale'); }); };
  var salvaSessione = function (v) { return db('readwrite', function (s) { return s.put(v, 'attuale'); }); };
  var cancellaSessione = function () { return db('readwrite', function (s) { return s.delete('attuale'); }); };

  /** Dove andare dopo l'accesso: l'indirizzo di questa pagina se e' un percorso interno, se no la base. */
  function destinazione() {
    var p = location.pathname;
    if (p.indexOf(BASE) !== 0) return BASE;
    var rel = p.slice(BASE.length);
    if (rel === '' || rel === 'index.html' || rel === '404.html' || rel === 'esci.html') return BASE;
    return p + location.search + location.hash;
  }

  function scaricaJson(nome) {
    return fetch(BASE + 'accesso/' + nome, { cache: 'no-cache', credentials: 'same-origin' }).then(function (r) {
      if (!r.ok) throw new Error('HTTP ' + r.status);
      return r.json();
    });
  }

  /** Utente sconosciuto e password sbagliata: stesso lavoro (PBKDF2 + AES-KW che fallisce), stesso errore. */
  function apriChiave(utenti, nome, password) {
    var norm = normalizzaUtente(nome);
    return subtle.digest('SHA-256', unisci(b64(utenti.sale), te.encode('utente\0' + norm))).then(function (d) {
      var indice = hex(d), r = utenti.utenti[indice];
      var preparato = r ? Promise.resolve(r) : subtle.digest('SHA-256', te.encode('finto\0' + indice)).then(function (f) {
        var k = new Uint8Array(40); crypto.getRandomValues(k);
        return { s: null, sale: new Uint8Array(f).slice(0, 16), i: utenti.iterazioni || 600000, kb: k };
      });
      return preparato.then(function (rec) {
        var sale = rec.sale || b64(rec.s), wrapped = rec.kb || b64(rec.k);
        return subtle.importKey('raw', te.encode(String(password).normalize('NFC')), 'PBKDF2', false, ['deriveKey'])
          .then(function (base) {
            return subtle.deriveKey(
              { name: 'PBKDF2', hash: 'SHA-256', salt: unisci(sale, te.encode('\0' + norm)), iterations: rec.i },
              base, { name: 'AES-KW', length: 256 }, false, ['unwrapKey']);
          })
          .then(function (kek) {
            return subtle.unwrapKey('raw', wrapped, kek, 'AES-KW', { name: 'AES-GCM' }, false, ['decrypt']);
          });
      });
    });
  }

  function attivaServiceWorker() {
    return navigator.serviceWorker.register(BASE + 'sw.js', { scope: BASE, updateViaCache: 'none' }).then(function () {
      return navigator.serviceWorker.ready;
    }).then(function () {
      if (navigator.serviceWorker.controller) return;
      // Il worker fa clients.claim(): aspetta che controlli questa pagina (al massimo 3 s, poi si naviga comunque).
      return new Promise(function (ok) {
        navigator.serviceWorker.addEventListener('controllerchange', ok, { once: true });
        setTimeout(ok, 3000);
      });
    });
  }

  function mostraErrore(msg) {
    var e = $('errore');
    e.textContent = msg;
    e.hidden = !msg;
    $('stato').textContent = '';
  }

  function vai() {
    var meta = destinazione();
    try { sessionStorage.setItem('maestro-rinvio', String(Date.now())); } catch (e) { /* niente */ }
    location.replace(meta);
  }

  function nonSupportato() {
    return !('serviceWorker' in navigator) || !subtle || !window.indexedDB || !window.isSecureContext;
  }

  function avvio() {
    var form = $('accesso');
    $('mostra').addEventListener('change', function () { $('password').type = this.checked ? 'text' : 'password'; });

    if (nonSupportato()) {
      mostraErrore('Questo browser non permette l\'accesso (servono service worker e WebCrypto; le finestre private spesso li disattivano). · This browser is not supported.');
      $('entra').disabled = true;
      return;
    }

    // Gia' connessa/o (ricarica forzata, primo arrivo su un link profondo): rientra senza password.
    // Guardia contro i cicli: un solo rinvio automatico ogni 10 s.
    leggiSessione().then(function (s) {
      if (!s || !s.ck) return;
      var ultimo = 0;
      try { ultimo = Number(sessionStorage.getItem('maestro-rinvio')) || 0; } catch (e) { /* niente */ }
      if (Date.now() - ultimo < 10000) {
        return cancellaSessione().then(function () { mostraErrore('Sessione non valida: accedi di nuovo. · Session expired, please sign in again.'); });
      }
      $('stato').textContent = 'Apertura… · Opening…';
      return scaricaJson('stato.json').then(function (st) {
        if (st.chiave !== s.chiave) return cancellaSessione().then(function () { $('stato').textContent = ''; });
        return attivaServiceWorker().then(vai);
      }, function () { return attivaServiceWorker().then(vai); });
    }).catch(function () { /* nessuna sessione leggibile: resta il modulo */ });

    form.addEventListener('submit', function (ev) {
      ev.preventDefault();
      var nome = $('utente').value, pw = $('password').value;
      $('utente').removeAttribute('aria-invalid');
      $('password').removeAttribute('aria-invalid');
      if (!normalizzaUtente(nome) || !pw) {
        mostraErrore('Inserisci nome utente e password. · Enter username and password.');
        (normalizzaUtente(nome) ? $('password') : $('utente')).focus();
        return;
      }
      mostraErrore('');
      $('entra').disabled = true;
      $('stato').textContent = 'Verifica in corso, qualche secondo… · Checking, a few seconds…';
      var utenti;
      scaricaJson('utenti.json').then(function (u) {
        utenti = u;
        return apriChiave(u, nome, pw).catch(function () { throw new Error('credenziali'); });
      }).then(function (ck) {
        $('stato').textContent = 'Accesso riuscito, apertura… · Signed in, opening…';
        try { sessionStorage.removeItem('maestro-rinvio'); } catch (e) { /* niente */ }
        return salvaSessione({ ck: ck, chiave: utenti.chiave, m: null, quando: Date.now() });
      }).then(attivaServiceWorker).then(function () {
        location.replace(destinazione());
      }).catch(function (e) {
        $('entra').disabled = false;
        if (e && e.message === 'credenziali') {
          mostraErrore(ERRORE_CREDENZIALI);
          $('password').setAttribute('aria-invalid', 'true');
          $('password').select();
          $('password').focus();
        } else {
          mostraErrore('Accesso non riuscito (connessione o browser). Riprova. · Sign-in failed (network or browser), try again.');
        }
      });
    });
  }

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', avvio);
  else avvio();
})();
