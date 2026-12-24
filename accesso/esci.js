/* Uscita: chiave e cache cancellate, service worker avvisato e deregistrato, poi la pagina di accesso. */
(function () {
  'use strict';
  var BASE = document.documentElement.getAttribute('data-base') || '/';

  /* Solo la registrazione di questo sito: su github.io altri siti dello stesso account condividono l'origine. */
  function nostra(reg) { return new URL(reg.scope).pathname === BASE; }

  function conLimite(p, ms) {
    return Promise.race([p, new Promise(function (ok) { setTimeout(ok, ms); })]).catch(function () {});
  }

  function avvisaWorker() {
    if (!('serviceWorker' in navigator)) return Promise.resolve();
    return navigator.serviceWorker.getRegistrations().then(function (regs) {
      return Promise.all(regs.filter(nostra).map(function (reg) {
        var w = reg.active || reg.waiting || reg.installing;
        if (!w) return null;
        return new Promise(function (ok) {
          var canale = new MessageChannel();
          canale.port1.onmessage = function () { ok(); };
          w.postMessage('esci', [canale.port2]);
        });
      }));
    });
  }

  function cancellaCache() {
    if (!window.caches) return Promise.resolve();
    return caches.keys().then(function (ks) {
      return Promise.all(ks.filter(function (k) { return k.indexOf('maestro:' + BASE + ':') === 0; }).map(function (k) { return caches.delete(k); }));
    });
  }

  function cancellaDb() {
    return new Promise(function (ok) {
      var r = indexedDB.deleteDatabase('maestro-accesso:' + BASE);
      r.onsuccess = r.onerror = r.onblocked = function () { ok(); };
    });
  }

  function deregistra() {
    if (!('serviceWorker' in navigator)) return Promise.resolve();
    return navigator.serviceWorker.getRegistrations().then(function (regs) {
      return Promise.all(regs.filter(nostra).map(function (r) { return r.unregister(); }));
    });
  }

  try { sessionStorage.removeItem('maestro-rinvio'); } catch (e) { /* niente */ }
  conLimite(avvisaWorker(), 2000)
    .then(function () { return conLimite(cancellaCache(), 3000); })
    .then(function () { return conLimite(cancellaDb(), 3000); })
    .then(function () { return conLimite(deregistra(), 3000); })
    .then(function () {
      document.getElementById('stato').textContent = 'Sei uscita/o. · Signed out.';
      location.replace(BASE);
    });
})();
