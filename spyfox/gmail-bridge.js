/*
 * SpyFox 2.0 · gmail-bridge.js (world: MAIN en mail.google.com)
 * ---------------------------------------------------------------
 * Puente mínimo de solo lectura para exponer el token de sesión `ik`
 * que Gmail ya publica en window.GLOBALS[9], permitiendo al content script
 * leer el contenido completo de correos (view=pt, solo lectura, sin marcar
 * como leídos) para que el análisis en bandeja sea 100% idéntico al interior.
 */
(function () {
  'use strict';

  function extractIk() {
    try {
      if (Array.isArray(window.GLOBALS)) {
        const g9 = window.GLOBALS[9];
        if (typeof g9 === 'string' && /^[a-z0-9]{6,24}$/i.test(g9)) return g9;
        for (let i = 0; i < Math.min(25, window.GLOBALS.length); i++) {
          const v = window.GLOBALS[i];
          if (typeof v === 'string' && /^[a-f0-9]{10}$/i.test(v)) return v;
        }
      }
      if (typeof window.GM_ID_KEY === 'string' && /^[a-z0-9]{6,24}$/i.test(window.GM_ID_KEY)) {
        return window.GM_ID_KEY;
      }
    } catch (_) {}
    return '';
  }

  function publish() {
    const ik = extractIk();
    if (!ik) return false;
    try {
      document.documentElement.dataset.spyfoxIk = ik;
      window.dispatchEvent(new CustomEvent('spyfox-ik-ready', { detail: { ik: ik } }));
    } catch (_) {}
    return true;
  }

  if (!publish()) {
    let attempts = 0;
    const timer = setInterval(function () {
      attempts++;
      if (publish() || attempts >= 30) clearInterval(timer);
    }, 300);
  }
})();
