/*
 * SpyFox 2.0 · content.js
 * ---------------------------------------------------------------
 * Se ejecuta en Gmail (mail.google.com) y Outlook Web
 * (outlook.live.com, outlook.office.com, outlook.office365.com).
 *
 * Capacidades:
 *  - Análisis híbrido instantáneo (heurísticas 2.0 + NVIDIA NIM en la nube)
 *  - Tema adaptativo automático Claro/Oscuro (detecta tema real del cliente web y sistema)
 *  - Panel flotante con 3 pestañas: Resumen | Enlaces y Adjuntos | SpyFox Bot (Chat IA)
 *  - Acciones reales: Eliminar correo, Marcar Spam, Bloquear remitente/dominio, Confiar
 *  - Escudo anti-clics para enlaces en correos peligrosos (y opcional en sospechosos)
 *  - Etiquetado y atenuación en la bandeja de entrada para remitentes bloqueados/peligrosos
 *  - Construcción 100% segura con createElement/textContent (cero innerHTML)
 */
(function () {
  'use strict';

  if (window.__spyfoxV2Loaded) return;
  window.__spyfoxV2Loaded = true;

  const DEFAULTS = window.SpyFoxDefaults;
  const ANALYZER = window.SpyFoxAnalyzer;
  const KEYS = DEFAULTS.STORAGE_KEYS;

  const IS_GMAIL = location.hostname === 'mail.google.com';
  const IS_OUTLOOK = /(^|\.)outlook\.(live|office|office365)\.com$/i.test(location.hostname);
  const PROVIDER = IS_OUTLOOK ? 'outlook' : 'gmail';

  const MAX_HISTORY = 100;
  const MAX_SEEN = 1000;
  const MAX_ALERTS = 500;
  const DEBOUNCE_MS = 320;

  // ===== Estado en memoria =================================================

  let settings = DEFAULTS.mergeSettings(null);
  let blockedList = [];   // [{ value, type, name, date }]
  let trustedList = [];   // [{ value, type, date }]
  let highRiskEmails = new Set(); // remitentes que dieron rojo en esta sesión/historial
  let myAccount = '';
  let detectedOrg = '';
  const cache = new Map(); // clave -> { datos, reglas, ia, chat: [], activeTab, aviso, messageEl }
  const deepBySig = new Map(); // "email|asunto" -> { datos, reglas, ia }
  let activeEmailKey = '';
  const alertSeen = new Set();
  let overlay = null;      // { tipo: 'panel'|'resumen', clave, chip, nodo }
  let linkModal = null;
  let scanTimer = null;
  let observer = null;
  let toastTimer = null;

  // ===== Utilidades seguras de Chrome y DOM ================================

  function extAlive() {
    try { return !!(chrome && chrome.runtime && chrome.runtime.id); } catch (_) { return false; }
  }

  function assetUrl(rel) {
    try {
      if (extAlive() && chrome.runtime.getURL) return chrome.runtime.getURL(rel);
    } catch (_) {}
    return rel;
  }

  function readStorage(keys) {
    return new Promise(function (resolve) {
      if (!extAlive()) return resolve({});
      try {
        chrome.storage.local.get(keys, function (r) {
          void chrome.runtime.lastError;
          resolve(r || {});
        });
      } catch (_) { resolve({}); }
    });
  }

  function writeStorage(obj) {
    return new Promise(function (resolve) {
      if (!extAlive()) return resolve();
      try {
        chrome.storage.local.set(obj, function () {
          void chrome.runtime.lastError;
          resolve();
        });
      } catch (_) { resolve(); }
    });
  }

  function sendBG(msg) {
    return new Promise(function (resolve) {
      if (!extAlive()) return resolve({ ok: false, estado: 'error', error: 'Extensión recargada. Recarga la pestaña.' });
      try {
        chrome.runtime.sendMessage(msg, function (r) {
          const err = chrome.runtime.lastError;
          if (err || !r) resolve({ ok: false, estado: 'error', error: 'No se pudo contactar con el servicio de SpyFox.' });
          else resolve(r);
        });
      } catch (_) {
        resolve({ ok: false, estado: 'error', error: 'La extensión se actualizó. Recarga la pestaña.' });
      }
    });
  }

  let writeQueue = Promise.resolve();
  function enqueue(fn) {
    writeQueue = writeQueue.then(fn).catch(function (e) { console.debug('[SpyFox]', e); });
    return writeQueue;
  }

  function el(tag, cls, text) {
    const n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text !== undefined) n.textContent = text;
    return n;
  }

  /** Renderiza texto con negritas **texto** de forma 100% segura (sin innerHTML) */
  function appendSafeRichText(container, raw) {
    const cleaned = String(raw || '').replace(/^#{1,4}\s+/gm, '').replace(/^\s*[-*]\s+/gm, '• ');
    const parts = cleaned.split(/(\*\*[^*]+\*\*)/g);
    parts.forEach(function (part) {
      if (part.startsWith('**') && part.endsWith('**') && part.length > 4) {
        container.appendChild(el('strong', '', part.slice(2, -2)));
      } else if (part) {
        container.appendChild(document.createTextNode(part));
      }
    });
  }

  const SVG_NS = 'http://www.w3.org/2000/svg';
  function svgIcon(kind) {
    const svg = document.createElementNS(SVG_NS, 'svg');
    svg.setAttribute('viewBox', '0 0 24 24');
    svg.setAttribute('class', 'spyfox-ic');
    svg.setAttribute('aria-hidden', 'true');
    svg.setAttribute('fill', 'none');
    svg.setAttribute('stroke', 'currentColor');
    svg.setAttribute('stroke-width', '2.2');
    svg.setAttribute('stroke-linecap', 'round');
    svg.setAttribute('stroke-linejoin', 'round');

    const add = function (tag, attrs) {
      const node = document.createElementNS(SVG_NS, tag);
      Object.keys(attrs).forEach(function (k) { node.setAttribute(k, attrs[k]); });
      svg.appendChild(node);
    };

    if (kind === 'rojo' || kind === 'bloqueado') {
      add('path', { d: 'M12 2 4 5v6c0 5 3.4 9.3 8 11 4.6-1.7 8-6 8-11V5z' });
      add('path', { d: 'M12 8v5M12 16h.01' });
    } else if (kind === 'amarillo') {
      add('path', { d: 'M10.3 3.9 1.8 18a2 2 0 0 0 1.7 3h17a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0z' });
      add('path', { d: 'M12 9v4M12 17h.01' });
    } else {
      add('path', { d: 'M12 2 4 5v6c0 5 3.4 9.3 8 11 4.6-1.7 8-6 8-11V5z' });
      add('path', { d: 'm9 12 2 2 4-4' });
    }
    return svg;
  }

  function showToast(text) {
    const old = document.getElementById('spyfox-toast');
    if (old) old.remove();
    clearTimeout(toastTimer);
    const t = el('div', 'spyfox-toast', text);
    t.id = 'spyfox-toast';
    t.setAttribute('role', 'status');
    t.dataset.spyfoxTheme = resolveTheme();
    document.body.appendChild(t);
    toastTimer = setTimeout(function () { t.remove(); }, 3400);
  }

  // ===== Detección inteligente de tema Claro / Oscuro ======================

  function rgbLuminance(bg) {
    const m = String(bg || '').match(/rgba?\((\d+),\s*(\d+),\s*(\d+)(?:,\s*([\d.]+))?/);
    if (!m) return null;
    const alpha = m[4] !== undefined ? parseFloat(m[4]) : 1;
    if (alpha < 0.2) return null;
    const r = Number(m[1]) / 255;
    const g = Number(m[2]) / 255;
    const b = Number(m[3]) / 255;
    return 0.2126 * r + 0.7152 * g + 0.0722 * b;
  }

  function resolveTheme() {
    if (settings.theme === 'dark') return 'dark';
    if (settings.theme === 'light') return 'light';
    // Auto: inspeccionamos el lienzo del correo actual (soporta Gmail/Outlook oscuro aunque el SO sea claro)
    const probes = [
      document.querySelector('[role="main"]'),
      document.body,
      document.documentElement
    ];
    for (let i = 0; i < probes.length; i++) {
      if (!probes[i]) continue;
      const lum = rgbLuminance(getComputedStyle(probes[i]).backgroundColor);
      if (lum !== null) return lum < 0.42 ? 'dark' : 'light';
    }
    return window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
  }

  function applyThemeAll() {
    const theme = resolveTheme();
    document.querySelectorAll('.spyfox-root, .spyfox-chip, .spyfox-tira, .spyfox-modal-fondo, .spyfox-toast, .spyfox-fab, .spyfox-scan-hud, .spyfox-scan-menu').forEach(function (n) {
      n.dataset.spyfoxTheme = theme;
    });
  }

  // ===== Adaptadores Gmail y Outlook Web ===================================

  const EMAIL_RX = /[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}/i;

  function detectAccount() {
    let m = document.title.match(EMAIL_RX);
    if (!m) {
      const elAcc = document.querySelector('a[aria-label*="@"], button[aria-label*="@"], [data-email]');
      const raw = elAcc ? (elAcc.getAttribute('data-email') || elAcc.getAttribute('aria-label') || '') : '';
      m = raw.match(EMAIL_RX);
    }
    return m ? m[0].toLowerCase() : '';
  }

  function activeOrg() {
    if (settings.orgDomain && settings.orgDomain.trim()) {
      return settings.orgDomain.trim().toLowerCase().replace(/^@/, '');
    }
    return detectedOrg;
  }

  function refreshAccount() {
    const email = detectAccount();
    if (!email || email === myAccount) return;
    myAccount = email;
    const dom = ANALYZER.dominioDeEmail(email);
    detectedOrg = DEFAULTS.isFreeProvider(dom) ? '' : dom;
    const patch = {};
    patch[KEYS.account] = { email: myAccount, org: detectedOrg, provider: PROVIDER };
    writeStorage(patch);
  }

  function hashStr(s) {
    let h = 5381;
    for (let i = 0; i < s.length; i++) h = ((h << 5) + h + s.charCodeAt(i)) | 0;
    return (h >>> 0).toString(36);
  }

  function findMessageBodies() {
    if (IS_OUTLOOK) {
      const list = Array.from(document.querySelectorAll(
        'div[aria-label="Cuerpo del mensaje"], div[aria-label="Message body"], div[id*="UniqueMessageBody"]'
      ));
      if (list.length) return list;
      return Array.from(document.querySelectorAll('div[role="document"]')).filter(function (d) {
        return d.innerText && d.innerText.trim().length > 15;
      });
    }
    return Array.from(document.querySelectorAll('div.a3s'));
  }

  function getMessageContainer(bodyEl) {
    if (IS_OUTLOOK) {
      return bodyEl.closest('[data-convid]') ||
        bodyEl.closest('[role="region"]') ||
        bodyEl.closest('[role="main"]') ||
        bodyEl.parentElement;
    }
    return bodyEl.closest('div.adn, div[data-message-id]') || bodyEl.closest('[role="listitem"]');
  }

  function extractReplyTo(container) {
    if (!container) return '';
    // Gmail oculta o muestra filas de cabecera con "responder a" / "reply-to"
    const rows = Array.from(container.querySelectorAll('tr, div.ajv, span[aria-label]'));
    for (let i = 0; i < rows.length; i++) {
      const txt = (rows[i].textContent || '').trim();
      if (/^(responder\s+a|reply-to)\s*:/i.test(txt)) {
        const m = txt.match(EMAIL_RX);
        if (m) return m[0].toLowerCase();
      }
    }
    return '';
  }

  function extractAttachments(container) {
    if (!container) return [];
    const seen = new Set();
    const out = [];
    const selectors = IS_OUTLOOK
      ? '[aria-label*="adjunto" i], [aria-label*="attachment" i], [data-testid*="Attachment"], a[download]'
      : 'div.aQH span.aV3, div.aZo [download_url], span.aV3, a[download]';

    container.querySelectorAll(selectors).forEach(function (node) {
      let name = (node.getAttribute('download') || node.getAttribute('title') || node.textContent || '').trim();
      const dl = node.getAttribute('download_url') || '';
      if (dl && dl.includes(':')) {
        const parts = dl.split(':');
        if (parts.length >= 2 && parts[1]) name = decodeURIComponent(parts[1]);
      }
      if (!name || name.length > 140 || !/\.[a-z0-9]{2,6}$/i.test(name)) return;
      const key = name.toLowerCase();
      if (seen.has(key)) return;
      seen.add(key);
      out.push({ nombre: name, tamano: '' });
    });
    return out;
  }

  function extractEmailData(bodyEl) {
    const container = getMessageContainer(bodyEl);
    if (!container) return null;

    let email = '';
    let nombre = '';
    let anchor = null;

    if (IS_OUTLOOK) {
      const candidates = Array.from(container.querySelectorAll(
        'span[title*="@"], button[aria-label*="@"], span[aria-label*="@"], div[aria-label*="@"]'
      ));
      for (let i = 0; i < candidates.length; i++) {
        const c = candidates[i];
        const raw = c.getAttribute('title') || c.getAttribute('aria-label') || c.textContent || '';
        const m = raw.match(EMAIL_RX);
        if (m && m[0].toLowerCase() !== myAccount) {
          email = m[0].toLowerCase();
          nombre = (c.textContent || raw).replace(email, '').replace(/[<>()]/g, '').trim() || email;
          anchor = c;
          break;
        }
      }
      if (!email) {
        const fallback = container.textContent.slice(0, 600).match(EMAIL_RX);
        if (fallback) email = fallback[0].toLowerCase();
      }
    } else {
      anchor = container.querySelector('span.gD[email], h3 span[email]') || container.querySelector('[email]');
      if (anchor) {
        email = (anchor.getAttribute('email') || '').trim().toLowerCase();
        nombre = (anchor.getAttribute('name') || anchor.textContent || '').trim();
      }
    }

    if (!email) return null;

    const mainZone = bodyEl.closest('[role="main"]') || document;
    const subjNode = IS_OUTLOOK
      ? (mainZone.querySelector('[role="heading"][aria-level="2"], span.allowTextSelection, div[role="heading"]') || document.querySelector('[role="heading"]'))
      : (mainZone.querySelector('h2.hP') || document.querySelector('h2.hP'));
    const asunto = subjNode ? subjNode.textContent.trim() : '';

    const cuerpo = (bodyEl.innerText || bodyEl.textContent || '').trim();
    const enlaces = Array.from(bodyEl.querySelectorAll('a[href]')).map(function (a) {
      return {
        texto: (a.innerText || a.textContent || a.getAttribute('title') || '').trim(),
        href: a.href
      };
    });
    const adjuntos = extractAttachments(container);
    const replyTo = extractReplyTo(container);

    const msgId = container.getAttribute('data-message-id') ||
      container.getAttribute('data-legacy-message-id') || '';
    const contentHash = hashStr(email + '|' + asunto + '|' + cuerpo.slice(0, 220));
    const clave = msgId ? (msgId + '_' + contentHash) : ('sf_' + contentHash);

    return {
      clave: clave,
      nombre: nombre,
      email: email,
      replyTo: replyTo,
      asunto: asunto,
      cuerpo: cuerpo,
      enlaces: enlaces,
      adjuntos: adjuntos,
      anchor: anchor,
      container: container
    };
  }

  // ===== Acciones reales sobre Gmail / Outlook =============================

  function findVisibleButton(selectors) {
    for (let i = 0; i < selectors.length; i++) {
      const list = Array.from(document.querySelectorAll(selectors[i]));
      const visible = list.find(function (btn) {
        const r = btn.getBoundingClientRect();
        return r.width > 0 && r.height > 0 && btn.offsetParent !== null;
      });
      if (visible) return visible;
    }
    return null;
  }

  function triggerNativeDelete(entrada) {
    const selectors = IS_OUTLOOK
      ? [
          'button[aria-label="Eliminar"]', 'button[aria-label="Delete"]',
          'button[title="Eliminar"]', 'button[title="Delete"]',
          'button[name="Eliminar"]', 'button[name="Delete"]'
        ]
      : [
          'div[role="button"][act="10"]',
          'div[role="button"][aria-label="Eliminar"]',
          'div[role="button"][aria-label="Delete"]',
          'div[role="button"][data-tooltip="Eliminar"]',
          'div[role="button"][data-tooltip="Delete"]'
        ];
    const btn = findVisibleButton(selectors);
    if (!btn) {
      showToast('No se encontró el botón de eliminar en esta vista. Usa el ícono de papelera arriba.');
      return false;
    }
    cerrarSuperpuesto(false);
    btn.click();
    showToast('Correo movido a la papelera.');
    return true;
  }

  function triggerNativeSpam(entrada) {
    const selectors = IS_OUTLOOK
      ? [
          'button[aria-label*="no deseado" i]', 'button[aria-label*="Junk" i]',
          'button[aria-label*="Suplantación" i]', 'button[aria-label*="Phishing" i]',
          'button[aria-label*="Informar" i]', 'button[aria-label*="Report" i]'
        ]
      : [
          'div[role="button"][act="9"]',
          'div[role="button"][aria-label*="spam" i]',
          'div[role="button"][data-tooltip*="spam" i]'
        ];
    const btn = findVisibleButton(selectors);
    if (!btn) {
      showToast('No se encontró el botón de Spam en esta vista. Puedes bloquearlo en SpyFox.');
      return false;
    }
    cerrarSuperpuesto(false);
    btn.click();
    showToast('Correo marcado como Spam / Phishing.');
    return true;
  }

  function blockSenderOrDomain(entrada, blockDomain) {
    const email = entrada.datos.email;
    const dom = ANALYZER.dominioDeEmail(email);
    const value = blockDomain && dom && !DEFAULTS.isFreeProvider(dom) ? dom : email;
    const type = (value === dom && !value.includes('@')) ? 'domain' : 'email';

    return enqueue(async function () {
      const r = await readStorage(KEYS.blocked);
      const list = Array.isArray(r[KEYS.blocked]) ? r[KEYS.blocked] : [];
      if (!list.some(function (x) { return x.value === value; })) {
        list.unshift({
          value: value,
          type: type,
          name: entrada.datos.nombre || email,
          date: Date.now()
        });
      }
      blockedList = list;
      const patch = {};
      patch[KEYS.blocked] = list;
      // Si estaba en lista de confianza, quitarlo
      const tr = await readStorage(KEYS.trusted);
      const tList = (Array.isArray(tr[KEYS.trusted]) ? tr[KEYS.trusted] : [])
        .filter(function (x) { return x.value !== email && x.value !== dom; });
      trustedList = tList;
      patch[KEYS.trusted] = tList;

      await writeStorage(patch);
      reanalyzeEntry(entrada, (type === 'domain' ? 'Dominio @' + value : value) + ' bloqueado en SpyFox.');
      tagInboxRows();
      showToast('Bloqueado: ' + (type === 'domain' ? '@' + value : value));
    });
  }

  function trustSender(entrada) {
    const email = entrada.datos.email;
    const dom = ANALYZER.dominioDeEmail(email);
    return enqueue(async function () {
      const r = await readStorage(KEYS.trusted);
      const list = Array.isArray(r[KEYS.trusted]) ? r[KEYS.trusted] : [];
      if (!list.some(function (x) { return x.value === email; })) {
        list.unshift({ value: email, type: 'email', date: Date.now() });
      }
      trustedList = list;
      const br = await readStorage(KEYS.blocked);
      const bList = (Array.isArray(br[KEYS.blocked]) ? br[KEYS.blocked] : [])
        .filter(function (x) { return x.value !== email && x.value !== dom; });
      blockedList = bList;

      const patch = {};
      patch[KEYS.trusted] = list;
      patch[KEYS.blocked] = bList;
      await writeStorage(patch);
      reanalyzeEntry(entrada, email + ' añadido a tu lista de confianza.');
      tagInboxRows();
      showToast('Añadido a remitentes de confianza.');
    });
  }

  // ===== Análisis (Heurísticas 2.0 + NVIDIA NIM) ===========================

  function runHeuristics(datos) {
    return ANALYZER.analyzeEmail({
      nombre: datos.nombre,
      email: datos.email,
      replyTo: datos.replyTo,
      asunto: datos.asunto,
      cuerpo: datos.cuerpo,
      enlaces: datos.enlaces,
      adjuntos: datos.adjuntos,
      org: activeOrg(),
      blocked: blockedList,
      trusted: trustedList,
      sensitivity: settings.sensitivity,
      scanAttachments: settings.scanAttachments
    });
  }

  function combinedResult(entrada) {
    return ANALYZER.combinarConIA(entrada.reglas, entrada.ia);
  }

  function reanalyzeEntry(entrada, aviso) {
    entrada.reglas = runHeuristics(entrada.datos);
    if (aviso !== undefined) entrada.aviso = aviso;
    const res = combinedResult(entrada);
    if (res.level === 'rojo') highRiskEmails.add(entrada.datos.email);
    redrawEntry(entrada);
    saveToHistory(entrada.datos, res);
  }

  function requestAI(entrada, force) {
    if (!extAlive()) return;
    if (!settings.aiEnabled) {
      entrada.ia = { estado: 'desactivada' };
      redrawEntry(entrada);
      return;
    }
    if (!force && !settings.aiAutoAnalyze) {
      entrada.ia = { estado: 'manual' };
      redrawEntry(entrada);
      return;
    }
    if (entrada.reglas && entrada.reglas.trusted && !force) {
      entrada.ia = { estado: 'omitida-confianza' };
      redrawEntry(entrada);
      return;
    }
    if (!force && entrada.ia && (entrada.ia.estado === 'pendiente' || entrada.ia.estado === 'listo')) return;

    entrada.ia = { estado: 'pendiente' };
    redrawEntry(entrada);

    sendBG({
      tipo: 'analizar-ia',
      forzar: !!force,
      datos: {
        nombre: entrada.datos.nombre,
        email: entrada.datos.email,
        replyTo: entrada.datos.replyTo,
        asunto: entrada.datos.asunto,
        cuerpo: entrada.datos.cuerpo,
        enlaces: entrada.datos.enlaces,
        adjuntos: entrada.datos.adjuntos,
        org: activeOrg()
      },
      reglas: {
        score: entrada.reglas.score,
        level: entrada.reglas.level,
        reasons: entrada.reglas.reasons
      }
    }).then(function (resp) {
      entrada.ia = resp || { estado: 'error', error: 'Sin respuesta de IA.' };
      const finalRes = combinedResult(entrada);
      const sig = rowSig(entrada.datos.email, entrada.datos.asunto);
      deepBySig.set(sig, { datos: entrada.datos, reglas: entrada.reglas, ia: entrada.ia });
      if (finalRes.level === 'rojo') highRiskEmails.add(entrada.datos.email);
      redrawEntry(entrada);
      if (entrada.ia.estado === 'listo') {
        saveToHistory(entrada.datos, finalRes);
        tagInboxRows();
      }
    });
  }

  // ===== Renderizado: Chip en cabecera =====================================

  function chipMeta(entrada) {
    const r = combinedResult(entrada);
    if (r.trusted) {
      return { cls: 'confiado', icon: 'verde', text: 'Confiable · Lista blanca', aria: 'Remitente de confianza' };
    }
    if (r.blocked) {
      return { cls: 'bloqueado', icon: 'bloqueado', text: 'Bloqueado · ' + r.score, aria: 'Remitente bloqueado, puntaje ' + r.score };
    }
    const pending = entrada.ia && entrada.ia.estado === 'pendiente';
    if (pending && r.level !== 'rojo') {
      return { cls: 'analizando', icon: null, text: 'Analizando IA…', aria: 'Analizando correo con NVIDIA IA' };
    }
    if (r.level === 'rojo') {
      return { cls: 'rojo', icon: 'rojo', text: 'Peligro · ' + r.score, aria: 'Posible phishing, puntaje ' + r.score };
    }
    if (r.level === 'amarillo') {
      return { cls: 'amarillo', icon: 'amarillo', text: 'Precaución · ' + r.score, aria: 'Revisar con cuidado, puntaje ' + r.score };
    }
    return { cls: 'verde', icon: 'verde', text: 'Seguro', aria: 'Correo seguro, puntaje ' + r.score };
  }

  function paintChip(chip, entrada) {
    const m = chipMeta(entrada);
    const sig = m.cls + '|' + m.text;
    chip.dataset.spyfoxTheme = resolveTheme();
    if (chip.dataset.spyfoxSig === sig) return;
    chip.dataset.spyfoxSig = sig;
    chip.className = 'spyfox-chip spyfox-chip-' + m.cls;
    chip.setAttribute('aria-label', 'SpyFox: ' + m.aria + '. Abrir panel');
    const lead = m.icon ? svgIcon(m.icon) : el('span', 'spyfox-spinner');
    const txt = el('span', '', m.text);
    const caret = el('span', 'spyfox-chip-caret');
    chip.replaceChildren(lead, txt, caret);
  }

  function createChip() {
    const chip = el('button', 'spyfox-chip');
    chip.type = 'button';
    chip.setAttribute('aria-haspopup', 'dialog');
    chip.setAttribute('aria-expanded', 'false');
    chip.addEventListener('click', function (ev) {
      ev.preventDefault();
      ev.stopPropagation();
      const entrada = cache.get(chip.dataset.spyfoxClave);
      if (!entrada) return;
      if (overlay && overlay.chip === chip && overlay.tipo === 'panel') cerrarSuperpuesto(true);
      else abrirSuperpuesto(chip, entrada, 'panel', false);
    });
    chip.addEventListener('keydown', function (ev) { ev.stopPropagation(); });
    return chip;
  }

  function placeChip(bodyEl, entrada) {
    const container = entrada.datos.container || getMessageContainer(bodyEl);
    if (!container) return;
    let chip = container.querySelector('.spyfox-chip[data-spyfox-clave="' + CSS.escape(entrada.datos.clave) + '"]') ||
      container.querySelector('.spyfox-chip');
    if (!chip) chip = createChip();
    chip.dataset.spyfoxClave = entrada.datos.clave;
    paintChip(chip, entrada);

    const anchor = !IS_OUTLOOK ? container.querySelector('span.gD[email], h3 span[email]') : null;
    let bar = container.querySelector('.spyfox-tira');
    if (anchor) {
      if (anchor.nextElementSibling !== chip) anchor.insertAdjacentElement('afterend', chip);
      if (bar) bar.remove();
    } else {
      if (!bar) {
        bar = el('div', 'spyfox-tira');
        bar.dataset.spyfoxTheme = resolveTheme();
        bodyEl.parentNode.insertBefore(bar, bodyEl);
      }
      if (chip.parentNode !== bar) bar.insertBefore(chip, bar.firstChild);
      if (bar.childElementCount < 2) bar.appendChild(el('span', '', 'Escudo SpyFox IA'));
    }
  }

  // ===== Renderizado: Panel flotante con 3 pestañas ========================

  const LEVEL_TITLES = {
    verde: 'Correo confiable',
    amarillo: 'Revisa con cuidado',
    rojo: '¡Alerta de Phishing!'
  };

  const LEVEL_BADGES = {
    verde: 'RIESGO BAJO',
    amarillo: 'PRECAUCIÓN',
    rojo: 'ALTO RIESGO'
  };

  function buildHeader(node, res, isSummary) {
    const cab = el('div', 'spyfox-cab');
    const logo = document.createElement('img');
    logo.className = 'spyfox-brand-icon';
    logo.src = assetUrl('icons/icon48.png');
    logo.alt = 'SpyFox';
    cab.appendChild(logo);

    const main = el('div', 'spyfox-cab-main');
    const top = el('div', 'spyfox-cab-top');
    const badgeCls = res.trusted ? 'confiado' : res.level;
    const badgeTxt = res.trusted ? 'CONFIABLE' : res.blocked ? 'BLOQUEADO' : LEVEL_BADGES[res.level];
    top.appendChild(el('span', 'spyfox-badge spyfox-badge-' + badgeCls, badgeTxt));
    if (res.ia && res.ia.estado === 'listo' && res.ia.categoria) {
      top.appendChild(el('span', 'spyfox-badge spyfox-badge-' + badgeCls, res.ia.categoria));
    }
    main.appendChild(top);
    const title = el('div', 'spyfox-titulo', res.trusted ? 'Remitente en tu lista blanca' : res.blocked ? 'Remitente bloqueado' : LEVEL_TITLES[res.level]);
    main.appendChild(title);
    main.appendChild(el('div', 'spyfox-cab-sub', 'SpyFox 2.0 · Heurísticas + NVIDIA IA'));
    cab.appendChild(main);

    const scoreBox = el('div', 'spyfox-score-box');
    const num = el('div', 'spyfox-score-num');
    num.appendChild(document.createTextNode(String(res.score)));
    num.appendChild(el('small', '', '/100'));
    scoreBox.appendChild(num);
    scoreBox.appendChild(el('span', 'spyfox-score-lbl', 'Riesgo'));
    cab.appendChild(scoreBox);

    if (!isSummary) {
      const closeX = el('button', 'spyfox-close-x', '×');
      closeX.type = 'button';
      closeX.setAttribute('aria-label', 'Cerrar panel SpyFox');
      closeX.addEventListener('click', function () { cerrarSuperpuesto(true); });
      cab.appendChild(closeX);
    }

    node.appendChild(cab);

    const meter = el('div', 'spyfox-meter');
    const fill = el('div', 'spyfox-meter-fill');
    fill.style.width = Math.max(4, Math.min(100, res.score)) + '%';
    meter.appendChild(fill);
    node.appendChild(meter);
  }

  function buildIACard(entrada) {
    const ia = entrada.ia;
    const card = el('div', 'spyfox-ia-card');
    const head = el('div', 'spyfox-ia-head');
    const av = document.createElement('img');
    av.className = 'spyfox-ia-avatar';
    av.src = assetUrl('icons/bot-avatar.png');
    av.alt = 'SpyFox IA';
    head.appendChild(av);
    head.appendChild(el('span', 'spyfox-ia-title', 'Análisis NVIDIA IA'));

    if (!ia || ia.estado === 'manual' || ia.estado === 'omitida-confianza') {
      const btn = el('button', 'spyfox-btn spyfox-btn-primary spyfox-btn-xs', 'Analizar con IA');
      btn.type = 'button';
      btn.addEventListener('click', function () { requestAI(entrada, true); });
      head.appendChild(btn);
      card.appendChild(head);
      card.appendChild(el('p', 'spyfox-ia-summary',
        ia && ia.estado === 'omitida-confianza'
          ? 'Remitente en tu lista de confianza. Puedes pedir revisión manual si lo deseas.'
          : 'El análisis automático está en modo manual. Pulsa "Analizar con IA" para revisar este correo.'));
      return card;
    }

    if (ia.estado === 'desactivada') {
      head.appendChild(el('span', 'spyfox-ia-chip', 'Desactivada'));
      card.appendChild(head);
      card.appendChild(el('p', 'spyfox-ia-summary', 'Activa la IA en Ajustes del popup para obtener explicaciones en la nube.'));
      return card;
    }

    if (ia.estado === 'pendiente') {
      head.appendChild(el('span', 'spyfox-ia-chip', 'En curso'));
      card.appendChild(head);
      const load = el('div', 'spyfox-ia-loading');
      load.appendChild(el('span', 'spyfox-spinner'));
      load.appendChild(el('span', '', 'Analizando texto, remitente y enlaces con NVIDIA NIM…'));
      card.appendChild(load);
      return card;
    }

    if (ia.estado === 'error' || ia.estado === 'sin-clave') {
      const retry = el('button', 'spyfox-btn spyfox-btn-xs', 'Reintentar');
      retry.type = 'button';
      retry.addEventListener('click', function () { requestAI(entrada, true); });
      head.appendChild(retry);
      card.appendChild(head);
      card.appendChild(el('p', 'spyfox-ia-summary', ia.error || 'No se pudo consultar NVIDIA NIM.'));
      return card;
    }

    // Listo
    const vTxt = ia.veredicto === 'phishing' ? 'Phishing' : ia.veredicto === 'sospechoso' ? 'Sospechoso' : 'Seguro';
    head.appendChild(el('span', 'spyfox-ia-chip', vTxt + ' · ' + ia.confianza + '%'));
    card.appendChild(head);

    if (ia.resumen) card.appendChild(el('p', 'spyfox-ia-summary', ia.resumen));
    if (ia.suplanta_a && ia.veredicto !== 'seguro') {
      card.appendChild(el('p', 'spyfox-ia-summary', 'Posible suplantación de: ' + ia.suplanta_a));
    }
    if (Array.isArray(ia.razones) && ia.razones.length) {
      const ul = el('ul', 'spyfox-ia-list');
      ia.razones.forEach(function (r) { ul.appendChild(el('li', '', r)); });
      card.appendChild(ul);
    }
    if (ia.recomendacion) {
      const rec = el('p', 'spyfox-ia-rec');
      rec.appendChild(el('strong', '', 'Recomendación: '));
      rec.appendChild(document.createTextNode(ia.recomendacion));
      card.appendChild(rec);
    }

    const meta = el('div', 'spyfox-ia-meta');
    const tiempo = ia.ms ? ' · ' + (ia.ms / 1000).toFixed(1) + 's' : '';
    meta.appendChild(el('span', '', (ia.motor || 'NVIDIA NIM') + tiempo));
    const askBot = el('button', 'spyfox-btn spyfox-btn-xs', 'Preguntar al Bot →');
    askBot.type = 'button';
    askBot.addEventListener('click', function () {
      entrada.activeTab = 'bot';
      refrescarSuperpuesto(entrada);
    });
    meta.appendChild(askBot);
    card.appendChild(meta);
    return card;
  }

  function renderSummaryTab(body, entrada, res) {
    // 1. Remitente real
    const senderSec = el('div');
    senderSec.appendChild(el('div', 'spyfox-sec-title', 'Identidad del remitente'));
    const card = el('div', 'spyfox-card spyfox-sender-row');
    const mailLine = el('div', 'spyfox-email-big');
    const at = entrada.datos.email.lastIndexOf('@');
    if (at >= 0) {
      mailLine.appendChild(document.createTextNode(entrada.datos.email.slice(0, at + 1)));
      const domSpan = el('span', res.oficial || res.level === 'verde' ? 'spyfox-dom-ok' : 'spyfox-dom-warn',
        entrada.datos.email.slice(at + 1));
      mailLine.appendChild(domSpan);
    } else {
      mailLine.textContent = entrada.datos.email;
    }
    card.appendChild(mailLine);
    if (entrada.datos.nombre && entrada.datos.nombre.toLowerCase() !== entrada.datos.email) {
      card.appendChild(el('div', 'spyfox-sender-meta', 'Nombre visible: ' + entrada.datos.nombre));
    }
    if (entrada.datos.replyTo && ANALYZER.dominioDeEmail(entrada.datos.replyTo) !== res.dominio) {
      card.appendChild(el('div', 'spyfox-replyto-alert', '⚠ Si respondes, el correo irá a: ' + entrada.datos.replyTo));
    }
    senderSec.appendChild(card);
    body.appendChild(senderSec);

    // 2. IA NVIDIA NIM
    body.appendChild(buildIACard(entrada));

    // 3. Señales heurísticas
    const sigSec = el('div');
    sigSec.appendChild(el('div', 'spyfox-sec-title', 'Señales detectadas (' + res.reasons.length + ')'));
    if (res.reasons.length) {
      const ul = el('ul', 'spyfox-reasons');
      res.reasons.forEach(function (r) {
        const li = el('li', 'spyfox-reason-item' + (r.puntos < 25 ? ' is-warn' : ''));
        li.appendChild(el('span', 'spyfox-reason-pts', '+' + r.puntos));
        li.appendChild(el('span', '', r.texto));
        ul.appendChild(li);
      });
      sigSec.appendChild(ul);
    } else {
      sigSec.appendChild(el('div', 'spyfox-ok-box', res.trusted
        ? '✓ Remitente en tu lista de confianza. Sin alertas activas.'
        : '✓ No encontramos señales de suplantación, enlaces falsos ni adjuntos peligrosos.'));
    }
    body.appendChild(sigSec);
  }

  function renderInspectorTab(body, res) {
    // Enlaces
    const linksSec = el('div');
    const links = res.linksReport || [];
    linksSec.appendChild(el('div', 'spyfox-sec-title', 'Enlaces inspeccionados (' + links.length + ')'));
    if (!links.length) {
      linksSec.appendChild(el('div', 'spyfox-empty', 'Este correo no contiene enlaces web.'));
    } else {
      const wrap = el('div', 'spyfox-item-list');
      links.forEach(function (lk) {
        const card = el('div', 'spyfox-link-card st-' + lk.status);
        const top = el('div', 'spyfox-link-top');
        top.appendChild(el('span', 'spyfox-link-host', lk.host));
        top.appendChild(el('span', 'spyfox-proto ' + (lk.https ? 'spyfox-proto-ok' : 'spyfox-proto-bad'),
          lk.https ? 'HTTPS' : 'HTTP inseguro'));
        card.appendChild(top);
        if (lk.texto && lk.texto.toLowerCase() !== lk.host) {
          card.appendChild(el('div', 'spyfox-sender-meta', 'Texto: "' + lk.texto.slice(0, 70) + '"'));
        }
        card.appendChild(el('div', 'spyfox-link-url', lk.href.slice(0, 140)));
        lk.flags.forEach(function (f) {
          card.appendChild(el('div', 'spyfox-link-flag', '⚠ ' + f));
        });
        const copyBtn = el('button', 'spyfox-btn spyfox-btn-xs', 'Copiar URL segura');
        copyBtn.type = 'button';
        copyBtn.style.alignSelf = 'flex-start';
        copyBtn.addEventListener('click', function () {
          navigator.clipboard.writeText(lk.href).then(function () {
            copyBtn.textContent = '¡Copiado!';
            setTimeout(function () { copyBtn.textContent = 'Copiar URL segura'; }, 1500);
          }).catch(function () {});
        });
        card.appendChild(copyBtn);
        wrap.appendChild(card);
      });
      linksSec.appendChild(wrap);
    }
    body.appendChild(linksSec);

    // Adjuntos
    const attSec = el('div');
    const atts = res.attachmentsReport || [];
    attSec.appendChild(el('div', 'spyfox-sec-title', 'Archivos adjuntos (' + atts.length + ')'));
    if (!atts.length) {
      attSec.appendChild(el('div', 'spyfox-empty', 'No se detectaron archivos adjuntos.'));
    } else {
      const wrap = el('div', 'spyfox-item-list');
      atts.forEach(function (a) {
        const card = el('div', 'spyfox-link-card st-' + a.status);
        const top = el('div', 'spyfox-link-top');
        top.appendChild(el('span', 'spyfox-link-host', a.nombre));
        top.appendChild(el('span', 'spyfox-proto ' + (a.status === 'danger' ? 'spyfox-proto-bad' : 'spyfox-proto-ok'),
          a.status === 'danger' ? 'Peligroso' : a.status === 'warn' ? 'Revisar' : 'Normal'));
        card.appendChild(top);
        card.appendChild(el('div', 'spyfox-sender-meta', a.nota));
        wrap.appendChild(card);
      });
      attSec.appendChild(wrap);
    }
    body.appendChild(attSec);
  }

  function renderBotTab(body, entrada, res) {
    const wrap = el('div', 'spyfox-chat-wrap');

    const ctxBar = el('div', 'spyfox-chat-ctx');
    ctxBar.appendChild(el('span', '', 'Contexto: ' + (entrada.datos.asunto || entrada.datos.email)));
    const clearBtn = el('button', 'spyfox-btn spyfox-btn-xs', 'Limpiar chat');
    clearBtn.type = 'button';
    clearBtn.disabled = !!entrada.chatBusy;
    clearBtn.addEventListener('click', function () {
      entrada.chat = [];
      refrescarSuperpuesto(entrada);
    });
    ctxBar.appendChild(clearBtn);
    wrap.appendChild(ctxBar);

    if (!entrada.chat || !entrada.chat.length) {
      const intro = res.level === 'rojo'
        ? '¡Hola! Analicé este correo y veo señales fuertes de posible engaño (' + res.score + '/100). Pregúntame lo que necesites o elige una opción abajo.'
        : res.level === 'amarillo'
          ? '¡Hola! Este correo tiene algunos detalles que conviene revisar (' + res.score + '/100). ¿Quieres que te ayude a verificarlo?'
          : '¡Hola! Este correo parece seguro (' + res.score + '/100), pero si algo te genera dudas, pregúntame y lo revisamos juntos.';
      entrada.chat = [{ role: 'assistant', content: intro }];
    }

    const log = el('div', 'spyfox-chat-log');
    entrada.chat.forEach(function (m) {
      const row = el('div', 'spyfox-msg ' + (m.role === 'user' ? 'spyfox-msg-user' : 'spyfox-msg-bot'));
      if (m.role !== 'user') {
        const av = document.createElement('img');
        av.className = 'spyfox-ia-avatar';
        av.src = assetUrl('icons/bot-avatar.png');
        av.alt = 'Bot';
        row.appendChild(av);
      }
      const bubble = el('div', 'spyfox-msg-bubble');
      appendSafeRichText(bubble, m.content);
      row.appendChild(bubble);
      log.appendChild(row);
    });
    if (entrada.chatBusy) {
      const busy = el('div', 'spyfox-msg spyfox-msg-bot');
      const av = document.createElement('img');
      av.className = 'spyfox-ia-avatar';
      av.src = assetUrl('icons/bot-avatar.png');
      busy.appendChild(av);
      const bbl = el('div', 'spyfox-msg-bubble');
      bbl.appendChild(el('span', 'spyfox-spinner'));
      bbl.appendChild(document.createTextNode(' Pensando…'));
      busy.appendChild(bbl);
      log.appendChild(busy);
    }
    wrap.appendChild(log);
    setTimeout(function () { log.scrollTop = log.scrollHeight; }, 0);

    // Preguntas rápidas
    const quick = el('div', 'spyfox-quick-prompts');
    const prompts = [
      '¿Por qué es peligroso o seguro?',
      'Revisa los enlaces de forma segura',
      '¿Qué debería hacer ahora?',
      '¿Cómo verifico si es real?'
    ];
    prompts.forEach(function (q) {
      const b = el('button', 'spyfox-quick-btn', q);
      b.type = 'button';
      b.disabled = !!entrada.chatBusy;
      b.addEventListener('click', function () { sendBotMessage(entrada, q); });
      quick.appendChild(b);
    });
    wrap.appendChild(quick);

    // Formulario de chat
    const form = el('form', 'spyfox-chat-form');
    const input = el('input', 'spyfox-chat-input');
    input.type = 'text';
    input.placeholder = 'Pregúntale a SpyFox Bot sobre este correo…';
    input.disabled = !!entrada.chatBusy;
    input.addEventListener('keydown', function (ev) { ev.stopPropagation(); });
    const sendBtn = el('button', 'spyfox-btn spyfox-btn-primary', 'Enviar');
    sendBtn.type = 'submit';
    sendBtn.disabled = !!entrada.chatBusy;
    form.appendChild(input);
    form.appendChild(sendBtn);
    form.addEventListener('submit', function (ev) {
      ev.preventDefault();
      const val = input.value.trim();
      if (!val) return;
      sendBotMessage(entrada, val);
    });
    wrap.appendChild(form);
    body.appendChild(wrap);
  }

  function sendBotMessage(entrada, text) {
    if (entrada.chatBusy) return;
    entrada.chat = entrada.chat || [];
    const historyToSend = entrada.chat.slice(-8);
    entrada.chat.push({ role: 'user', content: text });
    entrada.chatBusy = true;
    refrescarSuperpuesto(entrada);

    const res = combinedResult(entrada);
    sendBG({
      tipo: 'bot-chat',
      message: text,
      history: historyToSend,
      emailData: {
        nombre: entrada.datos.nombre,
        email: entrada.datos.email,
        replyTo: entrada.datos.replyTo,
        asunto: entrada.datos.asunto,
        cuerpo: entrada.datos.cuerpo,
        enlaces: entrada.datos.enlaces,
        adjuntos: entrada.datos.adjuntos,
        org: activeOrg()
      },
      heuristicResult: { score: res.score, level: res.level, reasons: entrada.reglas.reasons },
      aiResult: entrada.ia
    }).then(function (resp) {
      entrada.chatBusy = false;
      entrada.chat.push({
        role: 'assistant',
        content: resp && resp.ok ? resp.reply : ('No pude responder: ' + ((resp && resp.error) || 'error de conexión.'))
      });
      refrescarSuperpuesto(entrada);
    });
  }

  function buildFooterActions(entrada, res) {
    const footer = el('div', 'spyfox-footer');
    const row = el('div', 'spyfox-actions-grid');

    const delBtn = el('button', 'spyfox-btn spyfox-btn-danger', 'Eliminar');
    delBtn.type = 'button';
    delBtn.title = 'Mover este correo a la papelera';
    delBtn.addEventListener('click', function () { triggerNativeDelete(entrada); });
    row.appendChild(delBtn);

    const spamBtn = el('button', 'spyfox-btn spyfox-btn-danger-soft', 'Spam');
    spamBtn.type = 'button';
    spamBtn.title = 'Marcar como Spam / Phishing en el correo';
    spamBtn.addEventListener('click', function () { triggerNativeSpam(entrada); });
    row.appendChild(spamBtn);

    const blockBtn = el('button', 'spyfox-btn', res.blocked ? 'Bloqueado ✓' : 'Bloquear remitente');
    blockBtn.type = 'button';
    blockBtn.disabled = !!res.blocked;
    blockBtn.addEventListener('click', function () { blockSenderOrDomain(entrada, false); });
    row.appendChild(blockBtn);

    const dom = res.dominio;
    if (dom && !DEFAULTS.isFreeProvider(dom) && !res.blocked && !res.oficial) {
      const domBtn = el('button', 'spyfox-btn', 'Bloquear @' + dom.slice(0, 18));
      domBtn.type = 'button';
      domBtn.title = 'Bloquear todos los correos provenientes de ' + dom;
      domBtn.addEventListener('click', function () { blockSenderOrDomain(entrada, true); });
      row.appendChild(domBtn);
    }

    if (!res.trusted && res.level !== 'rojo') {
      const trustBtn = el('button', 'spyfox-btn spyfox-btn-ok-soft', 'Confiar');
      trustBtn.type = 'button';
      trustBtn.title = 'Añadir remitente a tu lista blanca';
      trustBtn.addEventListener('click', function () { trustSender(entrada); });
      row.appendChild(trustBtn);
    }

    footer.appendChild(row);
    if (entrada.aviso) {
      footer.appendChild(el('p', 'spyfox-status-line', entrada.aviso));
    }
    return footer;
  }

  function createPanel(entrada) {
    const res = combinedResult(entrada);
    const activeTab = entrada.activeTab || 'resumen';
    const node = el('section', 'spyfox-root spyfox-ov spyfox-panel spyfox-lv-' + res.level);
    node.id = 'spyfox-ov';
    node.dataset.spyfoxTheme = resolveTheme();
    node.dataset.spyfoxClave = entrada.datos.clave;
    node.setAttribute('role', 'dialog');
    node.tabIndex = -1;

    buildHeader(node, res, false);

    // Pestañas
    const tabs = el('div', 'spyfox-tabs');
    tabs.setAttribute('role', 'tablist');
    const badLinks = (res.linksReport || []).filter(function (l) { return l.status !== 'safe'; }).length +
      (res.attachmentsReport || []).filter(function (a) { return a.status === 'danger'; }).length;
    const totalInsp = (res.linksReport || []).length + (res.attachmentsReport || []).length;

    const defs = [
      { id: 'resumen', label: 'Resumen' },
      { id: 'inspector', label: 'Enlaces', count: totalInsp, danger: badLinks > 0 },
      { id: 'bot', label: 'Bot IA' }
    ];
    defs.forEach(function (d) {
      const btn = el('button', 'spyfox-tab');
      btn.type = 'button';
      btn.setAttribute('role', 'tab');
      btn.setAttribute('aria-selected', String(activeTab === d.id));
      btn.appendChild(document.createTextNode(d.label));
      if (d.count) {
        btn.appendChild(el('span', 'spyfox-tab-pill' + (d.danger ? ' spyfox-tab-pill-danger' : ''), String(d.count)));
      }
      btn.addEventListener('click', function () {
        entrada.activeTab = d.id;
        refrescarSuperpuesto(entrada);
      });
      tabs.appendChild(btn);
    });
    node.appendChild(tabs);

    const body = el('div', 'spyfox-body');
    if (activeTab === 'inspector') renderInspectorTab(body, res);
    else if (activeTab === 'bot') renderBotTab(body, entrada, res);
    else renderSummaryTab(body, entrada, res);
    node.appendChild(body);

    node.appendChild(buildFooterActions(entrada, res));
    return node;
  }

  function createSummaryAlert(entrada) {
    const res = combinedResult(entrada);
    const node = el('section', 'spyfox-root spyfox-ov spyfox-resumen spyfox-lv-rojo');
    node.id = 'spyfox-ov';
    node.dataset.spyfoxTheme = resolveTheme();
    node.dataset.spyfoxClave = entrada.datos.clave;
    node.setAttribute('role', 'alertdialog');
    node.tabIndex = -1;

    buildHeader(node, res, true);

    const body = el('div', 'spyfox-body');
    body.appendChild(el('p', 'spyfox-ia-summary',
      'Detectamos señales graves de engaño o phishing. No hagas clic en enlaces ni entregues contraseñas o pagos.'));

    const top3 = res.reasons.slice().sort(function (a, b) { return b.puntos - a.puntos; }).slice(0, 3);
    if (top3.length) {
      const ul = el('ul', 'spyfox-reasons');
      top3.forEach(function (r) {
        const li = el('li', 'spyfox-reason-item');
        li.appendChild(el('span', 'spyfox-reason-pts', '+' + r.puntos));
        li.appendChild(el('span', '', r.texto));
        ul.appendChild(li);
      });
      body.appendChild(ul);
    }
    node.appendChild(body);

    const footer = el('div', 'spyfox-footer');
    const row = el('div', 'spyfox-actions-grid');

    const delBtn = el('button', 'spyfox-btn spyfox-btn-danger', 'Eliminar correo');
    delBtn.type = 'button';
    delBtn.addEventListener('click', function () { triggerNativeDelete(entrada); });
    row.appendChild(delBtn);

    const botBtn = el('button', 'spyfox-btn spyfox-btn-primary', 'Preguntar a Bot IA');
    botBtn.type = 'button';
    botBtn.addEventListener('click', function () {
      entrada.activeTab = 'bot';
      if (overlay && overlay.chip) abrirSuperpuesto(overlay.chip, entrada, 'panel', false);
    });
    row.appendChild(botBtn);

    const detBtn = el('button', 'spyfox-btn', 'Ver detalle');
    detBtn.type = 'button';
    detBtn.addEventListener('click', function () {
      entrada.activeTab = 'resumen';
      if (overlay && overlay.chip) abrirSuperpuesto(overlay.chip, entrada, 'panel', false);
    });
    row.appendChild(detBtn);

    const okBtn = el('button', 'spyfox-btn', 'Cerrar');
    okBtn.type = 'button';
    okBtn.addEventListener('click', function () { cerrarSuperpuesto(true); });
    row.appendChild(okBtn);

    footer.appendChild(row);
    node.appendChild(footer);
    return node;
  }

  // ===== Posicionamiento y ciclo de vida del panel =========================

  function abrirSuperpuesto(chip, entrada, tipo, auto) {
    cerrarSuperpuesto(false);
    cerrarModal(false);
    const node = tipo === 'resumen' ? createSummaryAlert(entrada) : createPanel(entrada);
    document.body.appendChild(node);
    overlay = { tipo: tipo, clave: entrada.datos.clave, chip: chip, nodo: node };
    chip.setAttribute('aria-expanded', 'true');
    posicionarSuperpuesto();
    window.addEventListener('scroll', posicionarSuperpuesto, true);
    window.addEventListener('resize', posicionarSuperpuesto);
    if (!auto) node.focus({ preventScroll: true });
  }

  function cerrarSuperpuesto(returnFocus) {
    if (!overlay) return;
    const o = overlay;
    overlay = null;
    o.nodo.remove();
    o.chip.setAttribute('aria-expanded', 'false');
    window.removeEventListener('scroll', posicionarSuperpuesto, true);
    window.removeEventListener('resize', posicionarSuperpuesto);
    if (returnFocus && o.chip.isConnected) o.chip.focus({ preventScroll: true });
  }

  function posicionarSuperpuesto() {
    if (!overlay) return;
    if (!overlay.chip.isConnected) { cerrarSuperpuesto(false); return; }
    const r = overlay.chip.getBoundingClientRect();
    const node = overlay.nodo;
    const w = node.offsetWidth;
    const h = node.offsetHeight;
    const vw = document.documentElement.clientWidth;
    const vh = window.innerHeight;
    const left = Math.max(10, Math.min(r.left, vw - w - 10));
    let top = r.bottom + 8;
    if (top + h > vh - 10) {
      const above = r.top - 8 - h;
      top = above >= 10 ? above : Math.max(10, vh - 10 - h);
    }
    node.style.left = Math.round(left) + 'px';
    node.style.top = Math.round(top) + 'px';
  }

  function refrescarSuperpuesto(entrada) {
    if (!overlay || overlay.clave !== entrada.datos.clave) return;
    const oldBody = overlay.nodo.querySelector('.spyfox-body');
    const scrollPos = oldBody ? oldBody.scrollTop : 0;
    const fresh = overlay.tipo === 'resumen' ? createSummaryAlert(entrada) : createPanel(entrada);
    overlay.nodo.replaceWith(fresh);
    overlay.nodo = fresh;
    const newBody = fresh.querySelector('.spyfox-body');
    if (newBody) newBody.scrollTop = scrollPos;
    posicionarSuperpuesto();
  }

  function redrawEntry(entrada) {
    document.querySelectorAll('.spyfox-chip[data-spyfox-clave="' + CSS.escape(entrada.datos.clave) + '"]').forEach(function (c) {
      paintChip(c, entrada);
    });
    if (overlay && overlay.clave === entrada.datos.clave) refrescarSuperpuesto(entrada);
    evaluateAutoAlert(entrada);
  }

  function markAlertSeen(clave) {
    if (alertSeen.has(clave)) return;
    alertSeen.add(clave);
    enqueue(async function () {
      const r = await readStorage(KEYS.alertSeen);
      let list = Array.isArray(r[KEYS.alertSeen]) ? r[KEYS.alertSeen] : [];
      if (!list.includes(clave)) list.push(clave);
      const patch = {};
      patch[KEYS.alertSeen] = list.slice(-MAX_ALERTS);
      await writeStorage(patch);
    });
  }

  function evaluateAutoAlert(entrada) {
    if (!settings.autoAlertHighRisk) return;
    const clave = entrada.datos.clave;
    if (alertSeen.has(clave) || overlay || linkModal) return;
    if (combinedResult(entrada).level !== 'rojo') return;
    const chip = document.querySelector('.spyfox-chip[data-spyfox-clave="' + CSS.escape(clave) + '"]');
    if (!chip || !chip.getClientRects().length) return;
    markAlertSeen(clave);
    abrirSuperpuesto(chip, entrada, 'resumen', true);
  }

  // ===== Escudo anti-clics en enlaces peligrosos ===========================

  function shouldInterceptLink(ev) {
    if (settings.linkShield === 'off' || !(ev.target instanceof Element)) return null;
    const a = ev.target.closest('a[href]');
    if (!a) return null;
    const bodyEl = a.closest('[data-spyfox-clave]');
    if (!bodyEl) return null;
    const entrada = cache.get(bodyEl.dataset.spyfoxClave);
    if (!entrada) return null;
    const res = combinedResult(entrada);
    if (res.trusted) return null;
    const needShield = settings.linkShield === 'medium'
      ? (res.level === 'rojo' || res.level === 'amarillo')
      : (res.level === 'rojo');
    if (!needShield) return null;

    const real = ANALYZER.urlReal(a.href);
    let host = '';
    try {
      const u = new URL(real);
      if (u.protocol !== 'http:' && u.protocol !== 'https:') return null;
      host = u.hostname.toLowerCase().replace(/^www\./, '');
    } catch (_) { return null; }

    return { enlace: a, real: real, host: host, level: res.level };
  }

  function openLinkModal(info) {
    cerrarSuperpuesto(false);
    cerrarModal(false);
    const bg = el('div', 'spyfox-modal-fondo');
    bg.dataset.spyfoxTheme = resolveTheme();
    const dlg = el('div', 'spyfox-modal spyfox-lv-' + info.level);
    dlg.setAttribute('role', 'alertdialog');
    dlg.setAttribute('aria-modal', 'true');

    const cab = el('div', 'spyfox-cab');
    const logo = document.createElement('img');
    logo.className = 'spyfox-brand-icon';
    logo.src = assetUrl('icons/icon48.png');
    cab.appendChild(logo);
    const main = el('div', 'spyfox-cab-main');
    main.appendChild(el('span', 'spyfox-badge spyfox-badge-rojo', 'ESCUDO DE ENLACES'));
    main.appendChild(el('div', 'spyfox-titulo', 'Este enlace dirige a ' + info.host));
    cab.appendChild(main);
    dlg.appendChild(cab);

    const body = el('div', 'spyfox-modal-body');
    body.appendChild(el('p', 'spyfox-ia-summary',
      'SpyFox bloqueó este clic porque el correo fue marcado con riesgo ' + (info.level === 'rojo' ? 'alto' : 'medio') + '. Verifica el destino real antes de abrirlo.'));
    const dl = el('dl', 'spyfox-compare');
    dl.appendChild(el('dt', '', 'Texto visible'));
    dl.appendChild(el('dd', '', (info.enlace.innerText || info.enlace.textContent || '(sin texto)').trim()));
    dl.appendChild(el('dt', '', 'Destino real'));
    dl.appendChild(el('dd', 'is-danger', info.real));
    body.appendChild(dl);
    dlg.appendChild(body);

    const foot = el('div', 'spyfox-footer');
    const row = el('div', 'spyfox-actions-grid');
    const back = el('button', 'spyfox-btn spyfox-btn-primary', 'Volver al correo (Seguro)');
    back.type = 'button';
    back.addEventListener('click', function () { cerrarModal(true); });
    const go = el('button', 'spyfox-btn', 'Abrir bajo mi riesgo');
    go.type = 'button';
    go.addEventListener('click', function () {
      cerrarModal(false);
      window.open(info.enlace.href, '_blank', 'noopener,noreferrer');
    });
    row.appendChild(back);
    row.appendChild(go);
    foot.appendChild(row);
    dlg.appendChild(foot);

    bg.appendChild(dlg);
    document.body.appendChild(bg);
    linkModal = { bg: bg, enlace: info.enlace };
    back.focus({ preventScroll: true });
  }

  function cerrarModal(returnFocus) {
    if (!linkModal) return;
    const m = linkModal;
    linkModal = null;
    m.bg.remove();
    if (returnFocus && m.enlace && m.enlace.isConnected) m.enlace.focus({ preventScroll: true });
  }

  // ===== Escáner de bandeja completa (Gmail + Outlook) =====================

  const inboxCache = new Map(); // rowId -> { rowData, reglas, ia, final, deepScanned, isDeep }
  let inboxScanning = false;
  let cancelInboxScan = false;
  let lastInboxReport = null;

  function rowSig(email, asunto) {
    return String(email || '').trim().toLowerCase() + '|' + String(asunto || '').trim().toLowerCase().slice(0, 70);
  }

  function sleep(ms) {
    return new Promise(function (resolve) { setTimeout(resolve, ms); });
  }

  function closeScanMenu() {
    const m = document.getElementById('spyfox-scan-menu');
    if (m) m.remove();
  }

  function removeScanHud() {
    const h = document.getElementById('spyfox-scan-hud');
    if (h) h.remove();
  }

  function updateScanHud(title, sub, pct) {
    let hud = document.getElementById('spyfox-scan-hud');
    if (!hud) {
      hud = el('div', 'spyfox-root spyfox-scan-hud');
      hud.id = 'spyfox-scan-hud';
      document.body.appendChild(hud);
    }
    hud.dataset.spyfoxTheme = resolveTheme();
    const top = el('div', 'spyfox-hud-top');
    const ttl = el('div', 'spyfox-hud-title');
    ttl.appendChild(el('span', 'spyfox-spinner'));
    ttl.appendChild(el('span', '', title));
    top.appendChild(ttl);
    const stopBtn = el('button', 'spyfox-btn spyfox-btn-danger-soft spyfox-btn-xs', 'Detener');
    stopBtn.type = 'button';
    stopBtn.addEventListener('click', function () {
      cancelInboxScan = true;
      stopBtn.disabled = true;
      stopBtn.textContent = 'Deteniendo…';
    });
    top.appendChild(stopBtn);

    const bar = el('div', 'spyfox-hud-bar');
    const fill = el('i');
    fill.style.width = Math.max(5, Math.min(100, Math.round(pct || 10))) + '%';
    bar.appendChild(fill);

    hud.replaceChildren(top, el('div', 'spyfox-hud-sub', sub || ''), bar);
  }

  function findPaginationButton(dir) {
    const sels = dir === 'next'
      ? [
          'div[role="button"][aria-label="Más antiguos"]',
          'div[role="button"][aria-label="Older"]',
          'div[role="button"][data-tooltip="Más antiguos"]',
          'div[role="button"][data-tooltip="Older"]'
        ]
      : [
          'div[role="button"][aria-label="Más recientes"]',
          'div[role="button"][aria-label="Newer"]',
          'div[role="button"][data-tooltip="Más recientes"]',
          'div[role="button"][data-tooltip="Newer"]'
        ];
    for (let i = 0; i < sels.length; i++) {
      const candidates = Array.from(document.querySelectorAll(sels[i]));
      const btn = candidates.find(function (b) {
        const r = b.getBoundingClientRect();
        return r.width > 0 && r.height > 0 && b.getAttribute('aria-disabled') !== 'true';
      });
      if (btn) return btn;
    }
    return null;
  }

  function findBackToInboxButton() {
    return findVisibleButton([
      'div[role="button"][aria-label^="Volver a"]',
      'div[role="button"][aria-label^="Back to"]',
      'div[role="button"][data-tooltip^="Volver a"]',
      'div[role="button"][data-tooltip^="Back to"]',
      'div[role="button"][act="19"]'
    ]);
  }

  async function waitForRowsChange(prevFirstId, timeoutMs) {
    const end = Date.now() + (timeoutMs || 4500);
    while (Date.now() < end) {
      await sleep(180);
      const now = extractInboxRows();
      if (now.length && now[0].id !== prevFirstId) return now;
    }
    return extractInboxRows();
  }

  async function deepReadGmailRow(rowData) {
    const sig = rowSig(rowData.email, rowData.asunto);
    if (deepBySig.has(sig)) return deepBySig.get(sig).datos;
    if (!rowData.row || !rowData.row.isConnected) return null;

    // Clic en la fila para abrir el correo y extraer cuerpo + enlaces reales
    rowData.row.click();

    let extracted = null;
    const deadline = Date.now() + 3200;
    while (Date.now() < deadline) {
      await sleep(180);
      const bodies = findMessageBodies();
      if (bodies.length) {
        const lastBody = bodies[bodies.length - 1];
        const d = extractEmailData(lastBody);
        if (d && (d.email === rowData.email || Date.now() > deadline - 1000) && (d.cuerpo.length > 0 || d.enlaces.length > 0)) {
          extracted = d;
          break;
        }
      }
    }

    // Volver a la lista de Recibidos en Gmail (en Outlook split-pane la lista sigue visible)
    if (!IS_OUTLOOK) {
      const back = findBackToInboxButton();
      if (back) back.click();
      else history.back();

      const backEnd = Date.now() + 2600;
      while (Date.now() < backEnd) {
        await sleep(150);
        if (extractInboxRows().length > 0 && findMessageBodies().length === 0) break;
      }
    }
    return extracted;
  }

  function openScanMenu(rowsCount) {
    const existing = document.getElementById('spyfox-scan-menu');
    if (existing) { existing.remove(); return; }

    const menu = el('div', 'spyfox-root spyfox-scan-menu');
    menu.id = 'spyfox-scan-menu';
    menu.dataset.spyfoxTheme = resolveTheme();

    const head = el('div', 'spyfox-hud-top');
    head.appendChild(el('strong', '', 'Configurar escaneo de bandeja'));
    const xBtn = el('button', 'spyfox-btn spyfox-btn-xs', '×');
    xBtn.type = 'button';
    xBtn.addEventListener('click', closeScanMenu);
    head.appendChild(xBtn);
    menu.appendChild(head);

    const lblMode = el('div', 'spyfox-sec-title', 'Profundidad de análisis');
    const selMode = el('select');
    selMode.appendChild(new Option('Profundo · Lee cuerpo y enlaces (Recomendado)', 'deep'));
    selMode.appendChild(new Option('Rápido · Lista + asunto + vista previa + IA', 'fast'));
    menu.appendChild(lblMode);
    menu.appendChild(selMode);

    const lblPages = el('div', 'spyfox-sec-title', 'Páginas a recorrer');
    const selPages = el('select');
    selPages.appendChild(new Option('1 página (actual · ' + rowsCount + ' correos)', '1'));
    selPages.appendChild(new Option('2 páginas', '2'));
    selPages.appendChild(new Option('3 páginas', '3'));
    selPages.appendChild(new Option('5 páginas', '5'));
    menu.appendChild(lblPages);
    menu.appendChild(selPages);

    const hint = el('p', 'spyfox-status-line', 'En modo Profundo, SpyFox abre brevemente cada correo para analizar enlaces ocultos y cuerpo completo (puedes detenerlo en cualquier momento).');
    menu.appendChild(hint);

    const startBtn = el('button', 'spyfox-btn spyfox-btn-primary', 'Iniciar escaneo con IA');
    startBtn.type = 'button';
    startBtn.addEventListener('click', function () {
      const deep = selMode.value === 'deep';
      const pages = parseInt(selPages.value, 10) || 1;
      closeScanMenu();
      scanEntireInbox({ useAI: true, pages: pages, deep: deep });
    });
    menu.appendChild(startBtn);
    document.body.appendChild(menu);
  }

  function isEmailBlocked(email) {
    const dom = ANALYZER.dominioDeEmail(email);
    return blockedList.some(function (b) {
      return b.type === 'email' ? b.value === email : (dom === b.value || dom.endsWith('.' + b.value));
    });
  }

  function extractInboxRows() {
    const rows = IS_OUTLOOK
      ? Array.from(document.querySelectorAll('[role="option"][data-convid]'))
      : Array.from(document.querySelectorAll('tr.zA'));

    const out = [];
    rows.forEach(function (row, idx) {
      if (!row.isConnected || row.offsetParent === null) return;
      let senderEl = null;
      let email = '';
      let nombre = '';
      let asunto = '';
      let cuerpo = '';
      const adjuntos = [];
      let checkbox = null;

      if (IS_OUTLOOK) {
        senderEl = row.querySelector('span[title*="@"]') || row.querySelector('[aria-label*="@"]');
        if (senderEl) {
          const raw = senderEl.getAttribute('title') || senderEl.getAttribute('aria-label') || '';
          const m = raw.match(EMAIL_RX);
          if (m) email = m[0].toLowerCase();
          nombre = (senderEl.textContent || raw).replace(email, '').trim();
        }
        const texts = Array.from(row.querySelectorAll('span')).map(function (s) { return (s.textContent || '').trim(); })
          .filter(function (t) { return t.length > 3 && t !== nombre; });
        asunto = texts[0] || '';
        cuerpo = texts.slice(1, 3).join(' ');
        checkbox = row.querySelector('[role="checkbox"]');
      } else {
        senderEl = row.querySelector('span.zF[email], span.yP[email]');
        if (senderEl) {
          email = (senderEl.getAttribute('email') || '').toLowerCase();
          nombre = (senderEl.getAttribute('name') || senderEl.textContent || '').trim();
        }
        const subjEl = row.querySelector('span.bog, span.bqe');
        asunto = subjEl ? subjEl.textContent.trim() : '';
        const snipEl = row.querySelector('span.y2');
        cuerpo = snipEl ? snipEl.textContent.replace(/^\s*[-–—]\s*/, '').trim() : '';
        row.querySelectorAll('.brc[title], .aZo [title]').forEach(function (a) {
          const t = (a.getAttribute('title') || a.textContent || '').trim();
          if (t && /\.[a-z0-9]{2,6}$/i.test(t)) adjuntos.push({ nombre: t });
        });
        checkbox = row.querySelector('div[role="checkbox"]');
      }

      if (!email || !senderEl) return;
      const id = row.getAttribute('data-convid') || row.id || ('row_' + hashStr(email + '|' + asunto + '|' + idx));
      out.push({ id: id, row: row, senderEl: senderEl, checkbox: checkbox, email: email, nombre: nombre, asunto: asunto, cuerpo: cuerpo, adjuntos: adjuntos });
    });
    return out;
  }

  function paintRowTag(rowData, entry) {
    const row = rowData.row;
    const senderEl = rowData.senderEl;
    const res = entry ? entry.final : null;
    const blocked = isEmailBlocked(rowData.email) || (res && res.blocked);
    const level = blocked ? 'bloqueado' : (res ? res.level : (highRiskEmails.has(rowData.email) ? 'rojo' : ''));
    const score = res ? res.score : 0;

    row.classList.toggle('spyfox-row-dimmed', blocked || level === 'rojo');
    let tag = row.querySelector('.spyfox-inbox-tag');

    let cls = '';
    let txt = '';
    if (blocked) {
      cls = 'spyfox-inbox-tag spyfox-inbox-tag-blocked';
      txt = 'Bloqueado';
    } else if (level === 'rojo') {
      cls = 'spyfox-inbox-tag spyfox-inbox-tag-danger';
      txt = score ? ('Phishing · ' + score) : 'Phishing';
    } else if (level === 'amarillo') {
      cls = 'spyfox-inbox-tag spyfox-inbox-tag-warn';
      txt = 'Revisar · ' + score;
    } else if (entry && entry.deepScanned) {
      cls = 'spyfox-inbox-tag spyfox-inbox-tag-safe';
      txt = '✓ Seguro';
    }

    if (txt) {
      if (!tag) {
        tag = el('span', cls, txt);
        tag.title = 'SpyFox: clic para ver reporte de bandeja';
        tag.addEventListener('click', function (ev) {
          ev.preventDefault();
          ev.stopPropagation();
          if (lastInboxReport) openInboxReportModal(lastInboxReport);
          else scanEntireInbox(true);
        });
        senderEl.parentNode.insertBefore(tag, senderEl);
      } else if (tag.textContent !== txt || tag.className !== cls) {
        tag.className = cls;
        tag.textContent = txt;
      }
    } else if (tag) {
      tag.remove();
    }
  }

  function updateInboxFab(rows) {
    const hasOpenBody = !IS_OUTLOOK && findMessageBodies().length > 0;
    const existing = document.getElementById('spyfox-inbox-fab');
    if (!rows.length || hasOpenBody) {
      if (existing) existing.remove();
      return;
    }

    let fab = existing;
    if (!fab) {
      fab = el('button', 'spyfox-root spyfox-fab');
      fab.id = 'spyfox-inbox-fab';
      fab.type = 'button';
      fab.addEventListener('click', function () {
        if (inboxScanning) return;
        openScanMenu(extractInboxRows().length);
      });
      document.body.appendChild(fab);
    }
    fab.dataset.spyfoxTheme = resolveTheme();
    fab.disabled = inboxScanning;

    let threats = 0;
    rows.forEach(function (r) {
      const e = inboxCache.get(r.id);
      if (isEmailBlocked(r.email) || (e && e.final.level === 'rojo') || highRiskEmails.has(r.email)) threats++;
    });

    const logo = document.createElement('img');
    logo.src = assetUrl('icons/icon48.png');
    logo.alt = 'SpyFox';

    if (inboxScanning) {
      fab.replaceChildren(el('span', 'spyfox-spinner'), el('span', '', 'Escaneando ' + rows.length + ' correos con IA…'));
    } else {
      const label = el('span', '', 'Escanear bandeja (' + rows.length + ')');
      const badge = el('span', 'spyfox-fab-badge' + (threats > 0 ? ' is-danger' : ''),
        threats > 0 ? (threats + (threats === 1 ? ' amenaza' : ' amenazas')) : 'IA');
      fab.replaceChildren(logo, label, badge);
    }
  }

  function tagInboxRows() {
    const rows = extractInboxRows();
    updateInboxFab(rows);
    if (!settings.inboxHighlight && !settings.autoScanInbox) return;

    rows.forEach(function (rowData) {
      let entry = inboxCache.get(rowData.id);
      const cachedDeep = deepBySig.get(rowSig(rowData.email, rowData.asunto));
      if (cachedDeep) {
        const mergedFinal = ANALYZER.combinarConIA(cachedDeep.reglas, cachedDeep.ia);
        entry = { rowData: rowData, reglas: cachedDeep.reglas, ia: cachedDeep.ia, final: mergedFinal, deepScanned: true, isDeep: true };
        inboxCache.set(rowData.id, entry);
      } else if (settings.autoScanInbox) {
        const reglas = runHeuristics(rowData);
        if (!entry) {
          entry = { rowData: rowData, reglas: reglas, ia: null, final: reglas, deepScanned: false, isDeep: false };
          inboxCache.set(rowData.id, entry);
        } else {
          entry.rowData = rowData;
          entry.reglas = reglas;
          entry.final = ANALYZER.combinarConIA(reglas, entry.ia);
        }
      }
      if (entry && entry.final.level === 'rojo') highRiskEmails.add(rowData.email);
      if (settings.inboxHighlight) paintRowTag(rowData, entry);
    });
  }

  function selectRowsInInbox(items) {
    let count = 0;
    items.forEach(function (it) {
      const cb = it.rowData && it.rowData.checkbox;
      if (!cb || !cb.isConnected) return;
      const checked = cb.getAttribute('aria-checked') === 'true';
      if (!checked) cb.click();
      count++;
    });
    return count;
  }

  function openInboxReportModal(report) {
    cerrarSuperpuesto(false);
    cerrarModal(false);

    const bg = el('div', 'spyfox-modal-fondo');
    bg.dataset.spyfoxTheme = resolveTheme();
    const dlg = el('div', 'spyfox-root spyfox-modal spyfox-report-modal');
    dlg.dataset.spyfoxTheme = resolveTheme();
    dlg.setAttribute('role', 'dialog');
    dlg.setAttribute('aria-modal', 'true');

    const cab = el('div', 'spyfox-cab');
    const logo = document.createElement('img');
    logo.className = 'spyfox-brand-icon';
    logo.src = assetUrl('icons/icon48.png');
    cab.appendChild(logo);

    const main = el('div', 'spyfox-cab-main');
    main.appendChild(el('span', 'spyfox-badge ' + (report.rojo > 0 ? 'spyfox-badge-rojo' : report.amarillo > 0 ? 'spyfox-badge-amarillo' : 'spyfox-badge-verde'),
      report.rojo > 0 ? (report.rojo + ' AMENAZAS DETECTADAS') : 'ESCANEO COMPLETADO'));
    main.appendChild(el('div', 'spyfox-titulo', 'Escaneo de bandeja (' + report.total + ' correos · ' + (report.pagesScanned || 1) + (report.pagesScanned > 1 ? ' págs.)' : ' pág.)')));
    main.appendChild(el('div', 'spyfox-cab-sub',
      (report.deep ? 'Escaneo profundo (cuerpo + enlaces)' : 'Escaneo rápido (lista + vista previa)') +
      (report.motor ? (' · ' + report.motor + ' (' + (report.ms / 1000).toFixed(1) + 's)') : '')));
    cab.appendChild(main);

    const closeX = el('button', 'spyfox-close-x', '×');
    closeX.type = 'button';
    closeX.addEventListener('click', function () { cerrarModal(false); });
    cab.appendChild(closeX);
    dlg.appendChild(cab);

    const body = el('div', 'spyfox-modal-body');

    const stats = el('div', 'spyfox-report-stats');
    [
      { n: report.total, l: 'Total', c: '' },
      { n: report.rojo, l: 'Peligro', c: 'is-err' },
      { n: report.amarillo, l: 'Precaución', c: 'is-warn' },
      { n: report.verde, l: 'Seguros', c: 'is-ok' }
    ].forEach(function (s) {
      const box = el('div', 'spyfox-rstat ' + s.c);
      box.appendChild(el('strong', '', String(s.n)));
      box.appendChild(el('span', '', s.l));
      stats.appendChild(box);
    });
    body.appendChild(stats);

    if (report.aiError) {
      body.appendChild(el('div', 'spyfox-replyto-alert', 'Nota IA: ' + report.aiError + ' (se muestran resultados heurísticos).'));
    }

    const flagged = report.items.filter(function (it) { return it.final.level !== 'verde' || it.final.blocked; })
      .sort(function (a, b) { return b.final.score - a.final.score; });

    if (!flagged.length) {
      body.appendChild(el('div', 'spyfox-ok-box', '✓ Excelente: no detectamos correos de phishing ni sospechosos entre los ' + report.total + ' correos visibles en tu bandeja.'));
    } else {
      body.appendChild(el('div', 'spyfox-sec-title', 'Correos que requieren atención (' + flagged.length + ')'));
      const list = el('div', 'spyfox-report-list');
      flagged.forEach(function (it) {
        const card = el('div', 'spyfox-report-item lv-' + it.final.level);
        const info = el('div', 'spyfox-report-info');
        const top = el('div', 'spyfox-link-top');
        top.appendChild(el('span', 'spyfox-link-host', it.rowData.asunto || '(sin asunto)'));
        const badgeCls = it.final.level === 'rojo' ? 'spyfox-proto-bad' : it.final.level === 'amarillo' ? 'spyfox-proto-warn' : 'spyfox-proto-ok';
        const badgeTxt = (it.final.level === 'rojo' ? 'Peligro · ' : 'Precaución · ') + it.final.score;
        top.appendChild(el('span', 'spyfox-proto ' + badgeCls, badgeTxt));
        info.appendChild(top);
        info.appendChild(el('div', 'spyfox-sender-meta', (it.rowData.nombre ? it.rowData.nombre + ' · ' : '') + it.rowData.email));
        const motivo = (it.ia && it.ia.resumen) || (it.final.reasons[0] && it.final.reasons[0].texto) || 'Señal sospechosa detectada.';
        info.appendChild(el('div', 'spyfox-sender-meta', motivo));
        card.appendChild(info);

        const acts = el('div', 'spyfox-report-actions');
        const openBtn = el('button', 'spyfox-btn spyfox-btn-xs', 'Abrir');
        openBtn.type = 'button';
        openBtn.addEventListener('click', function () {
          cerrarModal(false);
          if (it.rowData.row && it.rowData.row.isConnected) it.rowData.row.click();
        });
        acts.appendChild(openBtn);

        if (!isEmailBlocked(it.rowData.email)) {
          const blkBtn = el('button', 'spyfox-btn spyfox-btn-danger-soft spyfox-btn-xs', 'Bloquear');
          blkBtn.type = 'button';
          blkBtn.addEventListener('click', function () {
            blkBtn.disabled = true;
            blkBtn.textContent = 'Bloqueado ✓';
            blockSenderOrDomain({ datos: Object.assign({ clave: it.rowData.id }, it.rowData), reglas: it.reglas, ia: it.ia }, false);
          });
          acts.appendChild(blkBtn);
        }
        card.appendChild(acts);
        list.appendChild(card);
      });
      body.appendChild(list);
    }

    dlg.appendChild(body);

    const foot = el('div', 'spyfox-footer');
    const row = el('div', 'spyfox-actions-grid');
    const redItems = report.items.filter(function (it) { return it.final.level === 'rojo' || it.final.blocked; });

    if (redItems.length) {
      const selBtn = el('button', 'spyfox-btn spyfox-btn-primary', 'Seleccionar ' + redItems.length + ' amenazas');
      selBtn.type = 'button';
      selBtn.addEventListener('click', function () {
        const n = selectRowsInInbox(redItems);
        cerrarModal(false);
        showToast(n + ' correo(s) peligrosos seleccionados en tu bandeja.');
      });
      row.appendChild(selBtn);

      const delAll = el('button', 'spyfox-btn spyfox-btn-danger', 'Eliminar amenazas');
      delAll.type = 'button';
      delAll.addEventListener('click', function () {
        const n = selectRowsInInbox(redItems);
        cerrarModal(false);
        if (!n) { showToast('No se pudieron seleccionar las filas en esta vista.'); return; }
        setTimeout(function () {
          triggerNativeDelete(null);
        }, 180);
      });
      row.appendChild(delAll);

      const spamAll = el('button', 'spyfox-btn spyfox-btn-danger-soft', 'Enviar a Spam');
      spamAll.type = 'button';
      spamAll.addEventListener('click', function () {
        const n = selectRowsInInbox(redItems);
        cerrarModal(false);
        if (!n) { showToast('No se pudieron seleccionar las filas en esta vista.'); return; }
        setTimeout(function () {
          triggerNativeSpam(null);
        }, 180);
      });
      row.appendChild(spamAll);
    }

    if (!report.deep) {
      const deepBtn = el('button', 'spyfox-btn spyfox-btn-primary', 'Escaneo profundo (cuerpo + enlaces)');
      deepBtn.type = 'button';
      deepBtn.addEventListener('click', function () {
        cerrarModal(false);
        scanEntireInbox({ useAI: true, pages: 1, deep: true });
      });
      row.appendChild(deepBtn);
    }

    const rescan = el('button', 'spyfox-btn', 'Re-escanear');
    rescan.type = 'button';
    rescan.addEventListener('click', function () {
      cerrarModal(false);
      scanEntireInbox({ useAI: true, pages: report.pagesScanned || 1, deep: !!report.deep });
    });
    row.appendChild(rescan);

    const closeBtn = el('button', 'spyfox-btn', 'Cerrar');
    closeBtn.type = 'button';
    closeBtn.addEventListener('click', function () { cerrarModal(false); });
    row.appendChild(closeBtn);

    foot.appendChild(row);
    dlg.appendChild(foot);
    bg.appendChild(dlg);
    document.body.appendChild(bg);
    linkModal = { bg: bg, enlace: null };
  }

  async function scanEntireInbox(opts) {
    if (typeof opts === 'boolean') opts = { useAI: opts, pages: 1, deep: false };
    opts = opts || {};
    const useAI = opts.useAI !== false;
    const targetPages = Math.max(1, Math.min(5, parseInt(opts.pages, 10) || 1));
    const deep = !!opts.deep;

    if (inboxScanning) return { ok: false, error: 'Ya hay un escaneo en curso.' };
    const initialRows = extractInboxRows();
    if (!initialRows.length) {
      showToast('Abre tu bandeja de entrada (Recibidos) para escanear los correos.');
      return { ok: false, error: 'No se ven correos en la lista de bandeja. Vuelve a Recibidos.' };
    }

    inboxScanning = true;
    cancelInboxScan = false;
    closeScanMenu();
    cerrarSuperpuesto(false);
    cerrarModal(false);
    const fab = document.getElementById('spyfox-inbox-fab');
    if (fab) fab.style.display = 'none';

    const allItems = [];
    const seenRowKeys = new Set();
    let pagesScanned = 0;
    let navigatedPages = 0;
    const MAX_DEEP_EMAILS = 35;
    let deepReadCount = 0;

    try {
      for (let page = 1; page <= targetPages; page++) {
        if (cancelInboxScan) break;
        const pageRows = extractInboxRows();
        if (!pageRows.length) break;
        pagesScanned = page;

        // En modo profundo, leemos cada correo de esta página (cuerpo + enlaces reales + adjuntos)
        if (deep) {
          const totalTarget = Math.min(pageRows.length, MAX_DEEP_EMAILS - deepReadCount);
          for (let i = 0; i < totalTarget; i++) {
            if (cancelInboxScan) break;
            const liveRows = extractInboxRows();
            const rowData = liveRows[i];
            if (!rowData) break;
            const sig = rowSig(rowData.email, rowData.asunto);
            if (seenRowKeys.has(sig)) continue;
            seenRowKeys.add(sig);

            deepReadCount++;
            updateScanHud(
              'Escaneo profundo · Pág. ' + page + '/' + targetPages,
              'Leyendo ' + deepReadCount + '/' + Math.min(pageRows.length * targetPages, MAX_DEEP_EMAILS) + ': ' + (rowData.asunto || rowData.email),
              (deepReadCount / Math.max(1, totalTarget)) * 75
            );

            let fullData = null;
            if (!isEmailBlocked(rowData.email)) {
              fullData = await deepReadGmailRow(rowData);
            }
            const merged = fullData ? {
              id: rowData.id,
              row: rowData.row,
              senderEl: rowData.senderEl,
              checkbox: rowData.checkbox,
              email: fullData.email || rowData.email,
              nombre: fullData.nombre || rowData.nombre,
              replyTo: fullData.replyTo || '',
              asunto: fullData.asunto || rowData.asunto,
              cuerpo: fullData.cuerpo || rowData.cuerpo,
              enlaces: fullData.enlaces || [],
              adjuntos: (fullData.adjuntos && fullData.adjuntos.length) ? fullData.adjuntos : rowData.adjuntos,
              profundo: true
            } : Object.assign({ profundo: false, enlaces: [] }, rowData);

            const reglas = runHeuristics(merged);
            const entry = { rowData: merged, reglas: reglas, ia: null, final: reglas, deepScanned: true, isDeep: !!fullData };
            inboxCache.set(merged.id, entry);
            if (fullData) deepBySig.set(sig, { datos: merged, reglas: reglas, ia: null });
            allItems.push(entry);
          }
          if (deepReadCount >= MAX_DEEP_EMAILS) break;
        } else {
          updateScanHud(
            'Escaneo rápido · Pág. ' + page + '/' + targetPages,
            'Recopilando ' + pageRows.length + ' correos de la página ' + page + '…',
            (page / targetPages) * 45
          );
          pageRows.forEach(function (rowData) {
            const sig = rowSig(rowData.email, rowData.asunto);
            if (seenRowKeys.has(sig)) return;
            seenRowKeys.add(sig);
            const cachedDeep = deepBySig.get(sig);
            const dataToUse = cachedDeep ? Object.assign({}, rowData, {
              cuerpo: cachedDeep.datos.cuerpo,
              enlaces: cachedDeep.datos.enlaces,
              replyTo: cachedDeep.datos.replyTo,
              adjuntos: cachedDeep.datos.adjuntos,
              profundo: true
            }) : rowData;
            const reglas = runHeuristics(dataToUse);
            const entry = {
              rowData: dataToUse,
              reglas: reglas,
              ia: cachedDeep ? cachedDeep.ia : null,
              final: ANALYZER.combinarConIA(reglas, cachedDeep ? cachedDeep.ia : null),
              deepScanned: true,
              isDeep: !!cachedDeep
            };
            inboxCache.set(rowData.id, entry);
            allItems.push(entry);
          });
        }

        // Pasar a la siguiente página si el usuario pidió más de 1 página
        if (page < targetPages && !cancelInboxScan) {
          if (IS_OUTLOOK) {
            const scroller = document.querySelector('[role="listbox"]');
            if (scroller) {
              scroller.scrollTop += scroller.clientHeight * 0.9;
              await sleep(600);
            } else break;
          } else {
            const nextBtn = findPaginationButton('next');
            if (!nextBtn) break;
            const prevFirst = pageRows[0] ? pageRows[0].id : '';
            nextBtn.click();
            navigatedPages++;
            await waitForRowsChange(prevFirst, 4000);
          }
        }
      }

      // Volver a la página 1 en Gmail si avanzamos páginas
      if (!IS_OUTLOOK && navigatedPages > 0) {
        updateScanHud('Regresando a página 1…', 'Preparando análisis con NVIDIA NIM…', 78);
        for (let k = 0; k < navigatedPages; k++) {
          const prevBtn = findPaginationButton('prev');
          if (!prevBtn) break;
          const curr = extractInboxRows();
          const prevFirst = curr[0] ? curr[0].id : '';
          prevBtn.click();
          await waitForRowsChange(prevFirst, 3000);
        }
      }

      let motor = '';
      let ms = 0;
      let aiError = '';

      if (useAI && settings.aiEnabled && allItems.length) {
        const paraIA = allItems.filter(function (it) { return !it.reglas.trusted && !it.ia; }).map(function (it) {
          return {
            id: it.rowData.id,
            nombre: it.rowData.nombre,
            email: it.rowData.email,
            replyTo: it.rowData.replyTo || '',
            asunto: it.rowData.asunto,
            cuerpo: it.rowData.cuerpo,
            enlaces: it.rowData.enlaces || [],
            adjuntos: it.rowData.adjuntos || [],
            profundo: !!it.isDeep,
            scoreHeuristico: it.reglas.score,
            senales: it.reglas.reasons.map(function (r) { return r.texto; })
          };
        });
        if (paraIA.length) {
          updateScanHud('Analizando con NVIDIA NIM…', 'Evaluando ' + paraIA.length + ' correos con IA en la nube…', 88);
          const resp = await sendBG({ tipo: 'analizar-lote-ia', correos: paraIA });
          if (resp && resp.ok) {
            motor = resp.motor || 'NVIDIA NIM';
            ms = resp.ms || 0;
            const mapa = resp.resultados || {};
            allItems.forEach(function (it) {
              if (mapa[it.rowData.id]) {
                it.ia = mapa[it.rowData.id];
                it.final = ANALYZER.combinarConIA(it.reglas, it.ia);
                const sig = rowSig(it.rowData.email, it.rowData.asunto);
                if (it.isDeep && deepBySig.has(sig)) deepBySig.get(sig).ia = it.ia;
              }
            });
          } else {
            aiError = (resp && resp.error) || 'No se pudo contactar a NVIDIA NIM';
          }
        }
      }

      // Re-vincular filas vivas en la página actual para etiquetas y selección masiva
      const liveNow = extractInboxRows();
      const liveBySig = new Map();
      liveNow.forEach(function (r) { liveBySig.set(rowSig(r.email, r.asunto), r); });

      let rojo = 0, amarillo = 0, verde = 0;
      allItems.forEach(function (it) {
        const live = liveBySig.get(rowSig(it.rowData.email, it.rowData.asunto));
        if (live) {
          it.rowData.row = live.row;
          it.rowData.senderEl = live.senderEl;
          it.rowData.checkbox = live.checkbox;
        }
        if (it.final.level === 'rojo' || it.final.blocked) {
          rojo++;
          highRiskEmails.add(it.rowData.email);
        } else if (it.final.level === 'amarillo') {
          amarillo++;
        } else {
          verde++;
        }
        if (live) paintRowTag(live, it);
        saveToHistory(Object.assign({ clave: it.rowData.id }, it.rowData), it.final);
      });

      const report = {
        total: allItems.length,
        pagesScanned: pagesScanned,
        deep: deep,
        rojo: rojo,
        amarillo: amarillo,
        verde: verde,
        motor: motor,
        ms: ms,
        aiError: aiError,
        items: allItems
      };
      lastInboxReport = report;
      openInboxReportModal(report);

      return {
        ok: true,
        total: report.total,
        pagesScanned: pagesScanned,
        deep: deep,
        rojo: rojo,
        amarillo: amarillo,
        verde: verde,
        motor: motor,
        ms: ms,
        aiError: aiError
      };
    } finally {
      inboxScanning = false;
      cancelInboxScan = false;
      removeScanHud();
      const fabNow = document.getElementById('spyfox-inbox-fab');
      if (fabNow) fabNow.style.display = '';
      updateInboxFab(extractInboxRows());
    }
  }

  // ===== Historial y estadísticas ==========================================

  function saveToHistory(datos, res) {
    return enqueue(async function () {
      const r = await readStorage([KEYS.history, KEYS.stats, KEYS.seen]);
      let history = Array.isArray(r[KEYS.history]) ? r[KEYS.history] : [];
      const stats = r[KEYS.stats] || { analyzed: 0, threats: 0, blockedActions: 0 };
      let seen = Array.isArray(r[KEYS.seen]) ? r[KEYS.seen] : [];

      const isThreat = res.level !== 'verde';
      const prev = seen.find(function (v) { return v[0] === datos.clave; });
      if (!prev) {
        stats.analyzed++;
        if (isThreat) stats.threats++;
        seen.push([datos.clave, res.level]);
        if (seen.length > MAX_SEEN) seen = seen.slice(-MAX_SEEN);
      } else if ((prev[1] !== 'verde') !== isThreat) {
        stats.threats = Math.max(0, stats.threats + (isThreat ? 1 : -1));
        prev[1] = res.level;
      } else {
        prev[1] = res.level;
      }

      history = history.filter(function (h) { return h.clave !== datos.clave; });
      history.unshift({
        clave: datos.clave,
        nombre: datos.nombre,
        email: datos.email,
        asunto: datos.asunto,
        nivel: res.level,
        score: res.score,
        provider: PROVIDER,
        iaVeredicto: res.ia && res.ia.estado === 'listo' ? res.ia.veredicto : null,
        iaCategoria: res.ia && res.ia.estado === 'listo' ? res.ia.categoria : null,
        fecha: Date.now()
      });
      history = history.slice(0, MAX_HISTORY);

      const patch = {};
      patch[KEYS.history] = history;
      patch[KEYS.stats] = stats;
      patch[KEYS.seen] = seen;
      await writeStorage(patch);
    });
  }

  // ===== Escaneo y ciclo de vida ===========================================

  function processBody(bodyEl) {
    if (!bodyEl.isConnected || !bodyEl.parentNode || inboxScanning) return;

    const datos = extractEmailData(bodyEl);
    if (!datos) return;

    if (bodyEl.dataset.spyfoxDone === '1' && bodyEl.dataset.spyfoxClave === datos.clave) {
      const existing = cache.get(datos.clave);
      if (existing) {
        activeEmailKey = datos.clave;
        placeChip(bodyEl, existing);
        evaluateAutoAlert(existing);
      }
      return;
    }

    let entrada = cache.get(datos.clave);
    if (!entrada) {
      const reglas = runHeuristics(datos);
      entrada = { datos: datos, reglas: reglas, ia: null, chat: [], activeTab: 'resumen' };
      cache.set(datos.clave, entrada);
      deepBySig.set(rowSig(datos.email, datos.asunto), { datos: datos, reglas: reglas, ia: null });
      if (reglas.level === 'rojo') highRiskEmails.add(datos.email);
      saveToHistory(datos, reglas);
    } else {
      entrada.datos.container = datos.container;
      entrada.datos.anchor = datos.anchor;
    }

    activeEmailKey = datos.clave;
    bodyEl.dataset.spyfoxDone = '1';
    bodyEl.dataset.spyfoxClave = datos.clave;
    placeChip(bodyEl, entrada);
    requestAI(entrada, false);
    evaluateAutoAlert(entrada);
  }

  function scanPage() {
    if (!extAlive()) { teardown(); return; }
    if (overlay && !overlay.chip.isConnected) cerrarSuperpuesto(false);
    try {
      refreshAccount();
      findMessageBodies().forEach(processBody);
      tagInboxRows();
      applyThemeAll();
    } catch (e) {
      console.debug('[SpyFox] Error en escaneo:', e);
    }
  }

  function scheduleScan() {
    clearTimeout(scanTimer);
    scanTimer = setTimeout(scanPage, DEBOUNCE_MS);
  }

  function onGlobalClick(ev) {
    if (linkModal) return;
    if (ev.type === 'click' || (ev.type === 'auxclick' && ev.button === 1)) {
      const linkInfo = shouldInterceptLink(ev);
      if (linkInfo) {
        ev.preventDefault();
        ev.stopImmediatePropagation();
        openLinkModal(linkInfo);
        return;
      }
    }
    if (ev.type === 'click' && overlay && !overlay.nodo.contains(ev.target) && !overlay.chip.contains(ev.target)) {
      cerrarSuperpuesto(false);
    }
  }

  function onGlobalKey(ev) {
    if (ev.code === 'Escape') {
      if (linkModal) { ev.preventDefault(); ev.stopPropagation(); cerrarModal(true); }
      else if (overlay) { ev.stopPropagation(); cerrarSuperpuesto(true); }
    }
  }

  function onNavigate() {
    cerrarSuperpuesto(false);
    cerrarModal(false);
    closeScanMenu();
    // Limpiar el historial de chat de correos anteriores al navegar a otro correo
    cache.forEach(function (entrada) {
      entrada.chat = [];
      entrada.chatBusy = false;
    });
    activeEmailKey = '';
    if (!inboxScanning) scheduleScan();
  }

  function teardown() {
    if (observer) observer.disconnect();
    observer = null;
    clearTimeout(scanTimer);
    cerrarSuperpuesto(false);
    cerrarModal(false);
    closeScanMenu();
    removeScanHud();
    const fab = document.getElementById('spyfox-inbox-fab');
    if (fab) fab.remove();
    window.removeEventListener('hashchange', onNavigate);
    document.removeEventListener('click', onGlobalClick, true);
    document.removeEventListener('auxclick', onGlobalClick, true);
    document.removeEventListener('keydown', onGlobalKey, true);
  }

  async function init() {
    const r = await readStorage([KEYS.settings, KEYS.blocked, KEYS.trusted, KEYS.alertSeen, KEYS.history]);
    settings = DEFAULTS.mergeSettings(r[KEYS.settings]);
    blockedList = Array.isArray(r[KEYS.blocked]) ? r[KEYS.blocked] : [];
    trustedList = Array.isArray(r[KEYS.trusted]) ? r[KEYS.trusted] : [];
    (Array.isArray(r[KEYS.alertSeen]) ? r[KEYS.alertSeen] : []).forEach(function (c) { alertSeen.add(String(c)); });
    (Array.isArray(r[KEYS.history]) ? r[KEYS.history] : []).forEach(function (h) {
      if (h && h.nivel === 'rojo' && h.email) highRiskEmails.add(h.email);
    });

    try {
      chrome.storage.onChanged.addListener(function (changes, area) {
        if (area !== 'local') return;
        let mustRecalc = false;
        if (changes[KEYS.settings]) {
          settings = DEFAULTS.mergeSettings(changes[KEYS.settings].newValue);
          applyThemeAll();
          mustRecalc = true;
        }
        if (changes[KEYS.blocked]) {
          blockedList = Array.isArray(changes[KEYS.blocked].newValue) ? changes[KEYS.blocked].newValue : [];
          mustRecalc = true;
        }
        if (changes[KEYS.trusted]) {
          trustedList = Array.isArray(changes[KEYS.trusted].newValue) ? changes[KEYS.trusted].newValue : [];
          mustRecalc = true;
        }
        if (mustRecalc) {
          cache.forEach(function (entrada) {
            entrada.reglas = runHeuristics(entrada.datos);
            redrawEntry(entrada);
          });
          tagInboxRows();
        }
      });
    } catch (_) {}

    try {
      chrome.runtime.onMessage.addListener(function (msg, _sender, sendResponse) {
        if (msg && msg.tipo === 'escanear-bandeja') {
          scanEntireInbox({
            useAI: msg.conIA !== false,
            pages: msg.pages || 1,
            deep: !!msg.deep
          })
            .then(sendResponse)
            .catch(function (e) { sendResponse({ ok: false, error: e.message || String(e) }); });
          return true;
        }
        if (msg && msg.tipo === 'correo-activo') {
          const bodies = findMessageBodies();
          if (!bodies.length) {
            sendResponse({ ok: false });
            return false;
          }
          const clave = bodies[bodies.length - 1].dataset.spyfoxClave || activeEmailKey;
          const entrada = clave ? cache.get(clave) : null;
          if (!entrada) {
            sendResponse({ ok: false });
            return false;
          }
          const res = combinedResult(entrada);
          sendResponse({
            ok: true,
            clave: entrada.datos.clave,
            emailData: {
              nombre: entrada.datos.nombre,
              email: entrada.datos.email,
              replyTo: entrada.datos.replyTo,
              asunto: entrada.datos.asunto,
              cuerpo: entrada.datos.cuerpo,
              enlaces: entrada.datos.enlaces,
              adjuntos: entrada.datos.adjuntos,
              org: activeOrg()
            },
            heuristicResult: { score: res.score, level: res.level, reasons: entrada.reglas.reasons },
            aiResult: entrada.ia
          });
          return false;
        }
        return false;
      });
    } catch (_) {}

    observer = new MutationObserver(scheduleScan);
    observer.observe(document.body, { childList: true, subtree: true });
    window.addEventListener('hashchange', onNavigate);
    document.addEventListener('click', onGlobalClick, true);
    document.addEventListener('auxclick', onGlobalClick, true);
    document.addEventListener('keydown', onGlobalKey, true);
    scanPage();
  }

  if (document.body) init();
  else document.addEventListener('DOMContentLoaded', init, { once: true });
})();
