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
  const MAX_VERDICTS = 250;
  const VERDICT_SCHEMA_VERSION = 6;
  const AUTO_CONCURRENCY = 3;
  const BULK_CONCURRENCY = 3;
  const DEBOUNCE_MS = 320;

  // ===== Estado en memoria =================================================

  let settings = DEFAULTS.mergeSettings(null);
  let blockedList = [];   // [{ value, type, name, date }]
  let trustedList = [];   // [{ value, type, date }]
  let knownSenders = {};  // { email: { count, lastSeen } } — memoria de relación (BEC / Primer contacto)
  let highRiskEmails = new Set(); // remitentes que dieron rojo en esta sesión/historial
  let myAccount = '';
  let detectedOrg = '';
  const cache = new Map(); // clave -> { datos, reglas, ia, domainRep, chat: [], activeTab, aviso, isOpenEmail }
  const deepBySig = new Map(); // "email|asuntoNorm" -> rec unificado completo
  const deepByThread = new Map(); // threadId / permthid / legacyThreadId -> rec unificado completo
  const persistedVerdicts = new Map(); // threadKey / sig -> veredicto completo persistente (v3)
  let persistVerdictsTimer = null;
  let activeEmailKey = '';
  const alertSeen = new Set();
  let overlay = null;      // { tipo: 'panel', clave, chip, nodo }
  let linkModal = null;
  let scanTimer = null;
  let observer = null;
  let rowObserver = null;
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

  /** Extrae señales forenses del DOM/HTML (funciona igual en DOM vivo y en HTML desconectado de view=pt) */
  function extractHtmlSignals(bodyEl, container, texto, enlaces, extra) {
    extra = extra || {};
    const out = {
      hasEmbeddedForm: false,
      unsafeUriCount: 0,
      hiddenTextBlocks: 0,
      imageOnlyLink: false,
      imageOnlyHost: '',
      trackers: [],
      authFailed: !!extra.authFailed,
      isBcc: !!extra.isBcc,
      bccText: String(extra.bccText || '')
    };
    if (!bodyEl) return out;
    const isLive = !!bodyEl.isConnected;

    // 1. Formularios de credenciales/contraseña incrustados directamente en el correo
    // (ignora formularios inofensivos de encuestas 1-clic, calificaciones o darse de baja sin campos sensibles)
    if (bodyEl.querySelector('input[type="password"]')) {
      out.hasEmbeddedForm = true;
    } else {
      const forms = Array.from(bodyEl.querySelectorAll('form'));
      for (let fIdx = 0; fIdx < forms.length; fIdx++) {
        const frm = forms[fIdx];
        const hasTextInput = !!frm.querySelector('input[type="text"], input[type="email"], input[type="tel"], input[type="number"], input:not([type])');
        if (!hasTextInput) continue;
        const formTxt = ((frm.textContent || '') + ' ' +
          Array.from(frm.querySelectorAll('input')).map(function (inp) {
            return (inp.getAttribute('name') || '') + ' ' + (inp.getAttribute('placeholder') || '');
          }).join(' ')).toLowerCase();
        if (/password|contrase|clave|usuario|login|sign\s*in|cvv|tarjeta|card|banco|cuenta|otp|pin|c[eé]dula/i.test(formTxt)) {
          out.hasEmbeddedForm = true;
          break;
        }
      }
    }

    // 2. URIs ejecutables inseguras (javascript: / data:text/html)
    bodyEl.querySelectorAll('a[href], area[href]').forEach(function (a) {
      const raw = (a.getAttribute('href') || '').trim().toLowerCase();
      if (raw.startsWith('javascript:') || raw.startsWith('data:text/html') || raw.startsWith('vbscript:')) {
        out.unsafeUriCount++;
      }
    });

    // 3. Bloques de texto oculto para evadir filtros (ignorando preheaders estándar de newsletters)
    const spans = Array.from(bodyEl.querySelectorAll('span, p, div, font')).slice(0, 120);
    for (let i = 0; i < spans.length; i++) {
      const n = spans[i];
      if (n.closest('.gmail_quote, .gmail_attr, .ajR, blockquote')) continue;
      if (/preheader|preview/i.test(n.className || '')) continue;
      const ownText = Array.from(n.childNodes)
        .filter(function (c) { return c.nodeType === 3; })
        .map(function (c) { return c.nodeValue || ''; }).join('').trim();
      if (ownText.length < 24) continue;
      let isHidden = false;
      if (isLive) {
        const st = getComputedStyle(n);
        const fs = parseFloat(st.fontSize) || 12;
        isHidden = fs <= 1 || st.visibility === 'hidden' || parseFloat(st.opacity) === 0 ||
          (st.color && st.backgroundColor && st.color === st.backgroundColor && st.backgroundColor !== 'rgba(0, 0, 0, 0)');
      } else if (n.style) {
        const fsRaw = n.style.fontSize || '';
        const fs = fsRaw ? parseFloat(fsRaw) : 12;
        // No contar display:none (estándar en HTML responsive de boletines); solo ofuscación real (font-size <= 1px, opacity 0, mismo color de fondo)
        isHidden = (fsRaw && fs <= 1) || n.style.visibility === 'hidden' || n.style.opacity === '0' ||
          (n.style.color && n.style.backgroundColor && n.style.color.toLowerCase() === n.style.backgroundColor.toLowerCase());
      }
      if (isHidden) {
        out.hiddenTextBlocks++;
        if (out.hiddenTextBlocks >= 6) break;
      }
    }

    // 4. Correo "solo imagen" con enlace externo (técnica Text-in-Image evasion)
    const imgs = Array.from(bodyEl.querySelectorAll('img'));
    const TRACKER_RX = /(\/open|\/track|\/pixel|\/beacon|mailtrack|mixmax|hubspot|sendgrid\.net\/wf\/open|list-manage\.com\/track|mailchimp|yesware|streak\.com|getnotify|bananatag|doubleclick)/i;
    const linkedBigImg = imgs.find(function (im) {
      const a = im.closest('a[href]');
      if (!a) return false;
      const wAttr = Number(im.getAttribute('width')) || parseFloat((im.style && im.style.width) || '') || 0;
      const hAttr = Number(im.getAttribute('height')) || parseFloat((im.style && im.style.height) || '') || 0;
      if (isLive) {
        const r = im.getBoundingClientRect();
        const w = r.width || wAttr;
        const h = r.height || hAttr;
        return w >= 120 && h >= 60;
      }
      if (wAttr >= 120 && hAttr >= 60) return true;
      if (wAttr > 0 && wAttr <= 2 && hAttr > 0 && hAttr <= 2) return false;
      const src = im.getAttribute('src') || '';
      if (TRACKER_RX.test(src)) return false;
      return !wAttr && !hAttr && imgs.length <= 4;
    });
    if (linkedBigImg && String(texto || '').trim().length < 90) {
      const rawLink = linkedBigImg.closest('a[href]').getAttribute('href') || linkedBigImg.closest('a[href]').href || '';
      const real = ANALYZER.urlReal(rawLink);
      try {
        const u = new URL(real);
        const h = u.hostname.toLowerCase().replace(/^www\./, '');
        if (h && !ANALYZER.esPlataformaOficial(h)) {
          out.imageOnlyLink = true;
          out.imageOnlyHost = h;
        }
      } catch (_) {}
    }

    // 5. Píxeles rastreadores de apertura (1x1 / beacons conocidos)
    const trackerHosts = new Set();
    imgs.forEach(function (im) {
      const src = im.getAttribute('src') || '';
      if (!/^https?:\/\//i.test(src)) return;
      const wAttr = Number(im.getAttribute('width'));
      const hAttr = Number(im.getAttribute('height'));
      const r = isLive ? im.getBoundingClientRect() : { width: 0, height: 0 };
      const isTiny = (wAttr > 0 && wAttr <= 2 && hAttr > 0 && hAttr <= 2) ||
        (r.width > 0 && r.width <= 2 && r.height > 0 && r.height <= 2);
      if (isTiny || TRACKER_RX.test(src)) {
        try {
          const u = new URL(src);
          let host = u.hostname.toLowerCase().replace(/^www\./, '');
          const hashIdx = src.indexOf('#http');
          if (hashIdx !== -1) {
            try { host = new URL(src.slice(hashIdx + 1)).hostname.toLowerCase().replace(/^www\./, ''); } catch (_) {}
          }
          if (host && !host.endsWith('googleusercontent.com') && !host.endsWith('gstatic.com')) {
            trackerHosts.add(host);
          }
        } catch (_) {}
      }
    });
    out.trackers = Array.from(trackerHosts).slice(0, 8);

    // 6. Señales visibles de fallo SPF/DKIM/TLS y envío masivo en BCC (copia oculta) en Gmail / Outlook
    if (container) {
      const authWarn = container.querySelector(
        '[aria-label*="no pudo verificar" i], [aria-label*="couldn\'t verify" i], ' +
        '[aria-label*="no cifr" i], [aria-label*="did not encrypt" i], ' +
        'img[src*="cleardot"][alt*="no autenticado" i], [data-tooltip*="no pudo verificar" i]'
      );
      if (authWarn) out.authFailed = true;

      if (!out.isBcc) {
        const recipNodes = container.querySelectorAll('.hb, .g2, .iw, .gE, [aria-label*="bcc" i], [aria-label*="cco" i]');
        for (let rIdx = 0; rIdx < recipNodes.length; rIdx++) {
          const rNode = recipNodes[rIdx];
          const recipTxt = ((rNode.textContent || '') + ' ' + (rNode.getAttribute('aria-label') || '')).replace(/\s+/g, ' ').trim();
          const bm = recipTxt.match(/\b(?:bcc|cco)\s*:\s*([^,\n;]{1,60})/i);
          if (bm) {
            out.isBcc = true;
            out.bccText = bm[0].trim();
            break;
          }
        }
      }
    }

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
    const htmlSignals = extractHtmlSignals(bodyEl, container, cuerpo, enlaces);

    const legacyMsgId = container.getAttribute('data-legacy-message-id') || '';
    const msgId = legacyMsgId || container.getAttribute('data-message-id') || '';
    const threadNode = container.querySelector('[data-legacy-thread-id], [data-thread-perm-id], [data-thread-id]') ||
      (mainZone && mainZone.querySelector ? mainZone.querySelector('h2.hP[data-legacy-thread-id], h2.hP[data-thread-perm-id], [data-legacy-thread-id], [data-thread-perm-id], [data-thread-id]') : null);
    const legacyThreadId = threadNode ? (threadNode.getAttribute('data-legacy-thread-id') || '') : '';
    const rawPerm = threadNode ? (threadNode.getAttribute('data-thread-perm-id') || threadNode.getAttribute('data-thread-id') || '') : '';
    const permthid = rawPerm.replace(/^#/, '');
    const threadId = legacyThreadId || permthid || '';
    const contentHash = hashStr(email + '|' + asunto + '|' + cuerpo.slice(0, 220));
    const clave = msgId ? (msgId + '_' + contentHash) : ('sf_' + contentHash);
    const alertKey = msgId || threadId || ('sf_' + hashStr(email + '|' + normalizeSubject(asunto)));

    return {
      clave: clave,
      alertKey: alertKey,
      threadId: threadId,
      legacyThreadId: legacyThreadId,
      permthid: permthid,
      lastMsgId: legacyMsgId || msgId,
      nombre: nombre,
      email: email,
      replyTo: replyTo,
      asunto: asunto,
      cuerpo: cuerpo,
      enlaces: enlaces,
      adjuntos: adjuntos,
      htmlSignals: htmlSignals,
      isFull: true,
      anchor: anchor,
      container: container
    };
  }

  // ===== Lector silencioso de correo completo en Gmail (view=pt, solo lectura) =====

  let cachedGmailIk = '';
  const printFetchInFlight = new Map();

  function getGmailBasePath() {
    const m = location.pathname.match(/^(\/mail\/u\/\d+)/);
    return m ? m[1] : '/mail/u/0';
  }

  function getGmailIk() {
    if (cachedGmailIk) return cachedGmailIk;
    try {
      const fromBridge = document.documentElement && document.documentElement.dataset && document.documentElement.dataset.spyfoxIk;
      if (fromBridge && /^[a-z0-9]{6,24}$/i.test(fromBridge)) {
        cachedGmailIk = fromBridge;
        return cachedGmailIk;
      }
      const linkWithIk = document.querySelector('a[href*="ik="], img[src*="ik="]');
      if (linkWithIk) {
        const raw = linkWithIk.getAttribute('href') || linkWithIk.getAttribute('src') || '';
        const m = raw.match(/[?&]ik=([a-z0-9]{6,24})/i);
        if (m) { cachedGmailIk = m[1]; return cachedGmailIk; }
      }
      const scripts = document.scripts || [];
      for (let i = 0; i < scripts.length; i++) {
        const txt = scripts[i].textContent || '';
        if (!txt || txt.length > 400000) continue;
        const m = txt.match(/["']ik["']\s*:\s*["']([a-z0-9]{6,24})["']/i) ||
          txt.match(/[?&]ik=([a-z0-9]{6,24})/i) ||
          (txt.includes('GLOBALS=[') ? txt.match(/GLOBALS\s*=\s*\[(?:[^,\]]*,){9}\s*["']([a-z0-9]{6,24})["']/i) : null);
        if (m) { cachedGmailIk = m[1]; return cachedGmailIk; }
      }
    } catch (_) {}
    return '';
  }

  function extractCleanTextFromNode(node) {
    if (!node) return '';
    const owner = node.ownerDocument || document;
    const clone = node.cloneNode(true);
    clone.querySelectorAll('style, script, noscript, title, head, meta, link').forEach(function (n) { n.remove(); });
    clone.querySelectorAll('br').forEach(function (br) { br.replaceWith(owner.createTextNode('\n')); });
    clone.querySelectorAll('p, div, tr, li, h1, h2, h3, h4, h5, h6, blockquote').forEach(function (blk) {
      blk.appendChild(owner.createTextNode('\n'));
    });
    return (clone.textContent || '')
      .replace(/\u00a0/g, ' ')
      .replace(/[ \t]+\n/g, '\n')
      .replace(/\n{3,}/g, '\n\n')
      .trim();
  }

  function parseGmailPrintHtml(htmlText, rowData) {
    if (!htmlText || htmlText.length < 120) return null;
    const doc = new DOMParser().parseFromString(htmlText, 'text/html');
    let msgTables = Array.from(doc.querySelectorAll('table.message'));
    if (!msgTables.length) {
      const fallbackMain = doc.querySelector('.maincontent');
      if (fallbackMain && !doc.querySelector('form[action*="ServiceLogin"], input[type="password"]')) {
        msgTables = [fallbackMain];
      } else {
        return null;
      }
    }

    const rowEmails = new Set(
      [rowData && rowData.email].concat(Array.isArray(rowData && rowData.senderEmails) ? rowData.senderEmails : [])
        .filter(Boolean).map(function (e) { return String(e).toLowerCase(); })
    );
    function fromEmailOfTable(tbl) {
      const firstRow = tbl.rows && tbl.rows[0];
      const firstTd = firstRow && firstRow.cells && firstRow.cells[0] ? firstRow.cells[0] : tbl.querySelector('tr td');
      const m = firstTd ? (firstTd.textContent || '').match(EMAIL_RX) : null;
      return m ? m[0].toLowerCase() : '';
    }

    let targetTable = msgTables[msgTables.length - 1];
    for (let i = msgTables.length - 1; i >= 0; i--) {
      const em = fromEmailOfTable(msgTables[i]);
      if (em && rowEmails.has(em) && (!myAccount || em !== myAccount)) {
        targetTable = msgTables[i];
        break;
      }
    }
    if (myAccount && fromEmailOfTable(targetTable) === myAccount) {
      for (let i = msgTables.length - 1; i >= 0; i--) {
        const em = fromEmailOfTable(msgTables[i]);
        if (em && em !== myAccount) { targetTable = msgTables[i]; break; }
      }
    }

    const subjNode = doc.querySelector('.maincontent font[size="+1"] b, .maincontent h2, .bodycontainer font[size="+1"] b');
    const asunto = (subjNode && subjNode.textContent ? subjNode.textContent.trim() : '') || (rowData && rowData.asunto) || '';

    const directRows = Array.from(targetTable.rows || []).filter(function (tr) {
      return tr.closest('table') === targetTable;
    });
    const fromCell = (directRows[0] && directRows[0].cells && directRows[0].cells[0]) || targetTable.querySelector('tr td');
    const fromTxt = fromCell ? (fromCell.textContent || '').replace(/\s+/g, ' ').trim() : '';
    const fromMatch = fromTxt.match(EMAIL_RX);
    const email = (fromMatch ? fromMatch[0].toLowerCase() : '') || (rowData && rowData.email) || '';
    const boldName = fromCell ? fromCell.querySelector('b') : null;
    let nombre = boldName ? boldName.textContent.trim() : '';
    if (!nombre && fromMatch) {
      nombre = fromTxt.slice(0, fromTxt.indexOf(fromMatch[0])).replace(/[<>"]/g, '').trim();
    }
    if (!nombre) nombre = (rowData && rowData.nombre) || email;

    let replyTo = '';
    let isBcc = false;
    let bccText = '';
    const recipNodes = [];
    const recipFont = targetTable.querySelector('.recipient');
    if (recipFont) recipNodes.push(recipFont);
    if (directRows[1] && !recipNodes.includes(directRows[1])) recipNodes.push(directRows[1]);
    recipNodes.forEach(function (rn) {
      const lines = Array.from(rn.querySelectorAll('div, tr, p')).map(function (n) {
        return (n.textContent || '').replace(/\s+/g, ' ').trim();
      }).filter(Boolean);
      if (!lines.length) {
        const whole = (rn.textContent || '').replace(/\s+/g, ' ').trim();
        if (whole) lines.push(whole);
      }
      lines.forEach(function (line) {
        if (!replyTo && /^(?:reply-to|responder\s+a)\s*:/i.test(line)) {
          const rm = line.match(EMAIL_RX);
          if (rm) replyTo = rm[0].toLowerCase();
        }
        const bm = line.match(/\b(?:bcc|cco)\s*:\s*([^,\n;]{1,60})/i);
        if (bm && !isBcc) {
          isBcc = true;
          bccText = bm[0].trim();
        } else if (!isBcc && /\bundisclosed[- ]recipients\b/i.test(line)) {
          isBcc = true;
          bccText = 'undisclosed-recipients';
        }
      });
    });

    let bodyNode = null;
    if (directRows.length >= 3) {
      bodyNode = directRows[2].querySelector('table[cellpadding="12"] td > div, table[cellpadding="12"] td, td[colspan="2"]') || directRows[2];
    } else if (directRows.length === 2 && !directRows[1].querySelector('.recipient')) {
      bodyNode = directRows[1];
    } else {
      bodyNode = targetTable;
    }

    const attSeen = new Set();
    const adjuntos = [];
    function pushAtt(name) {
      const clean = String(name || '').trim();
      if (!clean || clean.length > 140 || !/\.[a-z0-9]{2,6}$/i.test(clean)) return;
      const k = clean.toLowerCase();
      if (attSeen.has(k)) return;
      attSeen.add(k);
      adjuntos.push({ nombre: clean, tamano: '' });
    }
    targetTable.querySelectorAll('table.att b, .att b, a[href*="view=att"]').forEach(function (n) {
      pushAtt(n.textContent || n.getAttribute('title') || '');
    });
    ((rowData && rowData.adjuntos) || []).forEach(function (a) { pushAtt(a && a.nombre ? a.nombre : a); });

    const enlaces = [];
    if (bodyNode) {
      bodyNode.querySelectorAll('a[href]').forEach(function (a) {
        if (a.closest('table.att, .att')) return;
        const rawHref = (a.getAttribute('href') || '').trim();
        if (!rawHref || !/^https?:\/\//i.test(rawHref)) return;
        if (/^https?:\/\/mail\.google\.com\/mail\/.*[?&]view=att\b/i.test(rawHref)) return;
        const texto = (a.textContent || a.getAttribute('title') || '').replace(/\s+/g, ' ').trim();
        enlaces.push({ texto: texto, href: rawHref });
      });
    }

    let cuerpo = '';
    if (bodyNode) {
      const bodyClone = bodyNode.cloneNode(true);
      bodyClone.querySelectorAll('table.att, .att').forEach(function (n) { n.remove(); });
      cuerpo = extractCleanTextFromNode(bodyClone);
    }
    if (!cuerpo) cuerpo = (rowData && rowData.cuerpo) || '';

    const htmlSignals = extractHtmlSignals(bodyNode, null, cuerpo, enlaces, {
      isBcc: isBcc,
      bccText: bccText,
      authFailed: false
    });

    const legacyThreadId = (rowData && rowData.legacyThreadId) || '';
    const permthid = (rowData && rowData.permthid) || '';
    const lastMsgId = (rowData && rowData.lastMsgId) || '';
    const threadId = (rowData && rowData.threadId) || legacyThreadId || permthid || '';
    const contentHash = hashStr(email + '|' + asunto + '|' + cuerpo.slice(0, 220));
    const clave = (lastMsgId || threadId)
      ? ((lastMsgId || threadId) + '_' + contentHash)
      : ('sf_' + contentHash);
    const alertKey = lastMsgId || threadId || ('sf_' + hashStr(email + '|' + normalizeSubject(asunto)));

    return {
      clave: clave,
      alertKey: alertKey,
      threadId: threadId,
      legacyThreadId: legacyThreadId,
      permthid: permthid,
      lastMsgId: lastMsgId,
      nombre: nombre,
      email: email,
      replyTo: replyTo,
      asunto: asunto,
      cuerpo: cuerpo,
      enlaces: enlaces,
      adjuntos: adjuntos,
      htmlSignals: htmlSignals,
      isFull: true,
      source: 'gmail-print'
    };
  }

  async function fetchGmailFullEmail(rowData) {
    if (IS_OUTLOOK || !rowData) return null;
    const permthid = rowData.permthid || '';
    const legacyId = rowData.legacyThreadId || '';
    if (!permthid && !legacyId) return null;

    const fetchKey = permthid || legacyId;
    if (printFetchInFlight.has(fetchKey)) return printFetchInFlight.get(fetchKey);

    const job = (async function () {
      const ik = getGmailIk();
      const base = location.origin + getGmailBasePath() + '/';
      const urls = [];
      if (permthid) {
        urls.push(base + '?' + (ik ? ('ik=' + encodeURIComponent(ik) + '&') : '') + 'view=pt&search=all&permthid=' + encodeURIComponent(permthid));
      }
      if (legacyId) {
        urls.push(base + '?' + (ik ? ('ik=' + encodeURIComponent(ik) + '&') : '') + 'view=pt&search=all&th=' + encodeURIComponent(legacyId));
      }

      for (let i = 0; i < urls.length; i++) {
        try {
          const ctl = new AbortController();
          const timer = setTimeout(function () { ctl.abort(); }, 10000);
          let res;
          try {
            res = await fetch(urls[i], { method: 'GET', credentials: 'include', signal: ctl.signal });
          } finally {
            clearTimeout(timer);
          }
          if (!res || !res.ok) continue;
          const html = await res.text();
          const parsed = parseGmailPrintHtml(html, rowData);
          if (parsed) return parsed;
        } catch (e) {
          console.debug('[SpyFox] fetchGmailFullEmail intento fallido:', e && e.message);
        }
      }
      return null;
    })();

    printFetchInFlight.set(fetchKey, job);
    try {
      return await job;
    } finally {
      printFetchInFlight.delete(fetchKey);
    }
  }

  // ===== Acciones reales sobre Gmail / Outlook =============================

  /** Simula secuencia real de puntero + mouse (necesaria para Google Closure y Fluent UI) */
  function realClick(node) {
    if (!node) return;
    const r = node.getBoundingClientRect();
    const x = r.left + r.width / 2;
    const y = r.top + r.height / 2;
    const base = { bubbles: true, cancelable: true, view: window, clientX: x, clientY: y, button: 0 };
    try { node.dispatchEvent(new PointerEvent('pointerdown', Object.assign({ buttons: 1, pointerId: 1, isPrimary: true }, base))); } catch (_) {}
    node.dispatchEvent(new MouseEvent('mousedown', Object.assign({ buttons: 1 }, base)));
    try { node.dispatchEvent(new PointerEvent('pointerup', Object.assign({ buttons: 0, pointerId: 1, isPrimary: true }, base))); } catch (_) {}
    node.dispatchEvent(new MouseEvent('mouseup', Object.assign({ buttons: 0 }, base)));
    node.dispatchEvent(new MouseEvent('click', Object.assign({ buttons: 0 }, base)));
  }

  function isActuallyVisible(node) {
    if (!node || !node.isConnected) return false;
    if (node.getAttribute('aria-disabled') === 'true' || node.disabled) return false;
    const r = node.getBoundingClientRect();
    if (r.width < 6 || r.height < 6) return false;
    if (r.bottom <= 0 || r.right <= 0 || r.top >= window.innerHeight || r.left >= window.innerWidth) return false;
    let cur = node;
    while (cur && cur !== document.body && cur !== document.documentElement) {
      if (cur.getAttribute && cur.getAttribute('aria-hidden') === 'true') return false;
      const st = getComputedStyle(cur);
      if (st.display === 'none' || st.visibility === 'hidden' || parseFloat(st.opacity) < 0.08) return false;
      cur = cur.parentElement;
    }
    return true;
  }

  function findAllVisibleButtons(selectors, root) {
    const scope = root || document;
    const found = [];
    const seen = new Set();
    selectors.forEach(function (sel) {
      Array.from(scope.querySelectorAll(sel)).forEach(function (node) {
        const btn = node.closest('[role="button"], button, li') || node;
        if (seen.has(btn)) return;
        if (isActuallyVisible(btn)) {
          seen.add(btn);
          found.push(btn);
        }
      });
    });
    return found;
  }

  function findVisibleButton(selectors, root) {
    const list = findAllVisibleButtons(selectors, root);
    // En Gmail, si hay más de una barra en DOM, la última visible suele ser la vista activa
    return list.length ? list[list.length - 1] : null;
  }

  const DELETE_SELECTORS = IS_OUTLOOK
    ? [
        'button[aria-label="Eliminar"]', 'button[aria-label="Delete"]',
        'button[title="Eliminar"]', 'button[title="Delete"]',
        'button[name="Eliminar"]', 'button[name="Delete"]'
      ]
    : [
        '[gh="mtb"] div[role="button"][act="10"]',
        '[gh="mtb"] div[role="button"][aria-label="Eliminar"]',
        '[gh="mtb"] div[role="button"][data-tooltip="Eliminar"]',
        '[gh="mtb"] div[role="button"][aria-label="Delete"]',
        '[gh="mtb"] div[role="button"][data-tooltip="Delete"]',
        '[gh="mtb"] div.ar9',
        'div[role="button"][act="10"]',
        'div[role="button"][aria-label="Eliminar"]',
        'div[role="button"][data-tooltip="Eliminar"]',
        'div[role="button"][aria-label="Delete"]',
        'div[role="button"][data-tooltip="Delete"]'
      ];

  const SPAM_SELECTORS = IS_OUTLOOK
    ? [
        'button[aria-label*="no deseado" i]', 'button[aria-label*="Junk" i]',
        'button[aria-label*="Suplantación" i]', 'button[aria-label*="Phishing" i]',
        'button[aria-label*="Informar" i]', 'button[aria-label*="Report" i]'
      ]
    : [
        '[gh="mtb"] div[role="button"][act="9"]',
        '[gh="mtb"] div[role="button"][aria-label*="spam" i]',
        '[gh="mtb"] div[role="button"][data-tooltip*="spam" i]',
        '[gh="mtb"] div.asl',
        'div[role="button"][act="9"]',
        'div[role="button"][aria-label*="spam" i]',
        'div[role="button"][data-tooltip*="spam" i]'
      ];

  async function triggerNativeAction(kind, expectedRow) {
    const isDelete = kind === 'delete';
    const selectors = isDelete ? DELETE_SELECTORS : SPAM_SELECTORS;
    cerrarSuperpuesto(false);

    const prevHash = location.hash;
    const prevBodies = findMessageBodies().length;
    const candidates = findAllVisibleButtons(selectors);

    if (!candidates.length) {
      showToast(isDelete
        ? 'No se encontró el botón de Papelera activo en esta vista.'
        : 'No se encontró el botón de Spam activo en esta vista.');
      return false;
    }

    // Probamos del más reciente al primero hasta verificar que la vista/fila realmente se eliminó
    for (let i = candidates.length - 1; i >= 0; i--) {
      realClick(candidates[i]);
      await sleep(320);
      const rowGone = expectedRow && (!expectedRow.isConnected || expectedRow.offsetParent === null);
      const viewChanged = location.hash !== prevHash || (prevBodies > 0 && findMessageBodies().length < prevBodies);
      if (rowGone || viewChanged) {
        showToast(isDelete ? '✓ Correo movido a la Papelera.' : '✓ Correo enviado a Spam / Phishing.');
        return true;
      }
    }

    // Si en selección masiva Gmail quitó las filas seleccionadas, verificamos si la barra volvió a modo normal
    await sleep(250);
    if (!findVisibleButton(selectors)) {
      showToast(isDelete ? '✓ Correo(s) movidos a la Papelera.' : '✓ Correo(s) enviados a Spam.');
      return true;
    }

    showToast(isDelete
      ? 'No se pudo confirmar la eliminación automática. Selecciona el correo y pulsa la Papelera arriba.'
      : 'No se pudo confirmar el envío a Spam. Usa el botón "Informar de spam" arriba.');
    return false;
  }

  function triggerNativeDelete() {
    return triggerNativeAction('delete', null);
  }

  function triggerNativeSpam() {
    return triggerNativeAction('spam', null);
  }

  function uncheckAllInboxRows() {
    const cbs = IS_OUTLOOK
      ? Array.from(document.querySelectorAll('[role="option"][data-convid] [role="checkbox"][aria-checked="true"]'))
      : Array.from(document.querySelectorAll('tr.zA div[role="checkbox"][aria-checked="true"]'));
    cbs.forEach(function (cb) { realClick(cb); });
  }

  async function deleteOrSpamInboxRows(items, kind) {
    const liveItems = items.filter(function (it) {
      return it.rowData && it.rowData.row && it.rowData.row.isConnected;
    });
    if (!liveItems.length) {
      showToast('Esos correos están en otra página de tu bandeja. Ábrelos o navega a su página para eliminarlos.');
      return false;
    }

    // Para un solo correo en Gmail: intentar primero el botón de papelera propio de la fila
    if (kind === 'delete' && liveItems.length === 1 && !IS_OUTLOOK) {
      const row = liveItems[0].rowData.row;
      const rowTrash = row.querySelector('li[data-tooltip="Eliminar"], li[data-tooltip="Delete"], li.bru');
      if (rowTrash) {
        realClick(rowTrash);
        await sleep(350);
        if (!row.isConnected || row.offsetParent === null) {
          showToast('✓ Correo movido a la Papelera.');
          return true;
        }
      }
    }

    // Selección real con realClick en checkboxes y luego botón real de barra superior
    uncheckAllInboxRows();
    await sleep(100);
    let selected = 0;
    liveItems.forEach(function (it) {
      const cb = it.rowData.checkbox || (it.rowData.row && it.rowData.row.querySelector('[role="checkbox"]'));
      if (cb && cb.isConnected) {
        if (cb.getAttribute('aria-checked') !== 'true') realClick(cb);
        selected++;
      }
    });
    if (!selected) {
      showToast('No se encontraron casillas de selección en estas filas.');
      return false;
    }

    // Esperar hasta que aparezca el botón Eliminar/Spam en la barra superior
    const sels = kind === 'delete' ? DELETE_SELECTORS : SPAM_SELECTORS;
    const waitEnd = Date.now() + 1400;
    while (Date.now() < waitEnd && !findVisibleButton(sels)) {
      await sleep(120);
    }
    return triggerNativeAction(kind, liveItems[0].rowData.row);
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
    const emailKey = String(datos.email || '').trim().toLowerCase();
    const seenInfo = (emailKey && knownSenders[emailKey]) ? knownSenders[emailKey] : { count: 0 };
    return ANALYZER.analyzeEmail({
      nombre: datos.nombre,
      email: datos.email,
      replyTo: datos.replyTo,
      asunto: datos.asunto,
      cuerpo: datos.cuerpo,
      enlaces: datos.enlaces,
      adjuntos: datos.adjuntos,
      htmlSignals: datos.htmlSignals || null,
      senderHistory: seenInfo,
      org: activeOrg(),
      blocked: blockedList,
      trusted: trustedList,
      sensitivity: settings.sensitivity,
      scanAttachments: settings.scanAttachments
    });
  }

  function recordKnownSender(email, level) {
    if (!email || level !== 'verde') return;
    const e = String(email).trim().toLowerCase();
    const cur = knownSenders[e] || { count: 0, lastSeen: 0 };
    // Evitar incrementar múltiples veces en segundos para el mismo correo
    if (Date.now() - cur.lastSeen < 15000) return;
    knownSenders[e] = { count: cur.count + 1, lastSeen: Date.now() };
    const keys = Object.keys(knownSenders);
    if (keys.length > 400) {
      keys.sort(function (a, b) { return (knownSenders[a].lastSeen || 0) - (knownSenders[b].lastSeen || 0); });
      keys.slice(0, keys.length - 400).forEach(function (k) { delete knownSenders[k]; });
    }
    const patch = {};
    patch[KEYS.knownSenders] = knownSenders;
    writeStorage(patch);
  }

  function combinedResult(entrada) {
    const withRep = entrada.domainRep
      ? ANALYZER.combinarConReputacion(entrada.reglas, entrada.domainRep)
      : entrada.reglas;
    return ANALYZER.combinarConIA(withRep, entrada.ia);
  }

  function requestDomainRep(entrada) {
    if (!extAlive() || entrada.domainRepChecked) return;
    const dom = ANALYZER.dominioDeEmail(entrada.datos.email);
    if (!dom || DEFAULTS.isFreeProvider(dom)) {
      entrada.domainRepChecked = true;
      return;
    }
    entrada.domainRepChecked = true;
    sendBG({ tipo: 'consultar-dominio', dominio: dom }).then(function (rep) {
      if (rep && rep.ok) {
        entrada.domainRep = rep;
        const finalRes = combinedResult(entrada);
        saveDeepEntry(entrada.datos, entrada.reglas, entrada.ia, rep);
        rememberPersistedVerdict(entrada.datos, entrada.reglas, entrada.ia, rep, finalRes);
        redrawEntry(entrada);
        syncInboxRowForDatos(entrada.datos);
      }
    });
  }

  function reanalyzeEntry(entrada, aviso) {
    entrada.reglas = runHeuristics(entrada.datos);
    if (aviso !== undefined) entrada.aviso = aviso;
    const res = combinedResult(entrada);
    if (res.level === 'rojo') highRiskEmails.add(entrada.datos.email);
    saveDeepEntry(entrada.datos, entrada.reglas, entrada.ia, entrada.domainRep);
    rememberPersistedVerdict(entrada.datos, entrada.reglas, entrada.ia, entrada.domainRep, res);
    redrawEntry(entrada);
    saveToHistory(entrada.datos, res);
    syncInboxRowForDatos(entrada.datos);
  }

  function requestAI(entrada, force) {
    if (!extAlive()) return;
    if (!settings.aiEnabled) {
      entrada.ia = { estado: 'desactivada' };
      const finalOff = combinedResult(entrada);
      saveDeepEntry(entrada.datos, entrada.reglas, entrada.ia, entrada.domainRep);
      rememberPersistedVerdict(entrada.datos, entrada.reglas, entrada.ia, entrada.domainRep, finalOff);
      redrawEntry(entrada);
      syncInboxRowForDatos(entrada.datos);
      return;
    }
    if (!force && !settings.aiAutoAnalyze) {
      entrada.ia = { estado: 'manual' };
      const finalMan = combinedResult(entrada);
      saveDeepEntry(entrada.datos, entrada.reglas, entrada.ia, entrada.domainRep);
      rememberPersistedVerdict(entrada.datos, entrada.reglas, entrada.ia, entrada.domainRep, finalMan);
      redrawEntry(entrada);
      syncInboxRowForDatos(entrada.datos);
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
        htmlSignals: entrada.datos.htmlSignals || null,
        firstTimeSender: !!(entrada.reglas && entrada.reglas.firstTimeSender),
        org: activeOrg()
      },
      reglas: {
        score: entrada.reglas.score,
        level: entrada.reglas.level,
        reasons: entrada.reglas.reasons
      }
    }).then(function (resp) {
      if (settings.extensionEnabled === false) return;
      entrada.ia = resp || { estado: 'error', error: 'Sin respuesta de IA.' };
      if (resp && resp.domainRep && resp.domainRep.ok) {
        entrada.domainRep = resp.domainRep;
        entrada.domainRepChecked = true;
      }
      const finalRes = combinedResult(entrada);
      saveDeepEntry(entrada.datos, entrada.reglas, entrada.ia, entrada.domainRep);
      rememberPersistedVerdict(entrada.datos, entrada.reglas, entrada.ia, entrada.domainRep, finalRes);
      if (finalRes.level === 'rojo') highRiskEmails.add(entrada.datos.email);
      redrawEntry(entrada);
      if (entrada.ia.estado === 'listo') {
        saveToHistory(entrada.datos, finalRes);
        recordKnownSender(entrada.datos.email, finalRes.level);
      }
      syncInboxRowForDatos(entrada.datos);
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
      if (overlay && overlay.chip === chip) cerrarSuperpuesto(true);
      else abrirSuperpuesto(chip, entrada, false);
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

  function buildHeader(node, res) {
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
    if (res.ia && res.ia.estado === 'listo' && res.ia.categoria &&
        (res.level !== 'verde' || res.ia.veredicto === 'seguro')) {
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

    const closeX = el('button', 'spyfox-close-x', '×');
    closeX.type = 'button';
    closeX.setAttribute('aria-label', 'Cerrar panel SpyFox');
    closeX.addEventListener('click', function () { cerrarSuperpuesto(true); });
    cab.appendChild(closeX);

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
    const vCls = ia.veredicto === 'phishing' ? 'is-danger' : ia.veredicto === 'sospechoso' ? 'is-warn' : 'is-safe';
    card.classList.add(vCls);
    const vTxt = ia.veredicto === 'phishing' ? 'Phishing' : ia.veredicto === 'sospechoso' ? 'Sospechoso' : 'Seguro';
    head.appendChild(el('span', 'spyfox-ia-chip ' + vCls, vTxt + ' · ' + ia.confianza + '%'));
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
    // 1. Alerta puntual de Reply-To distinto (dato oculto en Gmail/Outlook que sí requiere atención)
    if (entrada.datos.replyTo && ANALYZER.dominioDeEmail(entrada.datos.replyTo) !== res.dominio) {
      body.appendChild(el('div', 'spyfox-replyto-alert', '⚠ Si respondes, el correo irá a: ' + entrada.datos.replyTo));
    }

    // 2. Análisis conductual IA NVIDIA NIM (protagonista del resumen; la validación técnica de dominio/SPF/DMARC/RDAP sigue corriendo internamente)
    body.appendChild(buildIACard(entrada));

    // 3. Desglose Explicable XAI por Pilares (solo cuando existe riesgo real: precaución o peligro)
    const xp = res.xaiPillars;
    const xaiSum = xp ? (xp.identidad + xp.enlacesHtml + xp.psicologia + xp.ia) : 0;
    if (res.level !== 'verde' && xaiSum > 0) {
      const xaiBox = el('div', 'spyfox-xai-card');
      xaiBox.appendChild(el('div', 'spyfox-sec-title', 'Desglose explicable del riesgo (XAI)'));
      const bar = el('div', 'spyfox-xai-bar');
      const segs = [
        { k: 'identidad', lbl: 'Identidad', cls: 'p-id', v: xp.identidad },
        { k: 'enlacesHtml', lbl: 'Enlaces/HTML', cls: 'p-url', v: xp.enlacesHtml },
        { k: 'psicologia', lbl: 'Psicología/BEC', cls: 'p-psy', v: xp.psicologia },
        { k: 'ia', lbl: 'IA NVIDIA', cls: 'p-ai', v: xp.ia }
      ].filter(function (s) { return s.v > 0; });
      const legend = el('div', 'spyfox-xai-legend');
      segs.forEach(function (s) {
        const pct = Math.max(8, Math.round((s.v / xaiSum) * 100));
        const fill = el('i', s.cls);
        fill.style.width = pct + '%';
        bar.appendChild(fill);
        const item = el('span', 'spyfox-xai-leg');
        item.appendChild(el('b', s.cls));
        item.appendChild(document.createTextNode(s.lbl + ' ' + Math.round((s.v / xaiSum) * 100) + '%'));
        legend.appendChild(item);
      });
      xaiBox.appendChild(bar);
      xaiBox.appendChild(legend);
      body.appendChild(xaiBox);
    }

    // 4. Señales detectadas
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
        : '✓ No encontramos señales de suplantación, cuenta comprometida, enlaces falsos ni adjuntos peligrosos.'));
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

    // Píxeles rastreadores de apertura (Privacidad)
    const trk = res.trackers || [];
    const trkSec = el('div');
    trkSec.appendChild(el('div', 'spyfox-sec-title', 'Rastreadores de apertura (' + trk.length + ')'));
    if (!trk.length) {
      trkSec.appendChild(el('div', 'spyfox-empty', 'No se detectaron píxeles rastreadores de apertura en este correo.'));
    } else {
      const wrap = el('div', 'spyfox-item-list');
      trk.forEach(function (host) {
        const card = el('div', 'spyfox-link-card st-warn');
        const top = el('div', 'spyfox-link-top');
        top.appendChild(el('span', 'spyfox-link-host', host));
        top.appendChild(el('span', 'spyfox-proto spyfox-proto-warn', 'Rastreador 1×1'));
        card.appendChild(top);
        card.appendChild(el('div', 'spyfox-sender-meta', 'Imagen invisible que notifica al remitente cuándo y dónde abriste este correo.'));
        wrap.appendChild(card);
      });
      trkSec.appendChild(wrap);
    }
    body.appendChild(trkSec);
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
        htmlSignals: entrada.datos.htmlSignals || null,
        firstTimeSender: !!(entrada.reglas && entrada.reglas.firstTimeSender),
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
    delBtn.addEventListener('click', function () {
      if (!entrada.isOpenEmail && entrada.rowData) {
        cerrarSuperpuesto(false);
        deleteOrSpamInboxRows([{ rowData: entrada.rowData }], 'delete');
      } else {
        triggerNativeDelete(entrada);
      }
    });
    row.appendChild(delBtn);

    const spamBtn = el('button', 'spyfox-btn spyfox-btn-danger-soft', 'Spam');
    spamBtn.type = 'button';
    spamBtn.title = 'Marcar como Spam / Phishing en el correo';
    spamBtn.addEventListener('click', function () {
      if (!entrada.isOpenEmail && entrada.rowData) {
        cerrarSuperpuesto(false);
        deleteOrSpamInboxRows([{ rowData: entrada.rowData }], 'spam');
      } else {
        triggerNativeSpam(entrada);
      }
    });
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

    buildHeader(node, res);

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

  // ===== Posicionamiento y ciclo de vida del panel =========================

  function abrirSuperpuesto(chip, entrada, auto) {
    cerrarSuperpuesto(false);
    cerrarModal(false);
    const node = createPanel(entrada);
    document.body.appendChild(node);
    overlay = { tipo: 'panel', clave: entrada.datos.clave, chip: chip, nodo: node };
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
    const fresh = createPanel(entrada);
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
    if (!settings.autoAlertHighRisk || !entrada || !entrada.isOpenEmail) return;
    const clave = entrada.datos.clave;
    const aKey = entrada.datos.alertKey || clave;
    if (alertSeen.has(aKey) || alertSeen.has(clave) || overlay || linkModal) return;
    if (combinedResult(entrada).level !== 'rojo') return;
    const chip = document.querySelector('.spyfox-chip[data-spyfox-clave="' + CSS.escape(clave) + '"]');
    if (!chip || !chip.getClientRects().length) return;
    markAlertSeen(aKey);
    entrada.activeTab = 'resumen';
    abrirSuperpuesto(chip, entrada, true);
  }

  // ===== Escudo anti-clics en enlaces peligrosos ===========================

  function shouldInterceptLink(ev) {
    if (settings.extensionEnabled === false) return null;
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
    row.appendChild(back);

    // Principio "Penny Gap" / Fricción activa (literatura CHI Usable Security: Egelman, Cranor & Hong)
    // En riesgo alto, ocultamos el bypass detrás de confirmación explícita para evitar clics por hábito.
    if (info.level === 'rojo') {
      const advToggle = el('button', 'spyfox-btn', 'Opciones avanzadas ▾');
      advToggle.type = 'button';
      row.appendChild(advToggle);
      foot.appendChild(row);

      const advBox = el('div', 'spyfox-adv-box');
      advBox.hidden = true;
      const chkLbl = el('label', 'spyfox-adv-check');
      const chk = document.createElement('input');
      chk.type = 'checkbox';
      chkLbl.appendChild(chk);
      chkLbl.appendChild(el('span', '', 'Entiendo que el destino real es "' + info.host + '" y podría robar mis contraseñas o datos.'));
      advBox.appendChild(chkLbl);

      const go = el('button', 'spyfox-btn spyfox-btn-danger-soft', 'Abrir enlace bajo mi riesgo');
      go.type = 'button';
      go.disabled = true;
      chk.addEventListener('change', function () { go.disabled = !chk.checked; });
      go.addEventListener('click', function () {
        cerrarModal(false);
        window.open(info.enlace.href, '_blank', 'noopener,noreferrer');
      });
      advBox.appendChild(go);
      foot.appendChild(advBox);

      advToggle.addEventListener('click', function () {
        advBox.hidden = !advBox.hidden;
        advToggle.textContent = advBox.hidden ? 'Opciones avanzadas ▾' : 'Ocultar avanzadas ▴';
      });
    } else {
      const go = el('button', 'spyfox-btn', 'Abrir enlace de todos modos');
      go.type = 'button';
      go.addEventListener('click', function () {
        cerrarModal(false);
        window.open(info.enlace.href, '_blank', 'noopener,noreferrer');
      });
      row.appendChild(go);
      foot.appendChild(row);
    }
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

  // ===== Motor unificado de bandeja y escáner silencioso (Gmail + Outlook) =====

  const inboxCache = new Map(); // rowId -> { rowData, datos, reglas, domainRep, ia, final, isFull, aiAttempted }
  const analyzingRows = new Set(); // rowId actualmente en análisis
  const queuedRowMap = new Map();  // rowId -> { rowData, priority, addedAt }
  const visibleRowIds = new Set(); // rowId visibles en viewport (prioridad máxima)
  let activeAutoJobs = 0;
  let inboxScanning = false;
  let cancelInboxScan = false;
  let lastInboxReport = null;

  function normalizeSubject(s) {
    return String(s || '')
      .replace(/^\s*(?:(?:re|fwd|fw|rv|enc)\s*:\s*)+/i, '')
      .replace(/\s+/g, ' ')
      .trim()
      .toLowerCase()
      .slice(0, 70);
  }

  function rowSig(email, asunto) {
    return String(email || '').trim().toLowerCase() + '|' + normalizeSubject(asunto);
  }

  function canonicalThreadKeys(obj) {
    if (!obj) return [];
    const set = new Set();
    ['legacyThreadId', 'permthid', 'threadId'].forEach(function (k) {
      const v = String(obj[k] || '').trim().replace(/^#/, '');
      if (v) set.add(v);
    });
    return Array.from(set);
  }

  function isMsgFresh(cached, target) {
    if (!cached || !target) return true;
    const cMsg = String(cached.lastMsgId || '').trim();
    const tMsg = String(target.lastMsgId || '').trim();
    if (cMsg && tMsg && cMsg !== tMsg) return false;
    return true;
  }

  function saveDeepEntry(datos, reglas, ia, domainRep) {
    if (!datos) return;
    const rec = {
      datos: datos,
      reglas: reglas,
      ia: ia || null,
      domainRep: domainRep || null,
      threadId: datos.threadId || datos.legacyThreadId || datos.permthid || '',
      legacyThreadId: datos.legacyThreadId || '',
      permthid: datos.permthid || '',
      lastMsgId: datos.lastMsgId || '',
      isFull: !!datos.isFull,
      sensitivity: settings.sensitivity,
      org: activeOrg(),
      ts: Date.now()
    };
    const sig = rowSig(datos.email, datos.asunto);
    if (datos.email && sig !== '|') deepBySig.set(sig, rec);
    canonicalThreadKeys(datos).forEach(function (k) { deepByThread.set(k, rec); });
  }

  function schedulePersistVerdicts() {
    clearTimeout(persistVerdictsTimer);
    persistVerdictsTimer = setTimeout(function () {
      enqueue(async function () {
        // Deduplicar por primaryKey y conservar los MAX_VERDICTS más recientes
        const byPrimary = new Map();
        persistedVerdicts.forEach(function (v) {
          if (!v || v.v !== VERDICT_SCHEMA_VERSION || !v.key) return;
          const prev = byPrimary.get(v.key);
          if (!prev || (v.ts || 0) >= (prev.ts || 0)) byPrimary.set(v.key, v);
        });
        const sorted = Array.from(byPrimary.values())
          .sort(function (a, b) { return (b.ts || 0) - (a.ts || 0); })
          .slice(0, MAX_VERDICTS);
        const patch = {};
        patch[KEYS.verdicts] = sorted;
        await writeStorage(patch);
      });
    }, 900);
  }

  function rememberPersistedVerdict(datos, reglas, ia, domainRep, finalRes) {
    if (!datos || !reglas || !datos.email) return;
    const res = finalRes || combinedResult({ datos: datos, reglas: reglas, domainRep: domainRep, ia: ia });
    const sig = rowSig(datos.email, datos.asunto);
    const tKeys = canonicalThreadKeys(datos);
    const primaryKey = tKeys[0] || sig;
    if (!primaryKey || primaryKey === '|') return;

    const record = {
      v: VERDICT_SCHEMA_VERSION,
      key: primaryKey,
      threadId: datos.threadId || '',
      legacyThreadId: datos.legacyThreadId || '',
      permthid: datos.permthid || '',
      lastMsgId: datos.lastMsgId || '',
      sig: sig,
      email: String(datos.email).trim().toLowerCase(),
      nombre: String(datos.nombre || '').trim(),
      asunto: String(datos.asunto || '').trim(),
      replyTo: String(datos.replyTo || '').trim(),
      cuerpoPreview: String(datos.cuerpo || '').slice(0, 600),
      enlaces: (datos.enlaces || []).slice(0, 10).map(function (e) {
        return { texto: String((e && e.texto) || '').slice(0, 80), href: String((e && e.href) || '').slice(0, 300) };
      }),
      adjuntos: (datos.adjuntos || []).slice(0, 8),
      htmlSignals: datos.htmlSignals || null,
      reglas: reglas,
      domainRep: domainRep && domainRep.ok ? domainRep : null,
      ia: ia && ia.estado === 'listo' ? ia : null,
      finalScore: res.score,
      finalLevel: res.level,
      sensitivity: settings.sensitivity,
      org: activeOrg(),
      isFull: !!datos.isFull,
      ts: Date.now()
    };

    persistedVerdicts.set(primaryKey, record);
    tKeys.forEach(function (k) { persistedVerdicts.set(k, record); });
    if (sig && sig !== '|') persistedVerdicts.set(sig, record);
    schedulePersistVerdicts();
  }

  function findDeepForRow(rowData) {
    if (!rowData) return null;
    const tKeys = canonicalThreadKeys(rowData);
    for (let i = 0; i < tKeys.length; i++) {
      const hit = deepByThread.get(tKeys[i]);
      if (hit && isMsgFresh(hit, rowData)) return hit;
    }
    const primary = deepBySig.get(rowSig(rowData.email, rowData.asunto));
    if (primary && isMsgFresh(primary, rowData)) return primary;
    const emails = Array.isArray(rowData.senderEmails) ? rowData.senderEmails : [];
    for (let i = 0; i < emails.length; i++) {
      const hit = deepBySig.get(rowSig(emails[i], rowData.asunto));
      if (hit && isMsgFresh(hit, rowData)) return hit;
    }
    return null;
  }

  function findPersistedForRow(rowData) {
    if (!rowData) return null;
    const curOrg = activeOrg();
    function valid(p) {
      if (!p || p.v !== VERDICT_SCHEMA_VERSION || !p.isFull || !p.reglas) return false;
      if (p.sensitivity !== settings.sensitivity || (p.org || '') !== curOrg) return false;
      if (!isMsgFresh(p, rowData)) return false;
      if (settings.aiEnabled && settings.aiAutoAnalyze && !p.reglas.trusted && !p.reglas.blocked && !(p.ia && p.ia.estado === 'listo')) {
        return false;
      }
      return true;
    }
    const tKeys = canonicalThreadKeys(rowData);
    for (let i = 0; i < tKeys.length; i++) {
      const hit = persistedVerdicts.get(tKeys[i]);
      if (valid(hit)) return hit;
    }
    const primary = persistedVerdicts.get(rowSig(rowData.email, rowData.asunto));
    if (valid(primary)) return primary;
    const emails = Array.isArray(rowData.senderEmails) ? rowData.senderEmails : [];
    for (let i = 0; i < emails.length; i++) {
      const hit = persistedVerdicts.get(rowSig(emails[i], rowData.asunto));
      if (valid(hit)) return hit;
    }
    return null;
  }

  function hydrateEntryFromPersisted(rowData, p) {
    const datos = {
      clave: (p.lastMsgId || p.threadId || p.key) + '_p',
      alertKey: p.lastMsgId || p.threadId || p.key,
      threadId: p.threadId || (rowData && rowData.threadId) || '',
      legacyThreadId: p.legacyThreadId || (rowData && rowData.legacyThreadId) || '',
      permthid: p.permthid || (rowData && rowData.permthid) || '',
      lastMsgId: p.lastMsgId || (rowData && rowData.lastMsgId) || '',
      nombre: p.nombre || (rowData && rowData.nombre) || '',
      email: p.email || (rowData && rowData.email) || '',
      replyTo: p.replyTo || '',
      asunto: p.asunto || (rowData && rowData.asunto) || '',
      cuerpo: p.cuerpoPreview || (rowData && rowData.cuerpo) || '',
      enlaces: p.enlaces || [],
      adjuntos: p.adjuntos || [],
      htmlSignals: p.htmlSignals || null,
      isFull: true
    };
    // Re-evaluar listas blanca/negra actuales sin volver a llamar a la IA
    const blockedNow = isEmailBlocked(datos.email);
    const trustedNow = ANALYZER.analyzeEmail({
      email: datos.email,
      trusted: trustedList,
      blocked: blockedList
    }).trusted;
    const reglas = (blockedNow !== !!p.reglas.blocked || trustedNow !== !!p.reglas.trusted)
      ? runHeuristics(datos)
      : p.reglas;
    const domainRep = p.domainRep || null;
    const ia = p.ia || null;
    const final = combinedResult({ datos: datos, reglas: reglas, domainRep: domainRep, ia: ia });
    saveDeepEntry(datos, reglas, ia, domainRep);
    return {
      rowData: rowData,
      datos: datos,
      reglas: reglas,
      domainRep: domainRep,
      ia: ia,
      final: final,
      isFull: true,
      aiAttempted: true
    };
  }

  function isEntryComplete(entry) {
    if (!entry || !entry.final) return false;
    if (entry.final.blocked || entry.final.trusted) return true;
    if (!entry.isFull && !IS_OUTLOOK) return false;
    if (!settings.aiEnabled || !settings.aiAutoAnalyze) return true;
    if (entry.ia && entry.ia.estado === 'listo') return true;
    return !!entry.aiAttempted;
  }

  function resolveRowEntry(rowData, existing) {
    // 1. Caché unificada en RAM (mismo resultado que al abrir el correo)
    const cachedDeep = findDeepForRow(rowData);
    if (cachedDeep && (cachedDeep.isFull || IS_OUTLOOK)) {
      const blockedNow = isEmailBlocked(cachedDeep.datos.email);
      const reglas = (cachedDeep.sensitivity === settings.sensitivity &&
        (cachedDeep.org || '') === activeOrg() &&
        blockedNow === !!cachedDeep.reglas.blocked)
        ? cachedDeep.reglas
        : runHeuristics(cachedDeep.datos);
      const final = combinedResult({ datos: cachedDeep.datos, reglas: reglas, domainRep: cachedDeep.domainRep, ia: cachedDeep.ia });
      return {
        rowData: rowData,
        datos: cachedDeep.datos,
        reglas: reglas,
        domainRep: cachedDeep.domainRep,
        ia: cachedDeep.ia,
        final: final,
        isFull: !!cachedDeep.isFull,
        aiAttempted: !!(cachedDeep.ia && cachedDeep.ia.estado && cachedDeep.ia.estado !== 'pendiente')
      };
    }

    // 2. Caché persistente completa v3 (sobrevive recargas, búsquedas y cambio de página)
    const persisted = findPersistedForRow(rowData);
    if (persisted) {
      return hydrateEntryFromPersisted(rowData, persisted);
    }

    // 3. Remitente en lista negra o lista blanca: resolución inmediata sin red
    const quickBlocked = isEmailBlocked(rowData.email);
    const quickReglas = runHeuristics(rowData);
    if (quickBlocked || quickReglas.blocked || quickReglas.trusted) {
      return {
        rowData: rowData,
        datos: Object.assign({ clave: rowData.id, alertKey: rowData.id, enlaces: [], isFull: true }, rowData),
        reglas: quickReglas,
        domainRep: null,
        ia: null,
        final: quickReglas,
        isFull: true,
        aiAttempted: true
      };
    }

    // 4. Todavía no analizado a fondo: NO fingimos veredicto parcial ni verde falso
    if (existing && existing.isFull) {
      existing.rowData = rowData;
      return existing;
    }
    return {
      rowData: rowData,
      datos: null,
      reglas: quickReglas,
      domainRep: null,
      ia: null,
      final: null,
      isFull: false,
      aiAttempted: false
    };
  }

  function findLiveRowMatching(datos) {
    if (!datos) return null;
    const rows = extractInboxRows();
    const targetKeys = new Set(canonicalThreadKeys(datos));
    const targetSig = rowSig(datos.email, datos.asunto);
    for (let i = 0; i < rows.length; i++) {
      const r = rows[i];
      const rKeys = canonicalThreadKeys(r);
      if (rKeys.some(function (k) { return targetKeys.has(k); })) return r;
    }
    for (let i = 0; i < rows.length; i++) {
      const r = rows[i];
      if (rowSig(r.email, r.asunto) === targetSig) return r;
    }
    return null;
  }

  function syncInboxRowForDatos(datos) {
    if (!datos) return;
    const live = findLiveRowMatching(datos);
    if (!live) return;
    const entry = resolveRowEntry(live, inboxCache.get(live.id));
    inboxCache.set(live.id, entry);
    if (settings.inboxHighlight) paintRowTag(live, entry);
    updateInboxFab(extractInboxRows());
  }

  function syncOpenEmailFromUnified(datos, reglas, ia, domainRep) {
    const tKeys = new Set(canonicalThreadKeys(datos));
    const sig = rowSig(datos.email, datos.asunto);
    cache.forEach(function (entrada) {
      if (!entrada || !entrada.isOpenEmail || !entrada.datos) return;
      const eKeys = canonicalThreadKeys(entrada.datos);
      const match = eKeys.some(function (k) { return tKeys.has(k); }) ||
        rowSig(entrada.datos.email, entrada.datos.asunto) === sig;
      if (!match) return;
      if (domainRep && domainRep.ok && !entrada.domainRep) {
        entrada.domainRep = domainRep;
        entrada.domainRepChecked = true;
      }
      if (ia && ia.estado === 'listo' && (!entrada.ia || entrada.ia.estado !== 'listo')) {
        entrada.ia = ia;
        redrawEntry(entrada);
      }
    });
  }

  /**
   * MOTOR UNIFICADO ÚNICO: ejecuta exactamente el mismo análisis (cuerpo completo + enlaces +
   * cabeceras BCC/Reply-To + señales HTML + Heurísticas + RDAP/DNS + NVIDIA NIM)
   * tanto desde la bandeja como al abrir un correo.
   */
  async function analyzeRowUnified(rowData, opts) {
    opts = opts || {};
    const useAI = opts.useAI !== false && settings.aiEnabled && (opts.forceAI || settings.aiAutoAnalyze);

    if (!opts.force) {
      const current = resolveRowEntry(rowData, inboxCache.get(rowData.id));
      if (isEntryComplete(current)) {
        inboxCache.set(rowData.id, current);
        return current;
      }
    }

    analyzingRows.add(rowData.id);
    if (settings.inboxHighlight && rowData.row && rowData.row.isConnected) {
      paintRowTag(rowData, inboxCache.get(rowData.id));
    }

    try {
      // 1. Obtener contenido completo silenciosamente (en Gmail: view=pt solo lectura, sin marcar leído)
      let fullDatos = null;
      if (!IS_OUTLOOK) {
        fullDatos = await fetchGmailFullEmail(rowData);
      }
      if (!fullDatos) {
        fullDatos = {
          clave: rowData.id,
          alertKey: rowData.threadId || rowData.id,
          threadId: rowData.threadId || '',
          legacyThreadId: rowData.legacyThreadId || '',
          permthid: rowData.permthid || '',
          lastMsgId: rowData.lastMsgId || '',
          nombre: rowData.nombre || '',
          email: rowData.email || '',
          replyTo: '',
          asunto: rowData.asunto || '',
          cuerpo: rowData.cuerpo || '',
          enlaces: [],
          adjuntos: rowData.adjuntos || [],
          htmlSignals: null,
          isFull: IS_OUTLOOK
        };
      }

      // 2. Heurísticas completas
      const reglas = runHeuristics(fullDatos);
      let domainRep = null;
      let ia = null;

      // 3. Reputación de dominio (RDAP+SPF+DMARC) + NVIDIA NIM (el MISMO analizar-ia de adentro)
      if (!reglas.trusted && !reglas.blocked) {
        if (useAI) {
          const resp = await sendBG({
            tipo: 'analizar-ia',
            forzar: !!opts.force,
            datos: {
              nombre: fullDatos.nombre,
              email: fullDatos.email,
              replyTo: fullDatos.replyTo,
              asunto: fullDatos.asunto,
              cuerpo: fullDatos.cuerpo,
              enlaces: fullDatos.enlaces,
              adjuntos: fullDatos.adjuntos,
              htmlSignals: fullDatos.htmlSignals || null,
              firstTimeSender: !!reglas.firstTimeSender,
              org: activeOrg()
            },
            reglas: {
              score: reglas.score,
              level: reglas.level,
              reasons: reglas.reasons
            }
          });
          ia = resp || { estado: 'error', error: 'Sin respuesta de IA.' };
          if (resp && resp.domainRep && resp.domainRep.ok) {
            domainRep = resp.domainRep;
          }
        } else {
          ia = !settings.aiEnabled ? { estado: 'desactivada' } : { estado: 'manual' };
        }

        if (!domainRep) {
          const dom = ANALYZER.dominioDeEmail(fullDatos.email);
          if (dom && !DEFAULTS.isFreeProvider(dom)) {
            const rep = await sendBG({ tipo: 'consultar-dominio', dominio: dom });
            if (rep && rep.ok) domainRep = rep;
          }
        }
      }

      const final = combinedResult({ datos: fullDatos, reglas: reglas, domainRep: domainRep, ia: ia });
      const entry = {
        rowData: rowData,
        datos: fullDatos,
        reglas: reglas,
        domainRep: domainRep,
        ia: ia,
        final: final,
        isFull: !!fullDatos.isFull,
        aiAttempted: true
      };

      saveDeepEntry(fullDatos, reglas, ia, domainRep);
      if (fullDatos.isFull || reglas.blocked || reglas.trusted) {
        rememberPersistedVerdict(fullDatos, reglas, ia, domainRep, final);
      }
      if (final.level === 'rojo') highRiskEmails.add(fullDatos.email);
      if (ia && ia.estado === 'listo') recordKnownSender(fullDatos.email, final.level);
      if (!opts.skipHistory) saveToHistory(fullDatos, final);

      inboxCache.set(rowData.id, entry);
      syncOpenEmailFromUnified(fullDatos, reglas, ia, domainRep);
      return entry;
    } finally {
      analyzingRows.delete(rowData.id);
      if (settings.extensionEnabled === false) return;
      const live = (rowData.row && rowData.row.isConnected) ? rowData : findLiveRowMatching(rowData);
      const latest = inboxCache.get(rowData.id);
      if (live && settings.inboxHighlight) {
        paintRowTag(live, latest);
      }
      if (!opts.skipFabUpdate) updateInboxFab(extractInboxRows());
    }
  }

  function isNearViewport(node) {
    if (!node || !node.isConnected) return false;
    const r = node.getBoundingClientRect();
    return r.height > 0 && r.bottom >= -120 && r.top <= (window.innerHeight + 260);
  }

  function ensureRowObserver() {
    if (rowObserver || typeof IntersectionObserver !== 'function') return;
    rowObserver = new IntersectionObserver(function (entries) {
      let changed = false;
      entries.forEach(function (e) {
        const id = e.target && e.target.dataset ? e.target.dataset.spyfoxRowId : '';
        if (!id) return;
        if (e.isIntersecting) {
          visibleRowIds.add(id);
          const q = queuedRowMap.get(id);
          if (q) { q.priority = 2; }
          changed = true;
        } else {
          visibleRowIds.delete(id);
        }
      });
      if (changed && !inboxScanning) {
        tagInboxRows();
      }
    }, { rootMargin: '220px 0px', threshold: 0.01 });
  }

  function enqueueAutoRow(rowData, priority) {
    if (!rowData || !rowData.id || !settings.autoScanInbox) return;
    if (analyzingRows.has(rowData.id)) return;
    const existing = queuedRowMap.get(rowData.id);
    if (existing) {
      existing.rowData = rowData;
      if ((priority || 1) > existing.priority) existing.priority = priority || 1;
    } else {
      queuedRowMap.set(rowData.id, {
        rowData: rowData,
        priority: priority || 1,
        addedAt: Date.now()
      });
    }
    pumpAutoQueue();
  }

  function pumpAutoQueue() {
    if (!extAlive() || inboxScanning || settings.extensionEnabled === false) return;
    // Si hay un correo abierto, damos 100% de prioridad al correo abierto
    if (!IS_OUTLOOK && findMessageBodies().length > 0) return;

    // Limpiar filas desconectadas (de páginas anteriores tras pulsar Siguiente)
    queuedRowMap.forEach(function (item, key) {
      if (!item.rowData || !item.rowData.row || !item.rowData.row.isConnected) {
        queuedRowMap.delete(key);
      }
    });

    while (activeAutoJobs < AUTO_CONCURRENCY && queuedRowMap.size > 0) {
      // Elegir la fila con mayor prioridad (visible primero, luego en orden superior de pantalla)
      let bestKey = null;
      let bestItem = null;
      queuedRowMap.forEach(function (item, key) {
        if (analyzingRows.has(key)) return;
        if (!bestItem || item.priority > bestItem.priority) {
          bestKey = key;
          bestItem = item;
        }
      });
      if (!bestKey || !bestItem) break;
      queuedRowMap.delete(bestKey);

      const rowData = bestItem.rowData;
      if (!rowData.row || !rowData.row.isConnected) continue;
      const cur = resolveRowEntry(rowData, inboxCache.get(rowData.id));
      if (isEntryComplete(cur)) {
        inboxCache.set(rowData.id, cur);
        if (settings.inboxHighlight) paintRowTag(rowData, cur);
        continue;
      }

      activeAutoJobs++;
      analyzeRowUnified(rowData, { useAI: true })
        .catch(function (e) { console.debug('[SpyFox] Error en análisis automático:', e); })
        .finally(function () {
          activeAutoJobs = Math.max(0, activeAutoJobs - 1);
          pumpAutoQueue();
        });
    }
  }

  function openPanelForInboxRow(tag, rowData, entry) {
    if (!entry || !entry.datos || !entry.reglas) return;
    const key = entry.datos.clave || rowData.id;
    let panelEntry = cache.get(key);
    if (!panelEntry) {
      panelEntry = {
        datos: entry.datos,
        reglas: entry.reglas,
        domainRep: entry.domainRep || null,
        domainRepChecked: !!(entry.domainRep || entry.aiAttempted),
        ia: entry.ia || null,
        chat: [],
        activeTab: 'resumen',
        isOpenEmail: false,
        rowData: rowData
      };
      cache.set(key, panelEntry);
    } else {
      panelEntry.datos = entry.datos;
      panelEntry.reglas = entry.reglas;
      panelEntry.domainRep = entry.domainRep || panelEntry.domainRep;
      panelEntry.ia = entry.ia || panelEntry.ia;
      panelEntry.rowData = rowData;
    }
    if (overlay && overlay.chip === tag) {
      cerrarSuperpuesto(true);
    } else {
      abrirSuperpuesto(tag, panelEntry, false);
    }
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
    // Seguridad: NUNCA usar paginación si hay un correo abierto (en Gmail "Más antiguos" dentro de un correo pasa al siguiente email!)
    if (!IS_OUTLOOK && findMessageBodies().length > 0) return null;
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
    return findVisibleButton(sels);
  }

  function pageSignature(rows) {
    return rows.slice(0, 3).map(function (r) { return r.email + '|' + r.asunto; }).join(';;');
  }

  async function waitForRowsChange(prevSig, timeoutMs) {
    const end = Date.now() + (timeoutMs || 5000);
    while (Date.now() < end) {
      await sleep(200);
      const now = extractInboxRows();
      if (now.length && pageSignature(now) !== prevSig) return now;
    }
    return extractInboxRows();
  }

  function locateRowInInbox(rowData) {
    cerrarModal(false);
    closeScanMenu();
    let targetRow = rowData && rowData.row && rowData.row.isConnected ? rowData.row : null;
    if (!targetRow && rowData) {
      const live = extractInboxRows().find(function (r) {
        return rowSig(r.email, r.asunto) === rowSig(rowData.email, rowData.asunto);
      });
      if (live) targetRow = live.row;
    }
    if (!targetRow) {
      showToast('Este correo no está en la página actual de tu bandeja.');
      return;
    }
    targetRow.scrollIntoView({ behavior: 'smooth', block: 'center' });
    targetRow.classList.add('spyfox-row-locate');
    setTimeout(function () { targetRow.classList.remove('spyfox-row-locate'); }, 3200);
  }

  function buildCurrentInboxReport() {
    const rows = extractInboxRows();
    const items = rows.map(function (rowData) {
      const existing = inboxCache.get(rowData.id);
      const entry = resolveRowEntry(rowData, existing);
      inboxCache.set(rowData.id, entry);
      return entry;
    }).filter(function (it) { return !!(it && it.final); });
    let rojo = 0, amarillo = 0, verde = 0;
    items.forEach(function (it) {
      if (it.final.level === 'rojo' || it.final.blocked) rojo++;
      else if (it.final.level === 'amarillo') amarillo++;
      else verde++;
    });
    return { total: items.length, pagesScanned: 1, deep: !IS_OUTLOOK, rojo: rojo, amarillo: amarillo, verde: verde, motor: '', ms: 0, aiError: '', items: items };
  }

  function openScanMenu(rowsCount) {
    const existing = document.getElementById('spyfox-scan-menu');
    if (existing) { existing.remove(); return; }

    const menu = el('div', 'spyfox-root spyfox-scan-menu');
    menu.id = 'spyfox-scan-menu';
    menu.dataset.spyfoxTheme = resolveTheme();

    const head = el('div', 'spyfox-hud-top');
    head.appendChild(el('strong', '', 'Escáner profundo de bandeja'));
    const xBtn = el('button', 'spyfox-btn spyfox-btn-xs', '×');
    xBtn.type = 'button';
    xBtn.addEventListener('click', closeScanMenu);
    head.appendChild(xBtn);
    menu.appendChild(head);

    const liveRep = buildCurrentInboxReport();
    const threatsNow = liveRep.items.filter(function (it) { return it.final && (it.final.level === 'rojo' || it.final.blocked); });
    if (threatsNow.length) {
      const alertBox = el('div', 'spyfox-threat-preview');
      alertBox.appendChild(el('strong', '', '⚠ ' + threatsNow.length + (threatsNow.length === 1 ? ' amenaza detectada aquí:' : ' amenazas detectadas aquí:')));
      threatsNow.slice(0, 2).forEach(function (t) {
        alertBox.appendChild(el('p', '', (t.rowData.asunto || '(sin asunto)') + ' — ' + t.rowData.email));
      });
      const verBtn = el('button', 'spyfox-btn spyfox-btn-danger spyfox-btn-xs', 'Ver y gestionar amenaza' + (threatsNow.length > 1 ? 's' : ''));
      verBtn.type = 'button';
      verBtn.addEventListener('click', function () {
        closeScanMenu();
        openInboxReportModal(liveRep);
      });
      alertBox.appendChild(verBtn);
      menu.appendChild(alertBox);
    }

    const lblScope = el('div', 'spyfox-sec-title', 'Alcance del análisis completo');
    const selScope = el('select');
    selScope.appendChild(new Option('Primeros 25 correos (cuerpo + enlaces + IA)', 'limit:25'));
    selScope.appendChild(new Option('Toda esta página (' + rowsCount + ' correos)', 'pages:1'));
    if (!IS_OUTLOOK) {
      selScope.appendChild(new Option('2 páginas completas (hasta ~' + (rowsCount * 2) + ' correos)', 'pages:2'));
      selScope.appendChild(new Option('3 páginas completas (hasta ~' + (rowsCount * 3) + ' correos)', 'pages:3'));
    }
    const hint = el('p', 'spyfox-status-line',
      IS_OUTLOOK
        ? 'Analiza los correos de tu bandeja con Heurísticas + NVIDIA IA y reutiliza los ya verificados.'
        : 'Lee cuerpo, enlaces reales, BCC y reputación en segundo plano sin abrir correos ni marcarlos como leídos. Los ya verificados se reutilizan al instante.');

    menu.appendChild(lblScope);
    menu.appendChild(selScope);
    menu.appendChild(hint);

    const startBtn = el('button', 'spyfox-btn spyfox-btn-primary', 'Iniciar escaneo completo');
    startBtn.type = 'button';
    startBtn.addEventListener('click', function () {
      const raw = selScope.value;
      closeScanMenu();
      if (raw.startsWith('limit:')) {
        scanEntireInbox({ useAI: true, pages: 1, deep: true, maxEmails: parseInt(raw.slice(6), 10) || 25 });
      } else {
        scanEntireInbox({ useAI: true, pages: parseInt(raw.slice(6), 10) || 1, deep: true, maxEmails: 0 });
      }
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
      let badgeAnchor = null;
      let email = '';
      let nombre = '';
      let senderEmails = [];
      let asunto = '';
      let cuerpo = '';
      const adjuntos = [];
      let checkbox = null;
      let threadId = '';
      let legacyThreadId = '';
      let permthid = '';
      let lastMsgId = '';

      if (IS_OUTLOOK) {
        senderEl = row.querySelector('span[title*="@"]') || row.querySelector('[aria-label*="@"]');
        badgeAnchor = senderEl;
        if (senderEl) {
          const raw = senderEl.getAttribute('title') || senderEl.getAttribute('aria-label') || '';
          const m = raw.match(EMAIL_RX);
          if (m) email = m[0].toLowerCase();
          nombre = (senderEl.textContent || raw).replace(email, '').trim();
          if (email) senderEmails.push(email);
        }
        const texts = Array.from(row.querySelectorAll('span')).map(function (s) { return (s.textContent || '').trim(); })
          .filter(function (t) { return t.length > 3 && t !== nombre; });
        asunto = texts[0] || '';
        cuerpo = texts.slice(1, 3).join(' ');
        checkbox = row.querySelector('[role="checkbox"]');
      } else {
        const candidates = Array.from(row.querySelectorAll('td.yX span[email], .yW span[email], span.zF[email], span.yP[email], span[email]'));
        const seenEmails = new Set();
        candidates.forEach(function (s) {
          const e = (s.getAttribute('email') || '').trim().toLowerCase();
          if (e && !seenEmails.has(e)) {
            seenEmails.add(e);
            senderEmails.push(e);
          }
        });
        senderEl = candidates.find(function (s) {
          const r = s.getBoundingClientRect();
          return r.width > 0 && r.height > 0 && getComputedStyle(s).display !== 'none';
        }) || candidates[0] || null;

        const yw = row.querySelector('td.yX .yW, .yW');
        badgeAnchor = (yw && yw.getBoundingClientRect().width > 0) ? yw : (senderEl ? senderEl.parentNode : null);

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

        const legNode = row.matches('[data-legacy-thread-id]') ? row : row.querySelector('[data-legacy-thread-id]');
        if (legNode) legacyThreadId = (legNode.getAttribute('data-legacy-thread-id') || '').trim();

        const permNode = row.matches('[data-thread-id]') ? row : row.querySelector('[data-thread-id]');
        if (permNode) permthid = (permNode.getAttribute('data-thread-id') || '').trim().replace(/^#/, '');

        const msgNode = row.matches('[data-legacy-last-message-id], [data-last-message-id]')
          ? row
          : row.querySelector('[data-legacy-last-message-id], [data-last-message-id]');
        if (msgNode) {
          lastMsgId = (msgNode.getAttribute('data-legacy-last-message-id') || msgNode.getAttribute('data-last-message-id') || '').trim();
        }
        threadId = legacyThreadId || permthid || '';
      }

      if (!email || !senderEl) return;
      const id = row.getAttribute('data-convid') || threadId || row.id || ('row_' + hashStr(email + '|' + normalizeSubject(asunto) + '|' + idx));
      row.dataset.spyfoxRowId = id;
      out.push({
        id: id,
        threadId: threadId,
        legacyThreadId: legacyThreadId,
        permthid: permthid,
        lastMsgId: lastMsgId,
        row: row,
        senderEl: senderEl,
        senderEmails: senderEmails,
        badgeAnchor: badgeAnchor,
        checkbox: checkbox,
        email: email,
        nombre: nombre,
        asunto: asunto,
        cuerpo: cuerpo,
        adjuntos: adjuntos
      });
    });
    return out;
  }

  function paintRowTag(rowData, entry) {
    const row = rowData.row;
    const senderEl = rowData.senderEl;
    const anchor = rowData.badgeAnchor || (senderEl && senderEl.parentNode);
    if (!row || !anchor) return;

    const res = entry ? entry.final : null;
    const blocked = isEmailBlocked(rowData.email) || (res && res.blocked);
    const trusted = !blocked && !!(res && res.trusted);
    const complete = isEntryComplete(entry);
    const isPending = !blocked && !trusted && !complete && (analyzingRows.has(rowData.id) || queuedRowMap.has(rowData.id));
    const level = blocked ? 'bloqueado' : trusted ? 'confiado' : (complete && res ? res.level : '');
    const score = res ? res.score : 0;

    row.classList.toggle('spyfox-row-dimmed', blocked || level === 'rojo');
    let tag = row.querySelector('.spyfox-inbox-tag');

    let cls = '';
    let txt = '';
    let isSpin = false;
    let tip = '';

    if (blocked) {
      cls = 'spyfox-inbox-tag spyfox-inbox-tag-blocked';
      txt = 'Bloqueado';
      tip = 'Remitente bloqueado en SpyFox (clic para ver detalle)';
    } else if (trusted) {
      cls = 'spyfox-inbox-tag spyfox-inbox-tag-trusted';
      txt = '✓ Confiable';
      tip = 'Remitente en tu lista blanca (clic para ver detalle)';
    } else if (isPending) {
      cls = 'spyfox-inbox-tag spyfox-inbox-tag-pending';
      txt = 'Analizando…';
      isSpin = true;
      tip = 'Leyendo cuerpo, enlaces y verificando con NVIDIA IA…';
    } else if (level === 'rojo') {
      cls = 'spyfox-inbox-tag spyfox-inbox-tag-danger';
      txt = score ? ('Phishing · ' + score) : 'Phishing';
      tip = 'Alto riesgo verificado (clic para abrir panel completo sin entrar al correo)';
    } else if (level === 'amarillo') {
      cls = 'spyfox-inbox-tag spyfox-inbox-tag-warn';
      txt = 'Precaución · ' + score;
      tip = 'Precaución verificada (clic para abrir panel completo)';
    } else if (level === 'verde') {
      cls = 'spyfox-inbox-tag spyfox-inbox-tag-safe';
      txt = '✓ Seguro';
      tip = 'Correo verificado completamente (clic para abrir panel)';
    }

    if (txt) {
      const sig = cls + '|' + txt + '|' + (isSpin ? '1' : '0');
      if (!tag) {
        tag = el('span', cls);
        tag.dataset.spyfoxRowId = rowData.id;
        tag.addEventListener('mousedown', function (ev) {
          ev.preventDefault();
          ev.stopPropagation();
        });
        tag.addEventListener('click', function (ev) {
          ev.preventDefault();
          ev.stopPropagation();
          const liveId = tag.dataset.spyfoxRowId;
          const liveEntry = inboxCache.get(liveId);
          if (liveEntry && isEntryComplete(liveEntry) && liveEntry.datos) {
            openPanelForInboxRow(tag, liveEntry.rowData || rowData, liveEntry);
          } else {
            const targetRow = (liveEntry && liveEntry.rowData) || extractInboxRows().find(function (r) { return r.id === liveId; }) || rowData;
            enqueueAutoRow(targetRow, 5);
            showToast('Priorizando análisis completo de este correo…');
          }
        });
        if (!IS_OUTLOOK && anchor.classList && anchor.classList.contains('yW')) {
          anchor.insertBefore(tag, anchor.firstChild);
        } else {
          senderEl.parentNode.insertBefore(tag, senderEl);
        }
      }
      tag.dataset.spyfoxRowId = rowData.id;
      tag.title = tip;
      if (tag.dataset.spyfoxTagSig !== sig) {
        tag.dataset.spyfoxTagSig = sig;
        tag.className = cls;
        if (isSpin) {
          tag.replaceChildren(el('span', 'spyfox-spinner spyfox-spinner-xs'), document.createTextNode(txt));
        } else {
          tag.textContent = txt;
        }
      }
      if (!IS_OUTLOOK && anchor.classList && anchor.classList.contains('yW') && tag.parentNode !== anchor) {
        anchor.insertBefore(tag, anchor.firstChild);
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
    let verifiedCount = 0;
    rows.forEach(function (r) {
      const e = inboxCache.get(r.id);
      if (isEmailBlocked(r.email) || (e && e.final && e.final.level === 'rojo')) threats++;
      if (e && isEntryComplete(e)) verifiedCount++;
    });

    const logo = document.createElement('img');
    logo.src = assetUrl('icons/icon48.png');
    logo.alt = 'SpyFox';

    if (inboxScanning) {
      fab.replaceChildren(el('span', 'spyfox-spinner'), el('span', '', 'Escaneando correos a fondo…'));
    } else if (activeAutoJobs > 0) {
      const label = el('span', '', 'Verificando bandeja (' + verifiedCount + '/' + rows.length + ')');
      const badge = el('span', 'spyfox-fab-badge' + (threats > 0 ? ' is-danger' : ''),
        threats > 0 ? (threats + (threats === 1 ? ' amenaza' : ' amenazas')) : 'IA');
      fab.replaceChildren(el('span', 'spyfox-spinner'), label, badge);
    } else {
      const label = el('span', '', 'Escanear bandeja (' + rows.length + ')');
      const badge = el('span', 'spyfox-fab-badge' + (threats > 0 ? ' is-danger' : ''),
        threats > 0 ? (threats + (threats === 1 ? ' amenaza' : ' amenazas')) : (verifiedCount > 0 ? (verifiedCount + ' ✓') : 'IA'));
      if (threats > 0) {
        badge.title = 'Clic para ver inmediatamente cuál es la amenaza';
        badge.addEventListener('click', function (ev) {
          ev.preventDefault();
          ev.stopPropagation();
          closeScanMenu();
          openInboxReportModal(buildCurrentInboxReport());
        });
      }
      fab.replaceChildren(logo, label, badge);
    }
  }

  function tagInboxRows() {
    const rows = extractInboxRows();
    updateInboxFab(rows);
    if (!rows.length) return;
    if (!settings.inboxHighlight && !settings.autoScanInbox) return;

    ensureRowObserver();
    const hasOpenBody = !IS_OUTLOOK && findMessageBodies().length > 0;

    rows.forEach(function (rowData) {
      if (rowObserver && rowData.row.dataset.spyfoxObserved !== '1') {
        rowData.row.dataset.spyfoxObserved = '1';
        rowObserver.observe(rowData.row);
      }

      let entry = inboxCache.get(rowData.id);
      entry = resolveRowEntry(rowData, entry);
      inboxCache.set(rowData.id, entry);

      if (entry.final && entry.final.level === 'rojo') highRiskEmails.add(rowData.email);

      const complete = isEntryComplete(entry);
      const visible = visibleRowIds.has(rowData.id) || isNearViewport(rowData.row);
      if (!complete && visible && settings.autoScanInbox && !inboxScanning && !hasOpenBody) {
        enqueueAutoRow(rowData, 2);
      }
      if (settings.inboxHighlight) paintRowTag(rowData, entry);
    });

    if (!inboxScanning && !hasOpenBody) pumpAutoQueue();
  }

  function selectRowsInInbox(items) {
    uncheckAllInboxRows();
    let count = 0;
    items.forEach(function (it) {
      const cb = (it.rowData && it.rowData.checkbox) || (it.rowData && it.rowData.row && it.rowData.row.querySelector('[role="checkbox"]'));
      if (!cb || !cb.isConnected) return;
      if (cb.getAttribute('aria-checked') !== 'true') realClick(cb);
      count++;
    });
    return count;
  }

  function openInboxReportModal(report) {
    cerrarSuperpuesto(false);
    cerrarModal(false);

    const bg = el('div', 'spyfox-modal-fondo');
    bg.dataset.spyfoxTheme = resolveTheme();
    bg.addEventListener('click', function (ev) { if (ev.target === bg) cerrarModal(false); });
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
      report.rojo > 0 ? (report.rojo + (report.rojo === 1 ? ' AMENAZA DETECTADA' : ' AMENAZAS DETECTADAS')) : 'ESCANEO COMPLETADO'));
    main.appendChild(el('div', 'spyfox-titulo', 'Escaneo de bandeja (' + report.total + ' correos · ' + (report.pagesScanned || 1) + (report.pagesScanned > 1 ? ' págs.)' : ' pág.)')));
    main.appendChild(el('div', 'spyfox-cab-sub',
      (report.deep ? 'Análisis unificado (cuerpo, enlaces, RDAP + IA)' : 'Análisis de bandeja (Heurísticas + IA)') +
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
        const locBtn = el('button', 'spyfox-btn spyfox-btn-xs', 'Ubicar');
        locBtn.type = 'button';
        locBtn.title = 'Desplazarse y resaltar este correo en tu bandeja';
        locBtn.addEventListener('click', function () { locateRowInInbox(it.rowData); });
        acts.appendChild(locBtn);

        const openBtn = el('button', 'spyfox-btn spyfox-btn-xs', 'Abrir');
        openBtn.type = 'button';
        openBtn.addEventListener('click', function () {
          cerrarModal(false);
          if (it.rowData.row && it.rowData.row.isConnected) {
            const target = it.rowData.row.querySelector('span.bog, span.bqe, td.xY') || it.rowData.row;
            realClick(target);
          } else {
            showToast('Este correo está en otra página de tu bandeja.');
          }
        });
        acts.appendChild(openBtn);

        const delOneBtn = el('button', 'spyfox-btn spyfox-btn-danger spyfox-btn-xs', 'Eliminar');
        delOneBtn.type = 'button';
        delOneBtn.addEventListener('click', async function () {
          delOneBtn.disabled = true;
          delOneBtn.textContent = '…';
          const ok = await deleteOrSpamInboxRows([it], 'delete');
          if (ok) card.remove();
          else { delOneBtn.disabled = false; delOneBtn.textContent = 'Eliminar'; }
        });
        acts.appendChild(delOneBtn);

        if (!isEmailBlocked(it.rowData.email)) {
          const blkBtn = el('button', 'spyfox-btn spyfox-btn-danger-soft spyfox-btn-xs', 'Bloquear');
          blkBtn.type = 'button';
          blkBtn.addEventListener('click', function () {
            blkBtn.disabled = true;
            blkBtn.textContent = 'Bloqueado ✓';
            blockSenderOrDomain({ datos: it.datos || Object.assign({ clave: it.rowData.id }, it.rowData), reglas: it.reglas, domainRep: it.domainRep || null, ia: it.ia }, false);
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
      const selBtn = el('button', 'spyfox-btn spyfox-btn-primary', 'Seleccionar ' + redItems.length + (redItems.length === 1 ? ' amenaza' : ' amenazas'));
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
        cerrarModal(false);
        deleteOrSpamInboxRows(redItems, 'delete');
      });
      row.appendChild(delAll);

      const spamAll = el('button', 'spyfox-btn spyfox-btn-danger-soft', 'Enviar a Spam');
      spamAll.type = 'button';
      spamAll.addEventListener('click', function () {
        cerrarModal(false);
        deleteOrSpamInboxRows(redItems, 'spam');
      });
      row.appendChild(spamAll);
    }

    const rescan = el('button', 'spyfox-btn', 'Re-escanear');
    rescan.type = 'button';
    rescan.addEventListener('click', function () {
      cerrarModal(false);
      scanEntireInbox({ useAI: true, pages: report.pagesScanned || 1, deep: true, force: true });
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
    if (typeof opts === 'boolean') opts = { useAI: opts, pages: 1, deep: true };
    opts = opts || {};
    const useAI = opts.useAI !== false;
    const targetPages = Math.max(1, Math.min(3, parseInt(opts.pages, 10) || 1));
    const maxEmails = parseInt(opts.maxEmails || (opts.deep && opts.maxDeep ? opts.maxDeep : 0), 10) || 0;

    if (inboxScanning) return { ok: false, error: 'Ya hay un escaneo en curso.' };
    if (!IS_OUTLOOK && findMessageBodies().length > 0) {
      showToast('Vuelve primero a tu bandeja de Recibidos (lista de correos) para escanear.');
      return { ok: false, error: 'Estás dentro de un correo abierto. Vuelve a Recibidos para escanear la bandeja.' };
    }
    const initialRows = extractInboxRows();
    if (!initialRows.length) {
      showToast('Abre tu bandeja de entrada (Recibidos) para escanear los correos.');
      return { ok: false, error: 'No se ven correos en la lista de bandeja. Vuelve a Recibidos.' };
    }

    inboxScanning = true;
    cancelInboxScan = false;
    queuedRowMap.clear();
    closeScanMenu();
    cerrarSuperpuesto(false);
    cerrarModal(false);
    const fab = document.getElementById('spyfox-inbox-fab');
    if (fab) fab.style.display = 'none';

    const collectedRows = [];
    const seenRowKeys = new Set();
    let pagesScanned = 0;
    let navigatedPages = 0;
    const inicioTotal = Date.now();

    try {
      // 1. Recopilar filas de 1..targetPages sin abrir correos individuales
      for (let page = 1; page <= targetPages; page++) {
        if (cancelInboxScan) break;
        const pageRows = extractInboxRows();
        if (!pageRows.length) break;
        pagesScanned = page;

        updateScanHud(
          'Leyendo lista (pág. ' + page + '/' + targetPages + ')',
          'Detectados ' + (collectedRows.length + pageRows.length) + ' correos…',
          (page / targetPages) * 15
        );

        for (let i = 0; i < pageRows.length; i++) {
          const r = pageRows[i];
          const dedupKey = r.threadId || r.id || rowSig(r.email, r.asunto);
          if (seenRowKeys.has(dedupKey)) continue;
          seenRowKeys.add(dedupKey);
          collectedRows.push(r);
          if (maxEmails > 0 && collectedRows.length >= maxEmails) break;
        }
        if (maxEmails > 0 && collectedRows.length >= maxEmails) break;

        if (page < targetPages && !cancelInboxScan) {
          if (IS_OUTLOOK) {
            const scroller = document.querySelector('[role="listbox"]');
            if (scroller) {
              scroller.scrollTop += scroller.clientHeight * 0.9;
              await sleep(700);
            } else break;
          } else {
            const nextBtn = findPaginationButton('next');
            if (!nextBtn) break;
            const prevSig = pageSignature(pageRows);
            realClick(nextBtn);
            const nextRows = await waitForRowsChange(prevSig, 5000);
            if (pageSignature(nextRows) === prevSig) break;
            navigatedPages++;
          }
        }
      }

      if (!IS_OUTLOOK && navigatedPages > 0) {
        updateScanHud('Regresando a página 1…', 'Iniciando análisis completo en segundo plano…', 18);
        for (let k = 0; k < navigatedPages; k++) {
          const prevBtn = findPaginationButton('prev');
          if (!prevBtn) break;
          const curr = extractInboxRows();
          const prevSig = pageSignature(curr);
          realClick(prevBtn);
          await waitForRowsChange(prevSig, 3500);
        }
      }

      // 2. Ejecutar el MISMO motor unificado (cuerpo + enlaces + BCC + RDAP + NVIDIA IA) en paralelo controlado
      const allItems = new Array(collectedRows.length);
      let completed = 0;
      let cursor = 0;
      let motor = '';
      let aiError = '';

      async function worker() {
        while (cursor < collectedRows.length && !cancelInboxScan) {
          const idx = cursor++;
          const rowData = collectedRows[idx];
          const entry = await analyzeRowUnified(rowData, {
            useAI: useAI,
            forceAI: useAI,
            force: !!opts.force,
            skipHistory: true,
            skipFabUpdate: true
          });
          allItems[idx] = entry;
          if (entry && entry.ia) {
            if (entry.ia.motor && !motor) motor = entry.ia.motor;
            if ((entry.ia.estado === 'error' || entry.ia.estado === 'sin-clave') && !aiError) {
              aiError = entry.ia.error || '';
            }
          }
          completed++;
          updateScanHud(
            'Análisis completo (' + completed + '/' + collectedRows.length + ')',
            (rowData.asunto || rowData.email),
            18 + (completed / Math.max(1, collectedRows.length)) * 80
          );
        }
      }

      const poolSize = Math.min(BULK_CONCURRENCY, Math.max(1, collectedRows.length));
      const workers = [];
      for (let w = 0; w < poolSize; w++) workers.push(worker());
      await Promise.all(workers);

      const finalItems = allItems.filter(Boolean);

      // 3. Re-vincular filas vivas en pantalla y contabilizar resultados de forma 100% consistente
      const liveNow = extractInboxRows();
      const liveById = new Map();
      const liveByThread = new Map();
      const liveQueuesBySig = new Map();
      liveNow.forEach(function (r) {
        liveById.set(r.id, r);
        canonicalThreadKeys(r).forEach(function (k) { liveByThread.set(k, r); });
        const s = rowSig(r.email, r.asunto);
        if (!liveQueuesBySig.has(s)) liveQueuesBySig.set(s, []);
        liveQueuesBySig.get(s).push(r);
      });
      const usedLiveIds = new Set();

      let rojo = 0, amarillo = 0, verde = 0;
      const historyBatch = [];
      finalItems.forEach(function (it) {
        let live = null;
        if (liveById.has(it.rowData.id) && !usedLiveIds.has(it.rowData.id)) {
          live = liveById.get(it.rowData.id);
        } else {
          const tKeys = canonicalThreadKeys(it.rowData);
          for (let k = 0; k < tKeys.length; k++) {
            const candidate = liveByThread.get(tKeys[k]);
            if (candidate && !usedLiveIds.has(candidate.id)) { live = candidate; break; }
          }
        }
        if (!live) {
          const q = liveQueuesBySig.get(rowSig(it.rowData.email, it.rowData.asunto));
          if (q) {
            while (q.length && usedLiveIds.has(q[0].id)) q.shift();
            if (q.length) live = q.shift();
          }
        }
        if (live) {
          usedLiveIds.add(live.id);
          it.rowData.row = live.row;
          it.rowData.senderEl = live.senderEl;
          it.rowData.badgeAnchor = live.badgeAnchor;
          it.rowData.checkbox = live.checkbox;
          inboxCache.set(live.id, it);
          if (settings.inboxHighlight) paintRowTag(live, it);
        }

        if (it.final.level === 'rojo' || it.final.blocked) rojo++;
        else if (it.final.level === 'amarillo') amarillo++;
        else verde++;

        historyBatch.push({ datos: it.datos || it.rowData, res: it.final });
      });
      saveBatchToHistory(historyBatch);

      const report = {
        total: finalItems.length,
        pagesScanned: pagesScanned,
        deep: !IS_OUTLOOK,
        rojo: rojo,
        amarillo: amarillo,
        verde: verde,
        motor: motor,
        ms: Date.now() - inicioTotal,
        aiError: aiError,
        items: finalItems
      };
      lastInboxReport = report;
      openInboxReportModal(report);

      return {
        ok: true,
        total: report.total,
        pagesScanned: pagesScanned,
        deep: report.deep,
        rojo: rojo,
        amarillo: amarillo,
        verde: verde,
        motor: motor,
        ms: report.ms,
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

  function historyKeyFor(datos) {
    if (!datos) return '';
    return datos.legacyThreadId || datos.permthid || datos.threadId || rowSig(datos.email, datos.asunto) || datos.clave || '';
  }

  function saveBatchToHistory(entries) {
    if (!Array.isArray(entries) || !entries.length) return Promise.resolve();
    return enqueue(async function () {
      const r = await readStorage([KEYS.history, KEYS.stats, KEYS.seen]);
      let history = Array.isArray(r[KEYS.history]) ? r[KEYS.history] : [];
      const stats = r[KEYS.stats] || { analyzed: 0, threats: 0, blockedActions: 0 };
      let seen = Array.isArray(r[KEYS.seen]) ? r[KEYS.seen] : [];
      const seenMap = new Map(seen.map(function (v) { return [v[0], v[1]]; }));
      const histMap = new Map(history.map(function (h) { return [h.clave, h]; }));

      entries.forEach(function (pair) {
        const datos = pair.datos;
        const res = pair.res;
        const hKey = historyKeyFor(datos);
        if (!hKey) return;
        const isThreat = res.level !== 'verde';
        if (!seenMap.has(hKey)) {
          stats.analyzed++;
          if (isThreat) stats.threats++;
        } else {
          const prevLevel = seenMap.get(hKey);
          if ((prevLevel !== 'verde') !== isThreat) {
            stats.threats = Math.max(0, stats.threats + (isThreat ? 1 : -1));
          }
        }
        seenMap.set(hKey, res.level);
        histMap.set(hKey, {
          clave: hKey,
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
      });

      const mergedSeen = Array.from(seenMap.entries()).slice(-MAX_SEEN);
      const mergedHist = Array.from(histMap.values())
        .sort(function (a, b) { return (b.fecha || 0) - (a.fecha || 0); })
        .slice(0, MAX_HISTORY);

      const patch = {};
      patch[KEYS.history] = mergedHist;
      patch[KEYS.stats] = stats;
      patch[KEYS.seen] = mergedSeen;
      await writeStorage(patch);
    });
  }

  function saveToHistory(datos, res) {
    return saveBatchToHistory([{ datos: datos, res: res }]);
  }

  // ===== Escaneo y ciclo de vida ===========================================

  function findUnifiedForOpenEmail(datos) {
    const deep = findDeepForRow(datos);
    if (deep) return deep;
    const persisted = findPersistedForRow(datos);
    if (persisted) return hydrateEntryFromPersisted(datos, persisted);
    return null;
  }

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
    let reusedComplete = false;

    if (!entrada) {
      // Buscar si ya fue analizado a fondo desde la bandeja (UNA SOLA FUENTE DE VERDAD)
      const unified = findUnifiedForOpenEmail(datos);
      if (unified && unified.datos) {
        if (!datos.replyTo && unified.datos.replyTo) datos.replyTo = unified.datos.replyTo;
        if (datos.htmlSignals && unified.datos.htmlSignals) {
          if (!datos.htmlSignals.isBcc && unified.datos.htmlSignals.isBcc) {
            datos.htmlSignals.isBcc = true;
            datos.htmlSignals.bccText = unified.datos.htmlSignals.bccText || '';
          }
        }
      }

      const reglas = runHeuristics(datos);
      const canReuse = !!(
        unified &&
        unified.isFull &&
        unified.reglas &&
        unified.datos &&
        unified.datos.email === datos.email &&
        unified.reglas.score === reglas.score &&
        (!datos.htmlSignals || !datos.htmlSignals.authFailed || (unified.datos.htmlSignals && unified.datos.htmlSignals.authFailed))
      );

      const reusedRep = canReuse && unified.domainRep ? unified.domainRep : null;
      const reusedIA = canReuse && unified.ia && unified.ia.estado === 'listo' ? unified.ia : null;
      reusedComplete = !!(canReuse && (reusedIA || !settings.aiEnabled || !settings.aiAutoAnalyze || reglas.trusted || reglas.blocked));

      entrada = {
        datos: datos,
        reglas: reglas,
        domainRep: reusedRep,
        domainRepChecked: !!reusedRep,
        ia: reusedIA,
        chat: [],
        activeTab: 'resumen',
        isOpenEmail: true
      };
      cache.set(datos.clave, entrada);

      const currentRes = combinedResult(entrada);
      saveDeepEntry(datos, reglas, entrada.ia, entrada.domainRep);
      if (reusedComplete || reglas.level === 'rojo' || reglas.blocked || reglas.trusted) {
        rememberPersistedVerdict(datos, reglas, entrada.ia, entrada.domainRep, currentRes);
      }
      if (currentRes.level === 'rojo') highRiskEmails.add(datos.email);
      if (!reusedComplete) saveToHistory(datos, currentRes);
    } else {
      entrada.datos.container = datos.container;
      entrada.datos.anchor = datos.anchor;
      entrada.isOpenEmail = true;
      reusedComplete = !!(entrada.ia && entrada.ia.estado === 'listo');
    }

    activeEmailKey = datos.clave;
    bodyEl.dataset.spyfoxDone = '1';
    bodyEl.dataset.spyfoxClave = datos.clave;
    placeChip(bodyEl, entrada);
    if (!entrada.domainRepChecked) requestDomainRep(entrada);
    if (!reusedComplete) requestAI(entrada, false);
    evaluateAutoAlert(entrada);
  }

  function pauseExtensionUI() {
    cancelInboxScan = true;
    clearTimeout(scanTimer);
    if (observer) observer.disconnect();
    if (rowObserver) rowObserver.disconnect();
    queuedRowMap.clear();
    visibleRowIds.clear();
    cerrarSuperpuesto(false);
    cerrarModal(false);
    closeScanMenu();
    removeScanHud();
    const fab = document.getElementById('spyfox-inbox-fab');
    if (fab) fab.remove();
    const toast = document.getElementById('spyfox-toast');
    if (toast) toast.remove();
    document.querySelectorAll('.spyfox-chip, .spyfox-tira, .spyfox-inbox-tag').forEach(function (n) { n.remove(); });
    document.querySelectorAll('.spyfox-row-dimmed, .spyfox-row-locate').forEach(function (n) {
      n.classList.remove('spyfox-row-dimmed', 'spyfox-row-locate');
    });
    document.querySelectorAll('[data-spyfox-done], [data-spyfox-observed]').forEach(function (n) {
      delete n.dataset.spyfoxDone;
      delete n.dataset.spyfoxObserved;
    });
  }

  function resumeExtensionUI() {
    if (!extAlive()) return;
    if (!observer) observer = new MutationObserver(scheduleScan);
    observer.observe(document.body, { childList: true, subtree: true });
    scanPage();
  }

  function scanPage() {
    if (!extAlive()) { teardown(); return; }
    if (settings.extensionEnabled === false) return;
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
    const scanMenu = document.getElementById('spyfox-scan-menu');
    const fab = document.getElementById('spyfox-inbox-fab');
    if (ev.type === 'click' && scanMenu && !scanMenu.contains(ev.target) && (!fab || !fab.contains(ev.target))) {
      closeScanMenu();
    }
  }

  function onGlobalKey(ev) {
    if (ev.code === 'Escape') {
      if (linkModal) { ev.preventDefault(); ev.stopPropagation(); cerrarModal(true); }
      else if (overlay) { ev.stopPropagation(); cerrarSuperpuesto(true); }
      else if (document.getElementById('spyfox-scan-menu')) { ev.stopPropagation(); closeScanMenu(); }
    }
  }

  function onIkReady(ev) {
    const ik = ev && ev.detail && ev.detail.ik;
    if (ik && /^[a-z0-9]{6,24}$/i.test(ik)) {
      cachedGmailIk = ik;
      if (!inboxScanning) scheduleScan();
    }
  }

  function onNavigate() {
    cerrarSuperpuesto(false);
    cerrarModal(false);
    closeScanMenu();
    queuedRowMap.clear();
    visibleRowIds.clear();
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
    if (rowObserver) rowObserver.disconnect();
    rowObserver = null;
    clearTimeout(scanTimer);
    clearTimeout(persistVerdictsTimer);
    cerrarSuperpuesto(false);
    cerrarModal(false);
    closeScanMenu();
    removeScanHud();
    const fab = document.getElementById('spyfox-inbox-fab');
    if (fab) fab.remove();
    window.removeEventListener('hashchange', onNavigate);
    window.removeEventListener('spyfox-ik-ready', onIkReady);
    document.removeEventListener('click', onGlobalClick, true);
    document.removeEventListener('auxclick', onGlobalClick, true);
    document.removeEventListener('keydown', onGlobalKey, true);
  }

  async function init() {
    const r = await readStorage([KEYS.settings, KEYS.blocked, KEYS.trusted, KEYS.alertSeen, KEYS.verdicts, KEYS.knownSenders]);
    settings = DEFAULTS.mergeSettings(r[KEYS.settings]);
    blockedList = Array.isArray(r[KEYS.blocked]) ? r[KEYS.blocked] : [];
    trustedList = Array.isArray(r[KEYS.trusted]) ? r[KEYS.trusted] : [];
    knownSenders = (r[KEYS.knownSenders] && typeof r[KEYS.knownSenders] === 'object') ? r[KEYS.knownSenders] : {};
    (Array.isArray(r[KEYS.alertSeen]) ? r[KEYS.alertSeen] : []).forEach(function (c) { alertSeen.add(String(c)); });
    (Array.isArray(r[KEYS.verdicts]) ? r[KEYS.verdicts] : []).forEach(function (v) {
      if (!v || v.v !== VERDICT_SCHEMA_VERSION || !v.email || !v.isFull) return;
      if (v.key) persistedVerdicts.set(v.key, v);
      canonicalThreadKeys(v).forEach(function (k) { persistedVerdicts.set(k, v); });
      if (v.sig && v.sig !== '|') persistedVerdicts.set(v.sig, v);
      if (v.finalLevel === 'rojo') highRiskEmails.add(String(v.email).trim().toLowerCase());
    });

    try {
      chrome.storage.onChanged.addListener(function (changes, area) {
        if (area !== 'local') return;
        let mustRecalc = false;
        if (changes[KEYS.settings]) {
          const prevEnabled = settings.extensionEnabled !== false;
          settings = DEFAULTS.mergeSettings(changes[KEYS.settings].newValue);
          const nowEnabled = settings.extensionEnabled !== false;
          if (!nowEnabled) {
            pauseExtensionUI();
            return;
          }
          if (!prevEnabled && nowEnabled) {
            resumeExtensionUI();
            return;
          }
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
        if (changes[KEYS.verdicts] && !changes[KEYS.verdicts].newValue) {
          persistedVerdicts.clear();
          deepByThread.clear();
          deepBySig.clear();
          inboxCache.clear();
          mustRecalc = true;
        }
        if (mustRecalc) {
          if (settings.extensionEnabled === false) return;
          const seenRecs = new Set();
          deepByThread.forEach(function (rec) {
            if (!rec || seenRecs.has(rec) || !rec.datos) return;
            seenRecs.add(rec);
            rec.reglas = runHeuristics(rec.datos);
            rec.sensitivity = settings.sensitivity;
            rec.org = activeOrg();
            const res = combinedResult(rec);
            rememberPersistedVerdict(rec.datos, rec.reglas, rec.ia, rec.domainRep, res);
          });
          deepBySig.forEach(function (rec) {
            if (!rec || seenRecs.has(rec) || !rec.datos) return;
            seenRecs.add(rec);
            rec.reglas = runHeuristics(rec.datos);
            rec.sensitivity = settings.sensitivity;
            rec.org = activeOrg();
            const res = combinedResult(rec);
            rememberPersistedVerdict(rec.datos, rec.reglas, rec.ia, rec.domainRep, res);
          });
          cache.forEach(function (entrada) {
            entrada.reglas = runHeuristics(entrada.datos);
            redrawEntry(entrada);
          });
          inboxCache.clear();
          tagInboxRows();
        }
      });
    } catch (_) {}

    try {
      chrome.runtime.onMessage.addListener(function (msg, _sender, sendResponse) {
        if (msg && msg.tipo === 'escanear-bandeja') {
          if (settings.extensionEnabled === false) {
            sendResponse({ ok: false, error: 'SpyFox está apagado. Enciéndelo en Ajustes para escanear.' });
            return false;
          }
          scanEntireInbox({
            useAI: msg.conIA !== false,
            pages: msg.pages || 1,
            deep: true,
            maxEmails: msg.maxEmails || (msg.deep && msg.maxDeep ? msg.maxDeep : 0)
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
    window.addEventListener('hashchange', onNavigate);
    window.addEventListener('spyfox-ik-ready', onIkReady);
    document.addEventListener('click', onGlobalClick, true);
    document.addEventListener('auxclick', onGlobalClick, true);
    document.addEventListener('keydown', onGlobalKey, true);
    if (settings.extensionEnabled !== false) {
      observer.observe(document.body, { childList: true, subtree: true });
      scanPage();
    }
  }

  if (document.body) init();
  else document.addEventListener('DOMContentLoaded', init, { once: true });
})();
