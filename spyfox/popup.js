/*
 * SpyFox 2.0 · popup.js
 * Ventana del ícono: Actividad, Bot IA + Escáner rápido, Bloqueados/Confiables y Ajustes reales.
 * Construcción 100% segura con DOM APIs (nunca innerHTML).
 */
(function () {
  'use strict';

  const DEFAULTS = window.SpyFoxDefaults;
  const ANALYZER = window.SpyFoxAnalyzer;
  const KEYS = DEFAULTS.STORAGE_KEYS;

  const $ = function (id) { return document.getElementById(id); };
  function el(tag, cls, txt) {
    const n = document.createElement(tag);
    if (cls) n.className = cls;
    if (txt !== undefined) n.textContent = txt;
    return n;
  }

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

  let settings = DEFAULTS.mergeSettings(null);
  let historyData = [];
  let blockedData = [];
  let trustedData = [];
  let activeFilter = 'all';
  let sortMode = 'danger'; // 'danger' (rojo -> amarillo -> verde por puntaje) | 'recent'
  let activeEmailContext = null; // contexto del correo abierto actualmente en Gmail/Outlook
  let lastEmailClave = '';
  let botHistory = [
    { role: 'assistant', content: '¡Hola! Soy SpyFox Bot. Pégame un correo, enlace o pregúntame sobre el correo que tienes abierto.' }
  ];
  let botBusy = false;

  // ===== Tema adaptativo (Auto / Claro / Oscuro) ===========================

  function applyTheme(mode) {
    const prefersDark = window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches;
    const resolved = mode === 'dark' ? 'dark' : mode === 'light' ? 'light' : (prefersDark ? 'dark' : 'light');
    document.documentElement.dataset.theme = resolved;
    const quickBtn = $('btn-theme-quick');
    if (quickBtn) {
      quickBtn.textContent = mode === 'dark' ? '☾' : mode === 'light' ? '☀' : '◐';
      quickBtn.title = 'Tema actual: ' + (mode === 'dark' ? 'Oscuro' : mode === 'light' ? 'Claro' : 'Automático');
    }
    document.querySelectorAll('#seg-theme button').forEach(function (b) {
      b.classList.toggle('is-active', b.dataset.themeVal === mode);
    });
  }

  if (window.matchMedia) {
    window.matchMedia('(prefers-color-scheme: dark)').addEventListener('change', function () {
      if (settings.theme === 'auto') applyTheme('auto');
    });
  }

  // ===== Storage helpers ===================================================

  function saveSettings(patch, cb) {
    settings = DEFAULTS.mergeSettings(Object.assign({}, settings, patch));
    const obj = {};
    obj[KEYS.settings] = settings;
    chrome.storage.local.set(obj, function () {
      applyTheme(settings.theme);
      if (cb) cb();
    });
  }

  function formatTime(ms) {
    try {
      return new Date(ms).toLocaleString('es-EC', { dateStyle: 'short', timeStyle: 'short' });
    } catch (_) {
      return new Date(ms).toLocaleString();
    }
  }

  // ===== Pestañas principales ==============================================

  const MAIN_TABS = ['actividad', 'bot', 'listas', 'ajustes'];
  function showTab(name) {
    MAIN_TABS.forEach(function (t) {
      $('tab-' + t).setAttribute('aria-selected', String(t === name));
      $('view-' + t).hidden = t !== name;
    });
    if (name === 'ajustes') checkAIStatus();
    if (name === 'bot') syncActiveEmailForBot();
  }
  MAIN_TABS.forEach(function (t) {
    $('tab-' + t).addEventListener('click', function () { showTab(t); });
  });

  // ===== Renderizado de Actividad y Listas =================================

  const LEVEL_WEIGHT = { rojo: 3, amarillo: 2, verde: 1 };

  function renderHistory() {
    const ul = $('history-list');
    ul.replaceChildren();
    const filtered = (activeFilter === 'all'
      ? historyData.slice()
      : historyData.filter(function (h) { return h.nivel === activeFilter; }));

    if (sortMode === 'danger') {
      filtered.sort(function (a, b) {
        const wDiff = (LEVEL_WEIGHT[b.nivel] || 0) - (LEVEL_WEIGHT[a.nivel] || 0);
        if (wDiff !== 0) return wDiff;
        const sDiff = (Number(b.score) || 0) - (Number(a.score) || 0);
        if (sDiff !== 0) return sDiff;
        return (b.fecha || 0) - (a.fecha || 0);
      });
    } else {
      filtered.sort(function (a, b) { return (b.fecha || 0) - (a.fecha || 0); });
    }

    filtered.forEach(function (h) {
      const li = el('li', 'h-card');
      const lbl = h.nivel === 'rojo' ? 'Peligro' : h.nivel === 'amarillo' ? 'Revisar' : 'Seguro';
      li.appendChild(el('span', 'risk-pill risk-' + h.nivel, lbl + ' · ' + h.score));

      const info = el('div', 'h-info');
      info.appendChild(el('div', 'h-subj', h.asunto || '(sin asunto)'));
      info.appendChild(el('div', 'h-email', h.email));
      const prov = h.provider === 'outlook' ? 'Outlook' : 'Gmail';
      const iaTxt = h.iaCategoria ? ' · ' + h.iaCategoria : (h.iaVeredicto ? ' · IA: ' + h.iaVeredicto : '');
      info.appendChild(el('div', 'h-meta', prov + ' · ' + formatTime(h.fecha) + iaTxt));
      li.appendChild(info);

      if (h.nivel !== 'verde' && !blockedData.some(function (b) { return b.value === h.email; })) {
        const blk = el('button', 'btn btn-xs', 'Bloquear');
        blk.type = 'button';
        blk.addEventListener('click', function () { addToList('blocked', h.email); });
        li.appendChild(blk);
      }
      ul.appendChild(li);
    });

    $('history-empty').hidden = filtered.length > 0;
    $('history-footer').hidden = historyData.length === 0;
  }

  function renderLists() {
    $('stat-blocked').textContent = String(blockedData.length);
    $('cnt-blocked-tab').textContent = String(blockedData.length);
    $('cnt-trusted-tab').textContent = String(trustedData.length);

    const bUl = $('list-blocked');
    bUl.replaceChildren();
    blockedData.forEach(function (item) {
      const li = el('li', 'h-card');
      const info = el('div', 'h-info');
      info.appendChild(el('div', 'h-subj', item.type === 'domain' ? '@' + item.value : item.value));
      info.appendChild(el('div', 'h-meta', (item.type === 'domain' ? 'Dominio bloqueado' : 'Remitente bloqueado') +
        (item.date ? ' · ' + formatTime(item.date) : '')));
      li.appendChild(info);
      const rm = el('button', 'btn btn-xs', 'Quitar');
      rm.type = 'button';
      rm.addEventListener('click', function () { removeFromList('blocked', item.value); });
      li.appendChild(rm);
      bUl.appendChild(li);
    });
    $('empty-blocked').hidden = blockedData.length > 0;

    const tUl = $('list-trusted');
    tUl.replaceChildren();
    trustedData.forEach(function (item) {
      const li = el('li', 'h-card');
      const info = el('div', 'h-info');
      info.appendChild(el('div', 'h-subj', item.type === 'domain' ? '@' + item.value : item.value));
      info.appendChild(el('div', 'h-meta', item.type === 'domain' ? 'Dominio de confianza' : 'Remitente de confianza'));
      li.appendChild(info);
      const rm = el('button', 'btn btn-xs', 'Quitar');
      rm.type = 'button';
      rm.addEventListener('click', function () { removeFromList('trusted', item.value); });
      li.appendChild(rm);
      tUl.appendChild(li);
    });
    $('empty-trusted').hidden = trustedData.length > 0;
  }

  function addToList(kind, rawValue) {
    const val = String(rawValue || '').trim().toLowerCase().replace(/^@/, '');
    if (!val || !val.includes('.')) return;
    const type = val.includes('@') ? 'email' : 'domain';
    const key = kind === 'blocked' ? KEYS.blocked : KEYS.trusted;
    const current = kind === 'blocked' ? blockedData.slice() : trustedData.slice();
    if (!current.some(function (x) { return x.value === val; })) {
      current.unshift({ value: val, type: type, date: Date.now() });
    }
    const patch = {};
    patch[key] = current;
    chrome.storage.local.set(patch);
  }

  function removeFromList(kind, value) {
    const key = kind === 'blocked' ? KEYS.blocked : KEYS.trusted;
    const current = (kind === 'blocked' ? blockedData : trustedData).filter(function (x) { return x.value !== value; });
    const patch = {};
    patch[key] = current;
    chrome.storage.local.set(patch);
  }

  // ===== Bot Chat en Popup =================================================

  function renderBotChat() {
    const log = $('popup-chat-log');
    log.replaceChildren();
    botHistory.forEach(function (m) {
      const row = el('div', 'c-msg ' + (m.role === 'user' ? 'is-user' : 'is-bot'));
      if (m.role !== 'user') {
        const av = document.createElement('img');
        av.src = 'icons/bot-avatar.png';
        av.alt = 'Bot';
        row.appendChild(av);
      }
      const bbl = el('div', 'c-bubble');
      appendSafeRichText(bbl, m.content);
      row.appendChild(bbl);
      log.appendChild(row);
    });
    if (botBusy) {
      const row = el('div', 'c-msg is-bot');
      const av = document.createElement('img');
      av.src = 'icons/bot-avatar.png';
      row.appendChild(av);
      row.appendChild(el('div', 'c-bubble', 'Analizando con NVIDIA NIM…'));
      log.appendChild(row);
    }
    log.scrollTop = log.scrollHeight;
    $('popup-chat-input').disabled = botBusy;
    $('popup-chat-send').disabled = botBusy;
  }

  function resetBotChat(customGreeting) {
    botHistory = [{
      role: 'assistant',
      content: customGreeting || (activeEmailContext
        ? ('Listo, conversación limpia. Estoy viendo el correo "' + (activeEmailContext.emailData.asunto || activeEmailContext.emailData.email) + '" (' + activeEmailContext.heuristicResult.score + '/100). ¿Qué quieres saber?')
        : '¡Hola! Conversación limpia. Pégame cualquier correo, enlace o duda y lo analizamos juntos.')
    }];
    botBusy = false;
    renderBotChat();
  }

  function syncActiveEmailForBot() {
    const ctxLbl = $('popup-bot-ctx');
    chrome.tabs.query({ active: true, currentWindow: true }, function (tabs) {
      const tab = tabs && tabs[0];
      if (!tab || !tab.id) {
        if (lastEmailClave) { lastEmailClave = ''; activeEmailContext = null; resetBotChat(); }
        if (ctxLbl) ctxLbl.textContent = 'Chat general anti-phishing con NVIDIA NIM.';
        return;
      }
      chrome.tabs.sendMessage(tab.id, { tipo: 'correo-activo' }, function (resp) {
        if (chrome.runtime.lastError || !resp || !resp.ok) {
          if (lastEmailClave) { lastEmailClave = ''; activeEmailContext = null; resetBotChat(); }
          if (ctxLbl) ctxLbl.textContent = 'Chat general anti-phishing (sin correo abierto).';
          return;
        }
        activeEmailContext = resp;
        if (ctxLbl) {
          ctxLbl.textContent = 'Correo abierto: ' + (resp.emailData.asunto || resp.emailData.email);
        }
        if (lastEmailClave !== resp.clave) {
          lastEmailClave = resp.clave;
          resetBotChat();
        }
      });
    });
  }

  function askPopupBot(text) {
    if (botBusy || !text.trim()) return;
    const histToSend = botHistory.slice(-8);
    botHistory.push({ role: 'user', content: text.trim() });
    botBusy = true;
    renderBotChat();

    const payload = {
      tipo: 'bot-chat',
      message: text.trim(),
      history: histToSend
    };
    if (activeEmailContext) {
      payload.emailData = activeEmailContext.emailData;
      payload.heuristicResult = activeEmailContext.heuristicResult;
      payload.aiResult = activeEmailContext.aiResult;
    }

    chrome.runtime.sendMessage(payload, function (resp) {
      botBusy = false;
      const err = chrome.runtime.lastError;
      botHistory.push({
        role: 'assistant',
        content: (!err && resp && resp.ok)
          ? resp.reply
          : ('No pude responder: ' + ((resp && resp.error) || 'revisa tu conexión a internet e intenta de nuevo.'))
      });
      renderBotChat();
    });
  }

  // ===== Escáner Manual ====================================================

  function extractUrlsFromText(text) {
    const matches = String(text || '').match(/https?:\/\/[^\s"'<>()]+/gi) || [];
    return matches.map(function (href) { return { texto: href, href: href }; });
  }

  $('manual-scan-form').addEventListener('submit', function (ev) {
    ev.preventDefault();
    const sender = $('scan-sender').value.trim();
    const subject = $('scan-subject').value.trim();
    const body = $('scan-body').value.trim();
    if (!body && !sender && !subject) return;

    const datos = {
      nombre: sender,
      email: sender.includes('@') ? sender : '',
      asunto: subject,
      cuerpo: body,
      enlaces: extractUrlsFromText(body),
      org: settings.orgDomain || '',
      blocked: blockedData,
      trusted: trustedData,
      sensitivity: settings.sensitivity
    };

    const hRes = ANALYZER.analyzeEmail(datos);
    const box = $('scan-result');
    box.hidden = false;

    function paintResult(finalRes, iaState) {
      box.replaceChildren();
      const head = el('div', 'group-head');
      const lbl = finalRes.level === 'rojo' ? 'ALTO RIESGO' : finalRes.level === 'amarillo' ? 'PRECAUCIÓN' : 'SEGURO';
      head.appendChild(el('span', 'risk-pill risk-' + finalRes.level, lbl + ' · ' + finalRes.score + '/100'));
      if (iaState && iaState.estado === 'pendiente') {
        head.appendChild(el('span', 'muted-xs', 'Consultando NVIDIA IA…'));
      } else if (iaState && iaState.estado === 'listo') {
        head.appendChild(el('span', 'muted-xs', iaState.motor + ' · ' + iaState.confianza + '%'));
      }
      box.appendChild(head);

      if (iaState && iaState.estado === 'listo' && iaState.resumen) {
        box.appendChild(el('div', 'h-email', iaState.resumen));
      } else if (iaState && (iaState.estado === 'error' || iaState.estado === 'sin-clave')) {
        box.appendChild(el('div', 'muted-xs', iaState.error));
      }

      if (finalRes.reasons.length) {
        const ul = el('ul', 'scan-reasons');
        finalRes.reasons.forEach(function (r) {
          ul.appendChild(el('li', '', '(+' + r.puntos + ') ' + r.texto));
        });
        box.appendChild(ul);
      } else {
        box.appendChild(el('div', 'muted-xs', 'No se detectaron señales heurísticas de phishing.'));
      }

      if (iaState && iaState.estado === 'listo' && iaState.recomendacion) {
        const rec = el('div', 'h-meta');
        rec.appendChild(el('strong', '', 'Qué hacer: '));
        rec.appendChild(document.createTextNode(iaState.recomendacion));
        box.appendChild(rec);
      }
    }

    paintResult(hRes, settings.aiEnabled ? { estado: 'pendiente' } : null);

    if (settings.aiEnabled) {
      chrome.runtime.sendMessage({
        tipo: 'analizar-ia',
        forzar: true,
        datos: datos,
        reglas: { score: hRes.score, level: hRes.level, reasons: hRes.reasons }
      }, function (iaResp) {
        if (chrome.runtime.lastError || !iaResp) {
          paintResult(hRes, { estado: 'error', error: 'No se pudo consultar la IA.' });
          return;
        }
        const comb = ANALYZER.combinarConIA(hRes, iaResp);
        paintResult(comb, iaResp);
      });
    }
  });

  // ===== Estado de NVIDIA NIM ==============================================

  function updateHeaderAIPill(ok, txt) {
    const pill = $('hdr-ai-pill');
    pill.className = 'ai-dot-pill ' + (ok ? 'is-ok' : 'is-err');
    $('hdr-ai-txt').textContent = txt;
  }

  function checkAIStatus() {
    const box = $('ai-status-box');
    box.className = 'ai-status-box';
    box.textContent = 'Probando conexión con el servidor seguro de SpyFox…';

    if (settings.extensionEnabled === false) {
      box.className = 'ai-status-box is-err';
      box.textContent = 'SpyFox está apagado. Enciéndelo arriba para reanudar la protección.';
      updateHeaderAIPill(false, 'Apagado');
      return;
    }

    if (!settings.aiEnabled) {
      box.textContent = 'IA en la nube pausada (solo heurísticas locales activas).';
      updateHeaderAIPill(false, 'IA Pausada');
      return;
    }

    chrome.runtime.sendMessage({ tipo: 'estado-ia' }, function (r) {
      if (chrome.runtime.lastError || !r) {
        box.className = 'ai-status-box is-err';
        box.textContent = 'Error consultando el servicio de SpyFox.';
        updateHeaderAIPill(false, 'IA Error');
        return;
      }
      box.className = 'ai-status-box ' + (r.ok ? 'is-ok' : 'is-err');
      box.textContent = r.texto;
      updateHeaderAIPill(r.ok, r.ok ? 'NVIDIA IA' : 'Sin IA');
    });
  }

  // ===== Poblar selectores y controles de Ajustes ==========================

  function populateModelSelects() {
    ['set-ai-model', 'set-bot-model'].forEach(function (id) {
      const sel = $(id);
      sel.replaceChildren();
      DEFAULTS.NVIDIA_MODELS.forEach(function (m) {
        const opt = el('option', '', m.name + ' (' + m.badge + ')');
        opt.value = m.id;
        sel.appendChild(opt);
      });
    });
  }

  function hydrateSettingsUI() {
    applyTheme(settings.theme);
    const extOn = settings.extensionEnabled !== false;
    $('set-ext-enabled').checked = extOn;
    $('power-card').classList.toggle('is-off', !extOn);
    $('power-status-txt').textContent = extOn ? 'Activa en Gmail y Outlook' : 'Apagada (protección pausada)';
    $('set-ai-enabled').checked = !!settings.aiEnabled;
    $('set-ai-auto').checked = !!settings.aiAutoAnalyze;
    $('set-ai-model').value = settings.aiModel;
    $('set-bot-model').value = settings.botModel;
    $('set-sensitivity').value = settings.sensitivity;
    const thr = DEFAULTS.SENSITIVITY_THRESHOLDS[settings.sensitivity] || DEFAULTS.SENSITIVITY_THRESHOLDS.balanced;
    if ($('sensitivity-hint')) {
      $('sensitivity-hint').textContent = 'Umbrales activos (' + thr.label + '): Precaución ≥ ' + thr.yellow + ' · Peligro ≥ ' + thr.red;
    }
    $('set-link-shield').value = settings.linkShield;
    $('set-org-domain').value = settings.orgDomain || '';
    $('set-auto-alert').checked = !!settings.autoAlertHighRisk;
    $('set-inbox-hl').checked = !!settings.inboxHighlight;
    $('set-auto-scan-inbox').checked = !!settings.autoScanInbox;
    $('set-scan-att').checked = !!settings.scanAttachments;
  }

  // ===== Listeners UI ======================================================

  $('btn-theme-quick').addEventListener('click', function () {
    const order = ['auto', 'light', 'dark'];
    const next = order[(order.indexOf(settings.theme) + 1) % order.length];
    saveSettings({ theme: next });
  });

  function toggleManual(open) {
    const modal = $('manual-modal');
    if (modal) modal.hidden = !open;
  }
  if ($('btn-help-manual')) $('btn-help-manual').addEventListener('click', function () { toggleManual(true); });
  if ($('btn-close-manual')) $('btn-close-manual').addEventListener('click', function () { toggleManual(false); });
  if ($('btn-ok-manual')) $('btn-ok-manual').addEventListener('click', function () { toggleManual(false); });
  if ($('manual-modal')) {
    $('manual-modal').addEventListener('click', function (ev) {
      if (ev.target === $('manual-modal')) toggleManual(false);
    });
  }
  document.addEventListener('keydown', function (ev) {
    if (ev.code === 'Escape') toggleManual(false);
  });

  document.querySelectorAll('#seg-theme button').forEach(function (btn) {
    btn.addEventListener('click', function () {
      saveSettings({ theme: btn.dataset.themeVal });
    });
  });

  document.querySelectorAll('.chip-filter').forEach(function (btn) {
    btn.addEventListener('click', function () {
      activeFilter = btn.dataset.filter;
      document.querySelectorAll('.chip-filter').forEach(function (b) {
        b.classList.toggle('is-active', b === btn);
      });
      renderHistory();
    });
  });

  $('btn-sort-history').addEventListener('click', function () {
    sortMode = sortMode === 'danger' ? 'recent' : 'danger';
    $('btn-sort-history').textContent = sortMode === 'danger' ? '↑ Peligro' : '⏱ Recientes';
    renderHistory();
  });

  $('btn-clear-chat').addEventListener('click', function () {
    resetBotChat();
  });

  $('btn-clear-history').addEventListener('click', function () {
    chrome.storage.local.remove([KEYS.history, KEYS.stats, KEYS.seen, KEYS.verdicts]);
  });

  // Sub-tabs Bot / Escáner
  $('sub-btn-chat').addEventListener('click', function () {
    $('sub-btn-chat').classList.add('is-active');
    $('sub-btn-scan').classList.remove('is-active');
    $('sub-chat').hidden = false;
    $('sub-scan').hidden = true;
  });
  $('sub-btn-scan').addEventListener('click', function () {
    $('sub-btn-scan').classList.add('is-active');
    $('sub-btn-chat').classList.remove('is-active');
    $('sub-scan').hidden = false;
    $('sub-chat').hidden = true;
  });

  // Sub-tabs Bloqueados / Confiables
  $('sub-btn-blocked').addEventListener('click', function () {
    $('sub-btn-blocked').classList.add('is-active');
    $('sub-btn-trusted').classList.remove('is-active');
    $('sub-blocked').hidden = false;
    $('sub-trusted').hidden = true;
  });
  $('sub-btn-trusted').addEventListener('click', function () {
    $('sub-btn-trusted').classList.add('is-active');
    $('sub-btn-blocked').classList.remove('is-active');
    $('sub-trusted').hidden = false;
    $('sub-blocked').hidden = true;
  });

  $('form-add-blocked').addEventListener('submit', function (e) {
    e.preventDefault();
    addToList('blocked', $('input-blocked').value);
    $('input-blocked').value = '';
  });
  $('form-add-trusted').addEventListener('submit', function (e) {
    e.preventDefault();
    addToList('trusted', $('input-trusted').value);
    $('input-trusted').value = '';
  });

  $('popup-chat-form').addEventListener('submit', function (e) {
    e.preventDefault();
    const val = $('popup-chat-input').value;
    $('popup-chat-input').value = '';
    askPopupBot(val);
  });
  document.querySelectorAll('#popup-quick-row .quick-pill').forEach(function (b) {
    b.addEventListener('click', function () { askPopupBot(b.dataset.q); });
  });

  // Ajustes listeners
  $('set-ext-enabled').addEventListener('change', function () {
    const on = $('set-ext-enabled').checked;
    saveSettings({ extensionEnabled: on }, function () {
      hydrateSettingsUI();
      checkAIStatus();
    });
  });
  $('btn-test-ai').addEventListener('click', function () { checkAIStatus(); });
  $('set-ai-enabled').addEventListener('change', function () {
    saveSettings({ aiEnabled: $('set-ai-enabled').checked }, checkAIStatus);
  });
  $('set-ai-auto').addEventListener('change', function () {
    saveSettings({ aiAutoAnalyze: $('set-ai-auto').checked });
  });
  $('set-ai-model').addEventListener('change', function () {
    saveSettings({ aiModel: $('set-ai-model').value });
  });
  $('set-bot-model').addEventListener('change', function () {
    saveSettings({ botModel: $('set-bot-model').value });
  });
  $('set-sensitivity').addEventListener('change', function () {
    const nextSens = $('set-sensitivity').value;
    const recalcHist = historyData.map(function (h) {
      const s = Number(h.score) || 0;
      return Object.assign({}, h, { nivel: ANALYZER.nivelDe(s, nextSens) });
    });
    const newThreats = recalcHist.filter(function (h) { return h.nivel !== 'verde'; }).length;
    saveSettings({ sensitivity: nextSens }, function () {
      hydrateSettingsUI();
      chrome.storage.local.get([KEYS.stats], function (r) {
        const st = (r && r[KEYS.stats]) || { analyzed: recalcHist.length, threats: 0 };
        st.threats = newThreats;
        const patch = {};
        patch[KEYS.history] = recalcHist;
        patch[KEYS.stats] = st;
        chrome.storage.local.set(patch);
      });
    });
  });
  $('set-link-shield').addEventListener('change', function () {
    saveSettings({ linkShield: $('set-link-shield').value });
  });
  $('form-org-domain').addEventListener('submit', function (e) {
    e.preventDefault();
    const dom = $('set-org-domain').value.trim().toLowerCase().replace(/^@/, '');
    saveSettings({ orgDomain: dom });
  });
  $('set-auto-alert').addEventListener('change', function () {
    saveSettings({ autoAlertHighRisk: $('set-auto-alert').checked });
  });
  function syncScanScopeDropdown() {
    const mode = $('scan-mode').value;
    const sel = $('scan-pages');
    sel.replaceChildren();
    if (mode === 'limit') {
      [
        ['25', '25 correos'],
        ['50', '50 correos'],
        ['100', '100 correos']
      ].forEach(function (pair) { sel.appendChild(new Option(pair[1], pair[0])); });
    } else {
      [
        ['1', '1 pág.'],
        ['2', '2 págs.'],
        ['3', '3 págs.']
      ].forEach(function (pair) { sel.appendChild(new Option(pair[1], pair[0])); });
    }
  }
  $('scan-mode').addEventListener('change', syncScanScopeDropdown);
  syncScanScopeDropdown();

  $('btn-scan-inbox').addEventListener('click', function () {
    const btn = $('btn-scan-inbox');
    const st = $('inbox-scan-status');
    if (settings.extensionEnabled === false) {
      st.textContent = 'SpyFox está apagado. Enciéndelo en la pestaña Ajustes para escanear.';
      return;
    }
    const mode = $('scan-mode').value;
    const val = parseInt($('scan-pages').value, 10) || 25;
    const isLimit = mode === 'limit';

    btn.disabled = true;
    btn.textContent = 'Escaneando…';
    st.textContent = isLimit
      ? ('Análisis completo de ' + val + ' correos (cuerpo, enlaces, RDAP + IA)…')
      : ('Análisis completo de ' + val + (val > 1 ? ' páginas' : ' página') + ' (cuerpo, enlaces, RDAP + IA)…');

    chrome.tabs.query({ active: true, currentWindow: true }, function (tabs) {
      const tab = tabs && tabs[0];
      if (!tab || !tab.id) {
        btn.disabled = false;
        btn.textContent = 'Escanear';
        st.textContent = 'Abre tu bandeja de Gmail u Outlook Web primero.';
        return;
      }
      chrome.tabs.sendMessage(tab.id, {
        tipo: 'escanear-bandeja',
        conIA: true,
        pages: isLimit ? 1 : val,
        deep: true,
        maxEmails: isLimit ? val : 0
      }, function (resp) {
        btn.disabled = false;
        btn.textContent = 'Escanear';
        if (chrome.runtime.lastError || !resp) {
          st.textContent = 'Abre Gmail u Outlook Web (en Recibidos) y recarga la pestaña si acabas de actualizar SpyFox.';
          return;
        }
        if (!resp.ok) {
          st.textContent = resp.error || 'No se encontraron correos visibles en la bandeja.';
          return;
        }
        st.textContent = 'Listo (' + (resp.pagesScanned || 1) + ' pág.): ' +
          resp.total + ' correos · ' + resp.rojo + ' peligro · ' + resp.amarillo + ' precaución · ' + resp.verde + ' seguros.';
      });
    });
  });

  $('set-inbox-hl').addEventListener('change', function () {
    saveSettings({ inboxHighlight: $('set-inbox-hl').checked });
  });
  $('set-auto-scan-inbox').addEventListener('change', function () {
    saveSettings({ autoScanInbox: $('set-auto-scan-inbox').checked });
  });
  $('set-scan-att').addEventListener('change', function () {
    saveSettings({ scanAttachments: $('set-scan-att').checked });
  });

  // ===== Carga inicial y sincronización en vivo ============================

  function loadAll() {
    chrome.storage.local.get(Object.values(KEYS), function (r) {
      r = r || {};
      settings = DEFAULTS.mergeSettings(r[KEYS.settings]);
      historyData = Array.isArray(r[KEYS.history]) ? r[KEYS.history] : [];
      blockedData = Array.isArray(r[KEYS.blocked]) ? r[KEYS.blocked] : [];
      trustedData = Array.isArray(r[KEYS.trusted]) ? r[KEYS.trusted] : [];
      const stats = r[KEYS.stats] || { analyzed: 0, threats: 0 };
      const acc = r[KEYS.account];

      $('stat-analyzed').textContent = String(stats.analyzed || 0);
      $('stat-threats').textContent = String(Math.max(0, stats.threats || 0));
      if (acc && acc.email) {
        $('hdr-sub').textContent = acc.email + (acc.provider === 'outlook' ? ' · Outlook' : ' · Gmail');
      }

      hydrateSettingsUI();
      renderHistory();
      renderLists();
      checkAIStatus();
    });
  }

  populateModelSelects();
  renderBotChat();
  chrome.storage.onChanged.addListener(function (changes, area) {
    if (area === 'local') loadAll();
  });
  loadAll();
})();
