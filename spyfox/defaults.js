/*
 * SpyFox · defaults.js
 * Configuración compartida entre content scripts, popup y service worker.
 */
(function (global) {
  'use strict';

  const NVIDIA_PROXY_ENDPOINT = 'https://ikbbclvypewrsqidewse.supabase.co/functions/v1/nvidia-proxy';
  const NVIDIA_ENDPOINT = 'https://integrate.api.nvidia.com/v1/chat/completions';
  const NVIDIA_MODELS_ENDPOINT = 'https://integrate.api.nvidia.com/v1/models';

  // Modelos verificados y rápidos en NVIDIA NIM
  const NVIDIA_MODELS = [
    {
      id: 'nvidia/nemotron-3.5-lightning-30b-a3b',
      name: 'Nemotron 3.5 Lightning 30B',
      badge: 'Rápido · ~0.8s',
      description: 'Ideal para análisis automático instantáneo de cada correo.'
    },
    {
      id: 'nvidia/nemotron-3.5-super-vl-120b-a12b',
      name: 'Nemotron 3.5 Super 120B',
      badge: 'Profundo · ~0.9s',
      description: 'Máxima precisión para detectar ingeniería social sutil.'
    },
    {
      id: 'qwen/qwen4-35b-a3b',
      name: 'Qwen4 35B',
      badge: 'Bot Español · ~1.4s',
      description: 'Excelente fluidez en español para el Bot Asistente y resúmenes.'
    }
  ];

  const STORAGE_KEYS = {
    settings: 'spyfoxSettings',
    history: 'spyfoxHistory',
    stats: 'spyfoxStats',
    seen: 'spyfoxSeen',
    blocked: 'spyfoxBlocked',
    trusted: 'spyfoxTrusted',
    alertSeen: 'spyfoxAlertSeen',
    account: 'spyfoxAccount',
    knownSenders: 'spyfoxKnownSenders',
    verdicts: 'spyfoxVerdicts'
  };

  const SENSITIVITY_THRESHOLDS = {
    relaxed:  { yellow: 40, red: 70, label: 'Relajada' },
    balanced: { yellow: 30, red: 60, label: 'Equilibrada' },
    strict:   { yellow: 20, red: 45, label: 'Estricta' }
  };

  const DEFAULT_SETTINGS = {
    extensionEnabled: true,       // interruptor maestro: enciende/apaga toda la protección
    theme: 'auto',                // 'auto' | 'light' | 'dark'
    sensitivity: 'balanced',      // 'relaxed' | 'balanced' | 'strict'
    orgDomain: '',                // vacío = autodetección institucional (si aplica)
    aiEnabled: true,
    aiAutoAnalyze: true,
    aiModel: 'nvidia/nemotron-3.5-lightning-30b-a3b',
    botModel: 'qwen/qwen4-35b-a3b',
    aiApiKey: '',                 // si está vacía, usa local-secrets.js si existe
    linkShield: 'high',           // 'off' | 'high' | 'medium'
    autoAlertHighRisk: true,
    inboxHighlight: true,
    autoScanInbox: true,
    scanAttachments: true
  };

  // Proveedores de correo personal que no representan una "organización" propia
  const FREE_EMAIL_PROVIDERS = [
    'gmail.com', 'googlemail.com', 'outlook.com', 'hotmail.com', 'live.com',
    'msn.com', 'yahoo.com', 'yahoo.es', 'icloud.com', 'me.com', 'mac.com',
    'proton.me', 'protonmail.com', 'gmx.com', 'zoho.com', 'aol.com', 'mail.com'
  ];

  const api = {
    NVIDIA_PROXY_ENDPOINT,
    NVIDIA_ENDPOINT,
    NVIDIA_MODELS_ENDPOINT,
    NVIDIA_MODELS,
    STORAGE_KEYS,
    SENSITIVITY_THRESHOLDS,
    DEFAULT_SETTINGS,
    FREE_EMAIL_PROVIDERS,
    mergeSettings: function (saved) {
      return Object.assign({}, DEFAULT_SETTINGS, saved || {});
    },
    isFreeProvider: function (domain) {
      const d = String(domain || '').trim().toLowerCase();
      return FREE_EMAIL_PROVIDERS.includes(d);
    }
  };

  global.SpyFoxDefaults = api;
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
})(typeof globalThis !== 'undefined' ? globalThis : self);
